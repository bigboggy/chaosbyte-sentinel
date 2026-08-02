import { describe, expect, it, beforeEach, afterEach } from 'vitest'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createNodeMiddleware } from '../packages/next/src/node.js'
import { captureIngest, rawRequest, restoreFetch, type Captured } from './helpers/ingest.js'

/**
 * Tier 2, the Node / Express path.
 *
 * This is the only collector in the system that observes the true response
 * status, and therefore the only one from which `pivot_403` can fire. That
 * makes it the most load-bearing file in the repository and, until now, the one
 * with no tests at all.
 */

let sent: Captured[]

const OPTIONS = {
  siteKey: 'cbp_live_test',
  ingestSecret: 'cbs_live_test',
  endpoint: 'http://127.0.0.1:1/ingest',
  ignore: [] as RegExp[],
}

beforeEach(() => {
  sent = captureIngest()
})
afterEach(restoreFetch)

function tick(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0))
}

/** Drive one raw request through the collector and return what it shipped. */
async function collect(
  raw: string,
  handler?: (request: IncomingMessage, response: ServerResponse) => void,
  options: Partial<typeof OPTIONS> = {}
) {
  const collector = createNodeMiddleware({ ...OPTIONS, ...options })
  await rawRequest(raw, (request, response, next) => collector(request, response, next), handler)
  await collector.flush()
  await tick()
  return sent.flatMap((batch) => batch.events)
}

const GET = (path: string, extra = '') =>
  `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: curl/8.5.0\r\n${extra}\r\n`

describe('status — the reason this path exists', () => {
  it('reports the true final status, not the one at request time', async () => {
    for (const status of [200, 403, 404, 500]) {
      restoreFetch()
      sent = captureIngest()
      const events = await collect(GET('/admin'), (_, response) => {
        response.writeHead(status)
        response.end('x')
      })
      expect(events[0]!.status).toBe(status)
    }
  })

  it('observes a handler that ends the response synchronously', async () => {
    // The `finish` listener is registered BEFORE next() for exactly this case.
    const events = await collect(GET('/'), (_, response) => {
      response.writeHead(204)
      response.end()
    })
    expect(events).toHaveLength(1)
    expect(events[0]!.status).toBe(204)
  })

  it('produces the 403-then-sibling shape pivot_403 is defined over', async () => {
    // What the demo target is built to emit: a refused index whose children are
    // reachable. Assembling this into a pivot is the API's job; producing it at
    // all is impossible from a Next.js middleware, and routine here.
    const refused = await collect(GET('/admin'), (_, response) => {
      response.writeHead(403)
      response.end()
    })
    expect(refused[0]!.status).toBe(403)

    restoreFetch()
    sent = captureIngest()
    const sibling = await collect(GET('/admin/users'), (_, response) => {
      response.writeHead(404)
      response.end()
    })
    expect(sibling[0]!.status).toBe(404)
  })

  it('records a duration and a request-start timestamp, not a finish timestamp', async () => {
    const before = Date.now()
    const events = await collect(GET('/'))
    expect(events[0]!.durationMs).toBeGreaterThanOrEqual(0)
    expect(events[0]!.ts).toBeGreaterThanOrEqual(before)
    expect(events[0]!.ts).toBeLessThanOrEqual(Date.now())
  })
})

describe('client IP', () => {
  it('falls back to the socket address, which this path actually has', async () => {
    const events = await collect(GET('/'))
    expect(events[0]!.ip).toBe('127.0.0.1')
  })

  it('is right-anchored through a forwarding chain', async () => {
    const events = await collect(GET('/', 'X-Forwarded-For: 1.2.3.4, 203.0.113.9\r\n'), undefined, {
      trustedProxyHops: 1,
    } as Partial<typeof OPTIONS>)
    expect(events[0]!.ip).toBe('203.0.113.9')
  })
})

describe('cookies', () => {
  it('reads jsExec and clientId from the cookies tier 1 writes', async () => {
    const events = await collect(
      GET('/', 'Cookie: cb_js=1; cb_cid=0123456789abcdef0123456789abcdef\r\n')
    )
    expect(events[0]!.jsExec).toBe(true)
    expect(events[0]!.clientId).toBe('0123456789abcdef0123456789abcdef')
  })

  it('does not read the marker out of a lookalike cookie name', async () => {
    const events = await collect(GET('/', 'Cookie: xcb_js=1\r\n'))
    expect(events[0]!.jsExec).toBe(false)
  })

  it('never captures the cookie header itself, even as a name', async () => {
    const events = await collect(GET('/', 'Cookie: a=1\r\nAuthorization: Bearer secret\r\n'))
    const names = events[0]!.headerNames!.map((name) => name.toLowerCase())
    expect(names).not.toContain('cookie')
    expect(names).not.toContain('authorization')
  })
})

describe('host safety', () => {
  it('lets a throwing handler propagate — swallowing the host router is worse', async () => {
    // `next()` is deliberately outside every guard. A collector that hides the
    // host's own errors is a collector that makes a site undebuggable.
    const collector = createNodeMiddleware(OPTIONS)
    let seen: unknown = null
    await rawRequest(
      GET('/boom'),
      (request, response, next) => {
        try {
          collector(request, response, next)
        } catch (error) {
          seen = error
          response.writeHead(500)
          response.end()
        }
      },
      () => {
        throw new Error('host handler exploded')
      }
    )
    expect((seen as Error).message).toBe('host handler exploded')
  })

  it('flush() resolves even with nothing buffered', async () => {
    const collector = createNodeMiddleware(OPTIONS)
    await expect(collector.flush()).resolves.toBeUndefined()
  })

  it('honours the ignore list', async () => {
    const events = await collect(GET('/_next/static/chunk.js'), undefined, {
      ignore: [/^\/_next\//],
    })
    expect(events).toHaveLength(0)
  })
})

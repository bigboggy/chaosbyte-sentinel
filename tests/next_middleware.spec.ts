import { describe, expect, it, beforeEach, afterEach } from 'vitest'
import {
  PATH_HEADER,
  RID_HEADER,
  createMiddleware,
  recordRequest,
  reportNotFound,
  reportStatus,
  type SentinelOptions,
} from '../packages/next/src/index.js'
import { captureIngest, restoreFetch, type Captured } from './helpers/ingest.js'

/**
 * Tier 2, the edge/proxy path.
 *
 * Until this file existed, `grep -rn 'packages/next' tests/` returned nothing:
 * the flagship collector had zero test coverage of any kind, which is how an
 * alphabetised header list, a discarded client IP, an unguarded exported entry
 * point and a five-second blocking await all survived a green suite.
 */

let sent: Captured[]

const OPTIONS: SentinelOptions = {
  siteKey: 'cbp_live_test',
  ingestSecret: 'cbs_live_test',
  endpoint: 'http://127.0.0.1:1/ingest',
}

beforeEach(() => {
  sent = captureIngest()
})
afterEach(restoreFetch)

function request(url: string, headers: Record<string, string> = {}, method = 'GET') {
  return { method, url, headers: new Headers(headers) }
}

function tick(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0))
}

describe('coverage', () => {
  it('records an unmatched path — the 404 catch-all is the point', async () => {
    createMiddleware(OPTIONS)(request('https://site.test/.env'))
    await tick()
    expect(sent[0]!.events[0]!.path).toBe('/.env')
  })

  it('skips only framework internals and health checks', async () => {
    const middleware = createMiddleware(OPTIONS)
    for (const path of [
      '/_next/static/x.js',
      '/__nextjs_original-stack-frame',
      '/favicon.ico',
      '/api/health',
    ]) {
      middleware(request(`https://site.test${path}`))
    }
    await tick()
    expect(sent).toHaveLength(0)

    middleware(request('https://site.test/api/healthz'))
    await tick()
    expect(sent).toHaveLength(1)
  })

  it('sends the Bearer secret, which is what makes the batch attested', async () => {
    createMiddleware(OPTIONS)(request('https://site.test/'))
    await tick()
    expect(sent[0]!.authorization).toBe('Bearer cbs_live_test')
  })
})

describe('client IP — the field without which every visitor is one actor', () => {
  it('is sent, right-anchored, not discarded', async () => {
    createMiddleware({ ...OPTIONS, trustedProxyHops: 1 })(
      request('https://site.test/', { 'x-forwarded-for': '1.2.3.4, 203.0.113.9' })
    )
    await tick()
    // The leftmost entry is attacker-supplied; the rightmost is the hop our
    // customer's infrastructure appended.
    expect(sent[0]!.events[0]!.ip).toBe('203.0.113.9')
  })

  it('is omitted rather than guessed when there is no chain', async () => {
    // There is no socket address at this layer. Sending '' would be a lie the
    // API would key an actor on.
    createMiddleware(OPTIONS)(request('https://site.test/'))
    await tick()
    expect(sent[0]!.events[0]!.ip).toBeUndefined()
  })
})

describe('jsExec — the unforgeable half of no_js_execution', () => {
  const jsExec = async (cookie: string) => {
    createMiddleware(OPTIONS)(request('https://site.test/', { cookie }))
    await tick()
    return sent.at(-1)!.events[0]!.jsExec
  }

  it('is true only for the marker cookie itself', async () => {
    expect(await jsExec('cb_js=1')).toBe(true)
    expect(await jsExec('a=1; cb_js=1; b=2')).toBe(true)
  })

  it('is false for absent, disabled, and lookalike cookie names', async () => {
    expect(await jsExec('')).toBe(false)
    expect(await jsExec('cb_js=0')).toBe(false)
    // The substring trap: 'xcb_js=1'.includes('cb_js=1') is true.
    expect(await jsExec('xcb_js=1')).toBe(false)
  })
})

describe('clientId — the tier-1 ↔ tier-2 join', () => {
  const clientId = async (cookie: string) => {
    createMiddleware(OPTIONS)(request('https://site.test/', { cookie }))
    await tick()
    return sent.at(-1)!.events[0]!.clientId
  }

  it('reads the cb_cid cookie the script now writes', async () => {
    expect(await clientId('cb_cid=0123456789abcdef0123456789abcdef')).toBe(
      '0123456789abcdef0123456789abcdef'
    )
  })

  it('rejects a value that is not a plain hex id', async () => {
    // The value comes from a cookie the VISITOR sent and is rendered into
    // detection evidence and the analyst prompt. Clipping to 64 characters is
    // not enough; it must not be able to carry a message.
    expect(await clientId('cb_cid=<script>alert(1)</script>')).toBeUndefined()
    expect(await clientId('cb_cid=' + 'z'.repeat(32))).toBeUndefined()
    expect(await clientId('cb_cid=short')).toBeUndefined()
    expect(await clientId('cb_cid=' + 'a'.repeat(200))).toBeUndefined()
  })
})

describe('coalescing buffer', () => {
  it('sends one POST per request by default', async () => {
    const middleware = createMiddleware(OPTIONS)
    middleware(request('https://site.test/a'))
    middleware(request('https://site.test/b'))
    await tick()
    expect(sent).toHaveLength(2)
  })

  it('coalesces to the configured threshold', async () => {
    const middleware = createMiddleware({ ...OPTIONS, batch: { maxEvents: 5 } })
    for (const path of ['a', 'b', 'c', 'd']) middleware(request(`https://site.test/${path}`))
    await tick()
    expect(sent).toHaveLength(0)

    middleware(request('https://site.test/e'))
    await tick()
    expect(sent).toHaveLength(1)
    expect(sent[0]!.events).toHaveLength(5)
  })

  it('empties the buffer before anything can await, so a re-entrant call cannot double-send', async () => {
    // The isolate-sharing case: two concurrent invocations on one warm isolate.
    const middleware = createMiddleware(OPTIONS)
    let reentered = false
    const inner = captureIngest()
    globalThis.fetch = new Proxy(globalThis.fetch, {
      apply(target, thisArg, args: Parameters<typeof fetch>) {
        if (!reentered) {
          reentered = true
          middleware(request('https://site.test/reentrant'))
        }
        return Reflect.apply(target, thisArg, args) as Promise<Response>
      },
    })

    middleware(request('https://site.test/first'))
    await tick()

    // Each event exactly once. Delivery ORDER is not asserted — the re-entrant
    // call completes inside the outer one, so it lands first, and the queue
    // never promised ordering anyway. Exactly-once is the property that matters.
    const paths = inner.flatMap((batch) => batch.events.map((event) => event.path)).sort()
    expect(paths).toEqual(['/first', '/reentrant'])
  })
})

describe('scheduling — never on the response path', () => {
  it('prefers `after` when the customer supplies it', async () => {
    const queued: Array<() => void> = []
    createMiddleware({ ...OPTIONS, after: (fn) => queued.push(fn) })(request('https://site.test/'))

    // Nothing has been sent: the work is parked until the response is finished.
    await tick()
    expect(sent).toHaveLength(0)
    expect(queued).toHaveLength(1)

    queued[0]!()
    await tick()
    expect(sent).toHaveLength(1)
  })

  it('hands the promise to waitUntil when there is a fetch event', async () => {
    const handed: Array<Promise<unknown>> = []
    createMiddleware(OPTIONS)(request('https://site.test/'), {
      waitUntil: (promise) => handed.push(promise),
    })
    await tick()
    expect(handed).toHaveLength(1)
    await expect(handed[0]).resolves.toBeUndefined()
  })

  it('does not double-send when `after` itself throws', async () => {
    // At-most-once is a contract: a duplicated batch corrupts exactly the
    // rate-shaped signals the product depends on, so a broken scheduler must
    // lose the batch rather than trigger a fallback path.
    createMiddleware({
      ...OPTIONS,
      after: () => {
        throw new Error('hostile scheduler')
      },
    })(request('https://site.test/'))
    await tick()
    expect(sent).toHaveLength(0)
  })
})

describe('rid — correlation, finally written by somebody', () => {
  it('is minted on every request event', async () => {
    createMiddleware(OPTIONS)(request('https://site.test/'))
    await tick()
    expect(sent[0]!.events[0]!.rid).toMatch(/^[0-9a-f]{16}$/)
  })

  it('is returned by recordRequest so a caller can propagate it', () => {
    const rid = recordRequest(request('https://site.test/'), undefined, OPTIONS)
    expect(rid).toMatch(/^[0-9a-f]{16}$/)
  })

  it('is not propagated unless the customer opts in', () => {
    const result = createMiddleware(OPTIONS)(request('https://site.test/'))
    // Returning undefined is what keeps the promise "this middleware never
    // rewrites, redirects or blocks" true by construction.
    expect(result).toBeUndefined()
  })

  it('is injected as request headers when `correlate` is on', async () => {
    let injected: Headers | undefined
    const result = createMiddleware({
      ...OPTIONS,
      correlate: true,
      nextResponse: {
        next: (init) => {
          injected = init?.request?.headers
          return { marker: 'NextResponse.next()' }
        },
      },
    })(request('https://site.test/admin/users'))
    await tick()

    expect(result).toEqual({ marker: 'NextResponse.next()' })
    expect(injected!.get(RID_HEADER)).toBe(sent[0]!.events[0]!.rid)
    expect(injected!.get(PATH_HEADER)).toBe('/admin/users')
  })

  it('degrades to no correlation rather than throwing when nextResponse is missing', () => {
    const result = createMiddleware({ ...OPTIONS, correlate: true })(request('https://site.test/'))
    expect(result).toBeUndefined()
  })
})

describe('reportStatus — the half the middleware cannot see', () => {
  const statusHeaders = (extra: Record<string, string> = {}) =>
    new Headers({ 'user-agent': 'curl/8.5.0', ...extra })

  it('emits a status event carrying the rid the middleware injected', async () => {
    reportStatus(statusHeaders({ [RID_HEADER]: 'abcdef0123456789' }), '/admin', 403, OPTIONS)
    await tick()

    const event = sent[0]!.events[0]!
    expect(event.kind).toBe('status')
    expect(event.status).toBe(403)
    expect(event.path).toBe('/admin')
    expect(event.rid).toBe('abcdef0123456789')
  })

  it('takes the path from x-cb-path when the caller has none', async () => {
    // `not-found.tsx` has no other way to learn which URL was requested.
    reportStatus(statusHeaders({ [PATH_HEADER]: '/.git/HEAD' }), '', 404, OPTIONS)
    await tick()
    expect(sent[0]!.events[0]!.path).toBe('/.git/HEAD')
  })

  it('reports NOTHING when neither the caller nor a header knows the path', async () => {
    /**
     * This used to fall back to `/`.
     *
     * `x-cb-path` only exists where the middleware ran with `correlate` on, and
     * it does not run on anything in `ignore` — `/favicon.ico` is in the
     * default list. So a catch-all handler reporting a 404 for a missing
     * favicon reported it against the HOME PAGE, on a phantom actor keyed to
     * the ingest connection, once per visitor. Caught on a live deployment.
     */
    reportStatus(statusHeaders(), '', 404, OPTIONS)
    await tick()
    expect(sent).toHaveLength(0)
  })

  it('reports a (request, status) pair exactly once, however often it is called', async () => {
    /**
     * The render layer does not promise to run once. On Next 15.5 a real 404
     * executes `app/not-found.tsx` TWICE, so the recipe this package used to
     * document double-counted every enumeration probe — straight into
     * `not_found_burst` and `path_entropy`, both of which are rates.
     */
    const h = statusHeaders({ [RID_HEADER]: 'dedupe-rid-0001', [PATH_HEADER]: '/.env' })
    reportStatus(h, '', 404, OPTIONS)
    reportStatus(h, '', 404, OPTIONS)
    reportStatus(h, '', 404, OPTIONS)
    await tick()

    const events = sent.flatMap((batch) => batch.events)
    expect(events).toHaveLength(1)
    expect(events[0]!.status).toBe(404)
  })

  it('still reports a DIFFERENT status for the same request', async () => {
    // One request can legitimately produce more than one status — a redirect
    // followed by the refusal it lands on. Only an exact repeat is a duplicate.
    const h = statusHeaders({ [RID_HEADER]: 'dedupe-rid-0002' })
    reportStatus(h, '/dashboard', 302, OPTIONS)
    reportStatus(h, '/login', 401, OPTIONS)
    await tick()

    const statuses = sent.flatMap((batch) => batch.events).map((event) => event.status)
    expect(statuses).toEqual([302, 401])
  })

  it('does not deduplicate when there is no rid to deduplicate on', async () => {
    // Without `correlate` there is nothing identifying the request, and two
    // identical statuses are two different visitors far more often than not.
    reportStatus(statusHeaders(), '/missing', 404, OPTIONS)
    reportStatus(statusHeaders(), '/missing', 404, OPTIONS)
    await tick()
    expect(sent.flatMap((batch) => batch.events)).toHaveLength(2)
  })

  it('refuses a status outside the HTTP range instead of emitting nonsense', async () => {
    reportStatus(statusHeaders(), '/x', 0, OPTIONS)
    reportStatus(statusHeaders(), '/x', 9999, OPTIONS)
    reportStatus(statusHeaders(), '/x', Number.NaN, OPTIONS)
    await tick()
    expect(sent).toHaveLength(0)
  })

  it('shares the coalescing buffer, so a 404 flood is not one POST per probe', async () => {
    const options = { ...OPTIONS, batch: { maxEvents: 3 } }
    for (const path of ['/a', '/b', '/c']) reportStatus(statusHeaders(), path, 404, options)
    await tick()
    expect(sent).toHaveLength(1)
    expect(sent[0]!.events).toHaveLength(3)
  })

  it('reportNotFound still works and is now a 404 status event', async () => {
    reportNotFound(statusHeaders(), '/gone', OPTIONS)
    await tick()
    expect(sent[0]!.events[0]!.status).toBe(404)
  })

  it('returns synchronously even against a transport that never answers', async () => {
    // THE regression test for the defect. The old implementation was
    // `await deliver(...)` inline in the customer's 404 render against a
    // transport with a five-second timeout.
    restoreFetch()
    sent = captureIngest({ hang: true })

    const started = performance.now()
    const returned = reportStatus(statusHeaders(), '/slow', 404, OPTIONS)
    const elapsed = performance.now() - started

    expect(returned).toBeUndefined()
    expect(elapsed).toBeLessThan(5)
  })
})

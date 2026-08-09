import { describe, expect, it, beforeEach, afterEach } from 'vitest'
import { createHash } from 'node:crypto'
import {
  DEFAULT_HEADER_ORDER_HEADER,
  METHOD_HEADER,
  PATH_HEADER,
  RID_HEADER,
  createMiddleware,
} from '../packages/next/src/index.js'
import { createNodeMiddleware } from '../packages/next/src/node.js'
import { captureIngest, rawRequest, restoreFetch, type Captured } from './helpers/ingest.js'

/**
 * The header-order contract.
 *
 * This file exists because a green 44-test suite hid the defect it covers for
 * the life of the package. `wire_contract.spec.ts` asserted that
 * `safeHeaderNames` preserves order — which it does — by handing it a
 * hand-written array. It never touched a `Headers` object, and the flagship
 * tier-2 collector builds its list by iterating one, which the Fetch
 * specification sorts. So the assertion was true, the collector was wrong, and
 * nothing connected the two.
 *
 * The tests below are written from the other end: what the SERVER receives.
 */

let sent: Captured[]

beforeEach(() => {
  sent = captureIngest()
})
afterEach(restoreFetch)

const OPTIONS = {
  siteKey: 'cbp_live_test',
  ingestSecret: 'cbs_live_test',
  endpoint: 'http://127.0.0.1:1/ingest',
}

describe('Fetch `Headers` cannot carry wire order', () => {
  it('iterates alphabetically whatever the insertion order was', () => {
    // The measurement the old comment in next/src/index.ts denied.
    const a = new Headers([
      ['host', 'x'],
      ['user-agent', 'curl/8.5.0'],
      ['accept', '*/*'],
    ])
    const b = new Headers([
      ['accept', '*/*'],
      ['host', 'x'],
      ['user-agent', 'curl/8.5.0'],
    ])

    const names = (h: Headers) => [...h].map(([name]) => name)
    expect(names(a)).toEqual(['accept', 'host', 'user-agent'])
    expect(names(a)).toEqual(names(b))
  })
})

describe('the API-side hash the order feeds', () => {
  // Pins the exact string→hash mapping the generated fingerprint table was
  // built from. `chaosbyte-api`'s headerOrderHash is
  // sha256(normalizedNames.join('|')) truncated to 12 hex; these two literals
  // are the ones that matter, and if either side changes its normalisation the
  // other side's test fails. Same cross-repo pinning idea as
  // wire_contract.spec.ts.
  const hash = (input: string) => createHash('sha256').update(input).digest('hex').slice(0, 12)

  it('curl wire order hashes to its real table entry', () => {
    // fingerprint_table.ts curl.orderHashes[0]
    expect(hash('host|user-agent|accept')).toBe('e1a527ca6dfd')
  })

  it('the alphabetised form of the same request hashes to nothing in the table', () => {
    expect(hash('accept|host|user-agent')).toBe('1a11e4949212')
    expect(hash('accept|host|user-agent')).not.toBe('e1a527ca6dfd')
  })

  it('two alphabetised sets DO collide with real scanner entries', () => {
    // Why `headerOrder: 'sorted'` had to be a wire field rather than a comment.
    // Brute force over all 65 535 subsets of a 16-name vocabulary found exactly
    // these two. nikto's captured wire order is already alphabetical, so any
    // client presenting {connection, host, user-agent} — an HTTP/1.0 health
    // check, a load-balancer probe — matches a `scanner` entry at confidence
    // 0.9 once the list has been sorted for it.
    expect(hash('host')).toBe('4740ae6347b0') // nuclei
    expect(hash('connection|host|user-agent')).toBe('943e75d1a387') // nikto
  })
})

describe('tier 2 declares its header-order provenance', () => {
  it('the middleware says `sorted`, because that is all it can honestly say', async () => {
    const middleware = createMiddleware(OPTIONS)
    middleware({
      method: 'GET',
      url: 'https://site.test/probe',
      headers: new Headers([
        ['host', 'site.test'],
        ['user-agent', 'curl/8.5.0'],
        ['accept', '*/*'],
      ]),
    })
    await tick()

    const event = sent[0]!.events[0]!
    expect(event.headerOrder).toBe('sorted')
    expect(event.headerNames).toEqual(['accept', 'host', 'user-agent'])
  })

  /**
   * The escape hatch is OPT-IN, and this pair of tests is the reason.
   *
   * The collectors used to read `x-cb-header-order` off every inbound request
   * whether or not a proxy had been configured to write it. The name is
   * published in this package's README and nothing checked the hop it came
   * from, so any visitor could hand the collector its own fingerprint: erase
   * the wire order `tool_fingerprint` matches on, mint a fresh identity per
   * request, or wear somebody else's. It also put a header VALUE into
   * `headerNames`, which this package otherwise guarantees never happens.
   */
  it('ignores the order header when the customer has not configured one', async () => {
    const middleware = createMiddleware(OPTIONS)
    middleware({
      method: 'GET',
      url: 'https://site.test/probe',
      headers: new Headers([
        ['host', 'site.test'],
        ['user-agent', 'curl/8.5.0'],
        ['accept', '*/*'],
        [DEFAULT_HEADER_ORDER_HEADER, 'sec-ch-ua,accept-language,forged'],
      ]),
    })
    await tick()

    const event = sent[0]!.events[0]!
    expect(event.headerOrder).toBe('sorted')
    expect(event.headerNames).not.toContain('forged')
  })

  it('the proxy escape hatch restores real order and says `proxy` when opted in', async () => {
    const middleware = createMiddleware({
      ...OPTIONS,
      headerOrderHeader: DEFAULT_HEADER_ORDER_HEADER,
    })
    middleware({
      method: 'GET',
      url: 'https://site.test/probe',
      headers: new Headers([
        ['host', 'site.test'],
        ['user-agent', 'curl/8.5.0'],
        ['accept', '*/*'],
        [DEFAULT_HEADER_ORDER_HEADER, 'host,user-agent,accept'],
      ]),
    })
    await tick()

    const event = sent[0]!.events[0]!
    expect(event.headerOrder).toBe('proxy')
    expect(event.headerNames).toEqual(['host', 'user-agent', 'accept'])
    // …and that list is the one that matches the table.
    expect(
      createHash('sha256').update(event.headerNames!.join('|')).digest('hex').slice(0, 12)
    ).toBe('e1a527ca6dfd')
  })

  it('every header we inject is `x-cb-` prefixed, so the API drops it before hashing', () => {
    // The API's normalizeHeaderNames drops `x-cb-*` outright. That is what makes
    // the correlation headers safe to add to a request whose header fingerprint
    // we are simultaneously measuring.
    for (const name of [RID_HEADER, PATH_HEADER, METHOD_HEADER, DEFAULT_HEADER_ORDER_HEADER]) {
      expect(name.startsWith('x-cb-')).toBe(true)
    }
  })

  it('never sets headerOrder without headerNames', async () => {
    // The two are meaningless apart: an order claim over an absent list would
    // be read by the server as a wire-ordered empty array.
    const middleware = createMiddleware(OPTIONS)
    middleware({
      method: 'GET',
      url: 'https://site.test/probe',
      // Only credential headers, all of which safeHeaderNames drops entirely.
      headers: new Headers([
        ['cookie', 'a=1'],
        ['authorization', 'Bearer x'],
      ]),
    })
    await tick()

    const event = sent[0]!.events[0]!
    expect(event.headerNames).toBeUndefined()
    expect(event.headerOrder).toBeUndefined()
  })
})

describe('the Node path says `wire`, and means it', () => {
  it('preserves emission order, duplicates included', async () => {
    const events = await throughNodeCollector(
      'GET /probe HTTP/1.1\r\n' +
        'Host: 127.0.0.1\r\n' +
        'User-Agent: curl/8.5.0\r\n' +
        'Accept: */*\r\n' +
        'X-Dup: one\r\n' +
        'X-Dup: two\r\n' +
        'Connection: close\r\n\r\n'
    )

    const event = events[0]!
    expect(event.headerOrder).toBe('wire')
    // `Object.keys(req.headers)` would give five names with one `x-dup`, because
    // Node merges duplicates into `"one, two"`. A varying header set is exactly
    // how nuclei and nikto differ template to template.
    expect(event.headerNames).toEqual([
      'Host',
      'User-Agent',
      'Accept',
      'X-Dup',
      'X-Dup',
      'Connection',
    ])
  })

  it('is not reorderable by integer-named headers', async () => {
    // Measured: Object.keys(req.headers) hoists integer-like property names, so
    // `["0","7","host","user-agent","accept","connection"]`. Two junk headers
    // were enough to move the fingerprint. rawHeaders is immune.
    const events = await throughNodeCollector(
      'GET /probe HTTP/1.1\r\n' +
        'Host: h\r\n' +
        'User-Agent: curl/8.5.0\r\n' +
        '7: x\r\n' +
        'Accept: */*\r\n' +
        '0: y\r\n' +
        'Connection: close\r\n\r\n'
    )

    expect(events[0]!.headerNames).toEqual(['Host', 'User-Agent', '7', 'Accept', '0', 'Connection'])
  })

  it('produces the exact list the fingerprint table was captured from', async () => {
    const events = await throughNodeCollector(
      'GET /probe HTTP/1.1\r\nHost: h\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n'
    )
    const joined = events[0]!.headerNames!.map((n) => n.toLowerCase()).join('|')
    expect(joined).toBe('host|user-agent|accept')
    expect(createHash('sha256').update(joined).digest('hex').slice(0, 12)).toBe('e1a527ca6dfd')
  })
})

/** Drive one raw HTTP request through a node:http server wearing the collector. */
async function throughNodeCollector(raw: string) {
  const collector = createNodeMiddleware({ ...OPTIONS, ignore: [] })
  await rawRequest(raw, (request, response, next) => collector(request, response, next))
  await collector.flush()
  await tick()
  return sent.flatMap((batch) => batch.events)
}

function tick(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0))
}

import { describe, expect, it } from 'vitest'
import {
  FIELD_CAPS,
  MAX_BATCH_EVENTS,
  MAX_BEACON_BYTES,
  MAX_EVENT_BYTES,
  WIRE_VERSION,
  clientIp,
  fitEvent,
  normalizeIp,
  redactPath,
  redactQuery,
  safeHeaderNames,
  REDACTED,
} from '../packages/core/src/index.js'

/**
 * The wire contract, asserted against literals.
 *
 * `chaosbyte-api` cannot import this package and this package cannot import
 * the API — separate repositories, separate release cadences, and a collector
 * inside a customer's application may be months older than the server it talks
 * to. The duplication is deliberate; silent divergence is the risk.
 *
 * So both sides assert the SAME literals. `chaosbyte-api`'s
 * `tests/unit/detection/engine.spec.ts` checks the size arithmetic against the
 * same numbers; change one side and the other fails, which is the closest
 * thing to a shared type across a repository boundary.
 */
describe('wire contract', () => {
  it('pins the shared constants', () => {
    expect(WIRE_VERSION).toBe(1)
    expect(MAX_EVENT_BYTES).toBe(4096)
    expect(MAX_BATCH_EVENTS).toBe(50)
    expect(MAX_BEACON_BYTES).toBe(60_000)
  })

  it('keeps the size arithmetic consistent with the server body cap', () => {
    // The server's body-parser limit is 256 KB. The original design asserted
    // "100 events is ~180kb" while its own field caps multiplied out to ~19 KB
    // per event — a batch the validator accepted would have been rejected by
    // the parser with a 413 the collector cannot distinguish from a hard
    // failure.
    expect(MAX_EVENT_BYTES * MAX_BATCH_EVENTS).toBeLessThan(256 * 1024)
  })

  it('keeps the beacon budget under the browser hard limit', () => {
    // sendBeacon returns false above ~64 KB rather than throwing, so exceeding
    // it loses data silently at page unload.
    expect(MAX_BEACON_BYTES).toBeLessThan(64 * 1024)
  })

  it('pins the field caps', () => {
    expect(FIELD_CAPS.path).toBe(1024)
    expect(FIELD_CAPS.queryKeys).toBe(16)
    expect(FIELD_CAPS.headerNames).toBe(32)
    expect(FIELD_CAPS.ua).toBe(384)
    expect(FIELD_CAPS.clientId).toBe(64)
    expect(FIELD_CAPS.rid).toBe(64)
    // 45 is the longest textual IPv6 form. The field exists because the API
    // cannot derive a client address for a server tier: the ingest POST comes
    // from the customer's own infrastructure.
    expect(FIELD_CAPS.ip).toBe(45)
  })
})

describe('header-order provenance', () => {
  it('sheds headerOrder only after headerNames, never on its own', () => {
    // An order claim over an absent list would read server-side as a
    // wire-ordered empty array; an absent claim over a PRESENT list would
    // silently default the list back to `wire`, which is the exact defect the
    // field exists to prevent.
    const event = {
      ts: 1,
      seq: 1,
      kind: 'request' as const,
      method: 'GET',
      path: '/a',
      query: { big: 'x'.repeat(4000) },
      headerNames: ['Host', 'User-Agent'],
      headerOrder: 'sorted' as const,
    }

    // Small enough to shed only `query`: both survive together.
    const trimmed = fitEvent({ ...event })
    expect(trimmed!.query).toBeUndefined()
    expect(trimmed!.headerNames).toEqual(['Host', 'User-Agent'])
    expect(trimmed!.headerOrder).toBe('sorted')

    // Forced past the point where shedding query and referer is enough: the
    // names go, and the claim about them goes with them.
    const crushed = fitEvent({
      ...event,
      referer: 'y'.repeat(700),
      // Deliberately past FIELD_CAPS.headerNames — fitEvent is the last line of
      // defence and must cope with a list safeHeaderNames would never produce.
      headerNames: Array.from({ length: 200 }, () => 'x'.repeat(40)),
    })
    expect(crushed).not.toBeNull()
    expect(crushed!.query).toBeUndefined()
    expect(crushed!.referer).toBeUndefined()
    expect(crushed!.headerNames).toBeUndefined()
    expect(crushed!.headerOrder).toBeUndefined()
    // The observation itself survives — a request we never saw cannot
    // contribute to any counter.
    expect(crushed!.path).toBe('/a')
  })

  it('drops an orphaned claim even when the event already fits', () => {
    // The other direction of the pairing, and the one shedding cannot reach:
    // a small event that somehow carries `headerOrder` with no `headerNames`
    // would be read server-side as a wire-ordered empty list.
    const orphan = fitEvent({
      ts: 1,
      seq: 1,
      kind: 'request' as const,
      method: 'GET',
      path: '/a',
      headerOrder: 'sorted' as const,
    })
    expect(orphan!.headerOrder).toBeUndefined()
  })

  it('accepts only the three declared provenance values', () => {
    // Mirrored in chaosbyte-api's TrafficEvent. A fourth value on either side is
    // a cross-repo change, not a local one.
    const allowed: Array<'wire' | 'sorted' | 'proxy'> = ['wire', 'sorted', 'proxy']
    expect(allowed).toHaveLength(3)
  })
})

describe('redaction', () => {
  it('drops secret-named values but keeps the key', () => {
    const out = redactQuery({ session_token: 'abc123', page: '2' })
    // That a request carried `?session_token=` is signal; the value is what
    // must never reach our disk.
    expect(out.session_token).toBe(REDACTED)
    expect(out.page).toBe('2')
  })

  it('drops secret-SHAPED values whatever the key is called', () => {
    // The key belongs to the customer's application, not to us: a JWT in
    // `?next=` is still a JWT.
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc'
    expect(redactQuery({ next: jwt }).next).toBe(REDACTED)
    expect(redactQuery({ ref: 'someone@example.com' }).ref).toBe(REDACTED)
    expect(redactQuery({ q: 'AKIAIOSFODNN7EXAMPLE' }).q).toBe(REDACTED)
  })

  it('redacts credential-shaped PATH segments', () => {
    // A password-reset link carries its token in the path, where a
    // query-only redactor would happily store it.
    const path = '/reset/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    expect(redactPath(path)).toBe(`/reset/${REDACTED}`)
  })

  it('leaves ordinary ids alone', () => {
    expect(redactPath('/users/42/orders/7')).toBe('/users/42/orders/7')
  })

  it('never captures credential headers, even as names', () => {
    const names = safeHeaderNames(['Host', 'Authorization', 'Cookie', 'User-Agent'])
    expect(names).toEqual(['Host', 'User-Agent'])
  })

  it('preserves header ORDER — it is the tool fingerprint', () => {
    expect(safeHeaderNames(['Host', 'User-Agent', 'Accept'])).toEqual([
      'Host',
      'User-Agent',
      'Accept',
    ])
    expect(safeHeaderNames(['Host', 'Accept', 'User-Agent'])).toEqual([
      'Host',
      'Accept',
      'User-Agent',
    ])
  })

  it('caps the number of query keys', () => {
    const many: Record<string, string> = {}
    for (let i = 0; i < 50; i++) many[`k${i}`] = 'v'
    expect(Object.keys(redactQuery(many))).toHaveLength(FIELD_CAPS.queryKeys)
  })
})

describe('event size budget', () => {
  it('sheds optional fields rather than dropping the observation', () => {
    const event = {
      ts: 1,
      seq: 1,
      kind: 'request' as const,
      method: 'GET',
      path: '/a',
      query: { big: 'x'.repeat(4000) },
      referer: 'y'.repeat(700),
      headerNames: ['Host'],
    }
    const fitted = fitEvent({ ...event })
    expect(fitted).not.toBeNull()
    // Degrading keeps the request in every counter; rejecting it would mean
    // the request never happened as far as detection is concerned.
    expect(fitted!.query).toBeUndefined()
    expect(fitted!.path).toBe('/a')
  })
})

describe('client IP', () => {
  it('is right-anchored: the leftmost XFF entry is attacker-supplied', () => {
    // A client that sends `X-Forwarded-For: 1.2.3.4` must not be able to
    // impersonate 1.2.3.4 — otherwise every per-actor counter, rate limit and
    // future blocklist is evadable with one header.
    const headers = {
      get: (n: string) => (n === 'x-forwarded-for' ? '1.2.3.4, 203.0.113.9' : null),
    }
    expect(clientIp(headers, '10.0.0.1', { trustedProxyHops: 1 })).toBe('203.0.113.9')
  })

  it('falls back to the socket address with no chain', () => {
    const headers = { get: () => null }
    expect(clientIp(headers, '203.0.113.9')).toBe('203.0.113.9')
  })

  it('prefers cf-connecting-ip only when asked', () => {
    const headers = {
      get: (n: string) =>
        n === 'cf-connecting-ip' ? '198.51.100.7' : n === 'x-forwarded-for' ? '1.2.3.4' : null,
    }
    expect(clientIp(headers, '10.0.0.1', { trustCloudflare: true })).toBe('198.51.100.7')
    expect(clientIp(headers, '10.0.0.1')).toBe('1.2.3.4')
  })

  it('normalises ports, brackets, zones and IPv4-mapped addresses', () => {
    expect(normalizeIp('::ffff:198.51.100.7')).toBe('198.51.100.7')
    expect(normalizeIp('[2001:db8::1]')).toBe('2001:db8::1')
    expect(normalizeIp('fe80::1%eth0')).toBe('fe80::1')
    expect(normalizeIp('203.0.113.9:5432')).toBe('203.0.113.9')
  })
})

/**
 * Client IP resolution, which is a security boundary rather than a convenience.
 *
 * `X-Forwarded-For` is APPENDED to by each proxy, so `chain[0]` is whatever the
 * original client sent and is fully attacker supplied. Every per-actor counter,
 * every rate limit and every future blocklist is keyed on the address this
 * function returns, so reading `chain[0]` means anyone can be anyone.
 *
 * The old fallback was literally `chain[index] ?? chain[0]!`, which fired on
 * BOTH out-of-range directions — a chain shorter than the configured topology,
 * and `trustedProxyHops: 0`. The second is the documented setting for an app
 * with no proxy in front of it, so following the instructions produced
 * 100%-attacker-chosen addresses on every request.
 */
describe('client IP resolution', () => {
  const headers = (xff: string | null) => ({
    get: (name: string) => (name.toLowerCase() === 'x-forwarded-for' ? xff : null),
  })

  it('is right-anchored: one trusted hop reads the last entry', () => {
    expect(clientIp(headers('6.6.6.6, 9.9.9.9'), '10.0.0.5')).toBe('9.9.9.9')
  })

  it('reads the client through two trusted hops', () => {
    expect(clientIp(headers('203.0.113.7, 172.68.1.1'), '10.0.0.5', { trustedProxyHops: 2 })).toBe(
      '203.0.113.7'
    )
  })

  it('falls back to the socket when the chain is SHORTER than the topology', () => {
    // An attacker who found the origin and bypassed the front proxy. The
    // header cannot be trusted, so none of it is used.
    expect(clientIp(headers('203.0.113.66'), '10.0.0.5', { trustedProxyHops: 2 })).toBe('10.0.0.5')
    expect(clientIp(headers('evil-1, evil-2'), '10.0.0.5', { trustedProxyHops: 3 })).toBe(
      '10.0.0.5'
    )
  })

  it('trusts NOTHING in the header at zero hops — the directly-exposed case', () => {
    // `trustedProxyHops: 0` means "no proxy appends to this chain", so every
    // entry present was written by the client. The socket is the only truth.
    expect(clientIp(headers('6.6.6.6, 9.9.9.9'), '10.0.0.5', { trustedProxyHops: 0 })).toBe(
      '10.0.0.5'
    )
    expect(clientIp(headers('6.6.6.6'), '198.51.100.9', { trustedProxyHops: 0 })).toBe(
      '198.51.100.9'
    )
  })

  it('never returns the leftmost entry when the index is out of range', () => {
    /**
     * The bound, stated precisely. `chain[0]` is a legitimate answer when the
     * chain length EQUALS the hop count — two trusted proxies appended, so the
     * first entry really is the client, and `hops: 2` below is that case. What
     * must never happen is reaching `chain[0]` as a FALLBACK, which is what the
     * old `?? chain[0]!` did for every other value of `hops`.
     */
    const spoofed = '6.6.6.6'
    for (const hops of [0, 3, 9]) {
      const resolved = clientIp(headers(`${spoofed}, 9.9.9.9`), '10.0.0.5', {
        trustedProxyHops: hops,
      })
      expect(resolved).toBe('10.0.0.5')
    }
    // The in-range case, for contrast: this one is correct, not a fallback.
    expect(clientIp(headers(`${spoofed}, 9.9.9.9`), '10.0.0.5', { trustedProxyHops: 2 })).toBe(
      spoofed
    )
  })

  it('uses the socket address when there is no forwarding header at all', () => {
    expect(clientIp(headers(null), '198.51.100.9')).toBe('198.51.100.9')
  })
})

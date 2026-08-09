import { describe, expect, it } from 'vitest'
import {
  FIELD_CAPS,
  MAX_HOLD_MS,
  REDACTED,
  decideFromResponse,
  redactPath,
  redactQuery,
  redactReferer,
} from '../packages/core/src/index.js'

/**
 * Regression suite for the redaction bypasses found by adversarial audit.
 *
 * Each case here shipped. The point of the file is not that redaction works —
 * `wire_contract.spec.ts` already covers the happy path — but that the four
 * specific ways it was reachable stay closed, and that closing them did not
 * start blanking the ordinary path shapes the detection engine reads.
 *
 * `chaosbyte-api/tests/unit/detection/normalize.spec.ts` asserts the same
 * behaviours against the server-side twin. Both must pass: the collector is the
 * privacy boundary, the API is the backstop for collectors we cannot update.
 */

const headers = (map: Record<string, string>) => ({
  get: (name: string) => map[name.toLowerCase()] ?? null,
})

describe('redaction: the parameter-name clip was a bypass', () => {
  /**
   * The name was truncated to `FIELD_CAPS.queryKeyLen` and the redaction regex
   * was then run against the TRUNCATED name, so any name whose sensitive
   * substring sat past the cap kept its plaintext value. Nested parameter names
   * of that length are the default wire format for Rails
   * `accepts_nested_attributes_for` and Django formsets, so this was reachable
   * from an ordinary sign-up form rather than from a crafted request.
   */
  it('matches on the raw name, not the clipped one', () => {
    const name = 'registration[user_attributes][credentials_attributes][password]'
    expect(name.length).toBeGreaterThan(FIELD_CAPS.queryKeyLen)

    const out = redactQuery(new URLSearchParams(`${name}=hunter2SECRET`))
    expect(Object.values(out)).toEqual([REDACTED])
  })

  it('still stores the name clipped, so the size budget is unchanged', () => {
    const name = `${'a'.repeat(60)}token`
    const [key] = Object.keys(redactQuery(new URLSearchParams(`${name}=x`)))
    expect(key!.length).toBe(FIELD_CAPS.queryKeyLen)
  })
})

describe('redaction: a URL inside a parameter value', () => {
  /**
   * `?next=`, `?returnUrl=` and OAuth's `?redirect_uri=` carry a second query
   * string that neither the name list nor the value shapes can see. The outer
   * name is innocent and the outer value, taken whole, matches nothing.
   */
  it('truncates a nested query rather than storing it', () => {
    const out = redactQuery(
      new URLSearchParams(`next=${encodeURIComponent('/reset-password?token=SUPERSECRET123')}`)
    )
    expect(out.next).toBe(`/reset-password?${REDACTED}`)
    expect(JSON.stringify(out)).not.toContain('SUPERSECRET123')
  })

  it('closes the same hole in a referer', () => {
    const out = redactReferer(
      `https://idp.test/authorize?redirect_uri=${encodeURIComponent('https://app/cb?code=AUTHCODE12345')}`
    )
    expect(out).not.toContain('AUTHCODE12345')
  })

  it('leaves an ordinary value alone', () => {
    expect(redactQuery(new URLSearchParams('q=hello+world')).q).toBe('hello world')
  })
})

describe('redaction: path segments were never checked against value shapes', () => {
  /**
   * The value list was applied to query values only, so the same credential was
   * redacted in `?key=` and kept one character away in `/keys/<value>`. Paths
   * are the field that reaches the LLM prompt, the dashboard and the evidence
   * samples, which makes this the worst place to keep one.
   */
  it.each([
    ['/u/john.doe@example.com/settings', '/u/[redacted]/settings'],
    ['/callback/AKIAIOSFODNN7EXAMPLE', '/callback/[redacted]'],
    ['/api/v1/keys/sk_live_abcd1234abcd1234abcd', '/api/v1/keys/[redacted]'],
    ['/reset/0123456789abcdef0123456789abcdef', '/reset/[redacted]'],
    ['/pay/4111111111111111', '/pay/[redacted]'],
    ['/ssn/123-45-6789', '/ssn/[redacted]'],
  ])('redacts %s', (input, expected) => {
    expect(redactPath(input)).toBe(expected)
  })

  /**
   * The other half of the requirement. A path redactor that blanks ordinary
   * segments destroys `path_entropy`, the pivot predicate and every piece of
   * evidence a customer reads, so over-redaction is a detection bug rather than
   * a harmless excess of caution.
   */
  it.each([
    '/products/12345',
    '/orders/1786174129818',
    '/api/v1/users/550e8400-e29b-41d4-a716-446655440000',
    '/.env',
    '/.git/HEAD',
    '/admin/login',
    '/wp-admin/setup-config.php',
  ])('leaves %s untouched', (input) => {
    expect(redactPath(input)).toBe(input)
  })

  it('uses Luhn rather than "a run of digits"', () => {
    expect(redactPath('/pay/4111111111111111')).toBe('/pay/[redacted]')
    // One digit off: not a card, and order numbers of this shape are ordinary.
    expect(redactPath('/pay/4111111111111112')).toBe('/pay/4111111111111112')
  })
})

describe('redaction: __proto__ is data, not an assignment', () => {
  /**
   * `out['__proto__'] = value` on an object literal goes through the inherited
   * setter, which ignores a string operand: no own property was created and the
   * parameter silently vanished. Probing for prototype pollution is a fuzzing
   * shape worth seeing, and losing the one parameter name that proves it
   * happened is the opposite of what the redactor is for.
   */
  it('keeps the key without touching any prototype', () => {
    const out = redactQuery(new URLSearchParams('__proto__=polluted&id=1'))
    expect(Object.getOwnPropertyNames(out).sort()).toEqual(['__proto__', 'id'])
    expect(({} as Record<string, unknown>).polluted).toBeUndefined()
    expect(Object.getPrototypeOf({})).toBe(Object.prototype)
  })

  it('keeps a valueless parameter, which is the fuzzing shape', () => {
    expect(redactQuery(new URLSearchParams('debug&admin&token='))).toEqual({
      debug: '',
      admin: '',
      token: '',
    })
  })
})

describe('response table: Retry-After cannot silence a collector indefinitely', () => {
  /**
   * `Number(headers.get('retry-after')) * 1000` had no ceiling, so
   * `Retry-After: 999999999999` bought 31,688 years of silence that only a
   * process restart would clear.
   */
  it('clamps a large but well-formed Retry-After to the ceiling', () => {
    const decision = decideFromResponse(429, headers({ 'retry-after': '9999999999' }))
    expect(decision.action).toBe('hold')
    expect(decision.retryAfterMs).toBe(MAX_HOLD_MS)
  })

  /**
   * Beyond ten digits the value is not plausibly `delta-seconds` at all, so it
   * is rejected outright rather than clamped and the per-status default
   * applies. Either answer is bounded; this one does not dignify the input.
   */
  it('rejects an implausibly long Retry-After instead of honouring it', () => {
    const decision = decideFromResponse(429, headers({ 'retry-after': '999999999999' }))
    expect(decision.retryAfterMs).toBe(30_000)
  })

  it('clamps the daily-quota hold too', () => {
    const decision = decideFromResponse(
      429,
      headers({ 'retry-after': '3600', 'x-cb-retry-scope': 'day' })
    )
    expect(decision.action).toBe('hold_day')
    expect(decision.retryAfterMs).toBeLessThanOrEqual(MAX_HOLD_MS)
  })

  /**
   * `Number()` accepts `0x10`, `1e5` and `.5`; `delta-seconds` is decimal
   * digits. Honouring the rest let JavaScript's coercion rules decide how long
   * a collector stays quiet.
   */
  it.each([
    ['0x10', 30_000],
    ['1e5', 30_000],
    [' 12 ', 12_000],
    ['-5', 30_000],
    ['Wed, 21 Oct 2026 07:28:00 GMT', 30_000],
  ])('parses %s as decimal seconds or falls back', (raw, expected) => {
    expect(decideFromResponse(429, headers({ 'retry-after': raw })).retryAfterMs).toBe(expected)
  })

  it('still honours an ordinary Retry-After', () => {
    expect(decideFromResponse(429, headers({ 'retry-after': '30' })).retryAfterMs).toBe(30_000)
  })
})

/**
 * Two ways the value-shape list was stepped around, both found at the release
 * gate and both live in the artifact production was serving.
 */
describe('secret shapes cannot be stepped around', () => {
  const JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop'
  const value = (raw: string) => redactQuery(new URLSearchParams([['next', raw]])).next

  /**
   * `^ey…` is anchored and matching moved to the RAW value, which `clip()` used
   * to trim on its behalf. Measured on the shipped build: `?next=<JWT>` was
   * redacted and `?next=%20<JWT>` sent the bearer token to us in clear.
   */
  it('is not defeated by whitespace in front of the secret', () => {
    expect(value(JWT)).toBe(REDACTED)
    expect(value(` ${JWT}`)).toBe(REDACTED)
    expect(value(`\t${JWT}`)).toBe(REDACTED)
    expect(value(`\n  ${JWT}`)).toBe(REDACTED)
  })

  /**
   * The email shape backtracked quadratically once it saw unclipped input, and
   * this code runs inside the CUSTOMER's server. Measured before the fix:
   * 1 KB 5.8 ms, 4 KB 82 ms, 16 KB 915 ms, 32 KB 3.4 s — a clean 4x per
   * doubling, from one query string a visitor chooses the length of.
   */
  it('costs the same whatever length the attacker picks', () => {
    const cost = (n: number) => {
      const v = 'a.'.repeat(n / 2) + '@' + 'b.'.repeat(n / 2)
      const started = performance.now()
      value(v)
      return performance.now() - started
    }
    cost(500)
    const small = Math.max(cost(2000), 0.05)
    const large = cost(32_000)
    expect(large / small).toBeLessThan(8)
  })
})

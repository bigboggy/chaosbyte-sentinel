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

/**
 * A VALUE CAN BE A DOCUMENT. Measured before this: 17 of 17 structured canaries
 * left the machine, because REDACT_KEY reads the parameter's NAME and
 * REDACT_VALUE matches the value against secret SHAPES, and neither sees a
 * secret that is a FIELD.
 */
describe('secrets nested inside a structured value', () => {
  const C = 'CB_PRIVACY_CANARY_7f3a91'
  const value = (raw: string) => redactQuery(new URLSearchParams([['data', raw]])).data

  const carriers: Array<[string, string]> = [
    ['plain object', `{"username":"alice","password":"${C}"}`],
    ['nested object', `{"user":{"credentials":{"password":"${C}"}}}`],
    ['array of objects', `[{"token":"${C}"},{"ok":1}]`],
    ['sensitive key over an array', `{"tokens":["${C}","b"]}`],
    ['eight deep', `{"a":{"b":{"c":{"d":{"e":{"api_key":"${C}"}}}}}}`],
    ['duplicate keys', `{"password":"safe","password":"${C}"}`],
    ['escaped json in a string', `{"payload":"{\\"secret\\":\\"${C}\\"}"}`],
    ['url-encoded', encodeURIComponent(`{"password":"${C}"}`)],
    ['double url-encoded', encodeURIComponent(encodeURIComponent(`{"password":"${C}"}`))],
    ['mixed case key', `{"PassWord":"${C}"}`],
    ['whitespace around key', `{  "password"  :  "${C}"  }`],
    ['mixed primitives', `{"n":1,"b":true,"z":null,"authorization":"${C}"}`],
    ['form-encoded blob', `password=${C}&user=alice`],
    ['prefixed json', `prefix{"password":"${C}"}`],
    ['ssn', `{"ssn":"${C}"}`],
    ['card', `{"card":"${C}"}`],
    ['refresh_token', `{"refresh_token":"${C}"}`],
  ]

  it.each(carriers)('does not forward the canary: %s', (_name, raw) => {
    expect(value(raw)).not.toContain(C)
  })

  /**
   * MALFORMED IS NOT INNOCENT — a truncated document is exactly where a secret
   * sits unexamined, and it is one character from valid.
   */
  it('redacts a structured value it cannot parse', () => {
    expect(value(`{"password":"${C}"`)).toBe(REDACTED)
    expect(value(`{"a":[1,2,`)).toBe(REDACTED)
  })

  /** And the evidence a customer is paying for must survive intact. */
  it('leaves ordinary structured telemetry alone', () => {
    expect(value('{"status":"open","page":2}')).toBe('{"status":"open","page":2}')
    expect(value('[1,2,3]')).toBe('[1,2,3]')
    expect(value('{"a":{"b":{"c":"d"}}}')).toBe('{"a":{"b":{"c":"d"}}}')
    expect(value('hello world')).toBe('hello world')
  })

  /**
   * The inspection runs inside the customer's process on a string the visitor
   * sizes, so its cost must not follow that size.
   */
  it('costs the same whatever size the value is', () => {
    const cost = (n: number) => {
      const v = `{"x":"${'a'.repeat(n)}"}`
      const started = performance.now()
      value(v)
      return performance.now() - started
    }
    const best = (n: number) => Math.min(cost(n), cost(n), cost(n))
    best(1000)
    const small = Math.max(best(2000), 0.05)
    const large = best(256_000)
    expect(large / small).toBeLessThan(8)
  })
})

/**
 * A PATH SEGMENT IS EVIDENCE OR IT IS A CREDENTIAL. Measured before the rule
 * below, 9 of 11 credential shapes reached storage, the LLM prompt and outbound
 * alert bodies intact.
 */
describe('credential-shaped path segments', () => {
  const hidden: Array<[string, string]> = [
    ['short hex under a named parent', '/reset/a1b2c3d4e5f6g7h8'],
    ['padded base64', '/verify/dGhpc2lzYXNlY3JldA=='],
    ['jwt-like', '/cb/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig'],
    ['mixed-class random', '/invite/Xk9mQ2vB7pLz'],
    ['long hex', '/t/deadbeefdeadbeefdeadbeefdeadbeef'],
    ['short word under /pw', '/pw/hunter2'],
    ['short token under /token', '/token/abc123'],
    ['short secret under /auth', '/auth/s3cr3t'],
    ['magic link', '/magic/6c9f2a1etoksecretmagic'],
    ['uuid under a named parent', '/reset/3f2504e0-4f89-11d3-9a0c-0305e82c3301'],
    ['query smuggled into a segment', '/f/report.pdf?sig=abc'],
  ]

  it.each(hidden)('hides %s', (_name, path) => {
    expect(redactPath(path)).toContain(REDACTED)
  })

  /**
   * The other half, and the one that makes the rule worth having: the product's
   * entire output is which paths were probed.
   */
  const kept = [
    '/admin/login',
    '/api/users',
    '/wp-admin',
    '/reset-password',
    '/download/abc123',
    '/.git/config',
    '/api/v1/orders',
    '/phpinfo.php',
    '/.well-known/security.txt',
    '/blog/why-we-rebuilt-search',
    '/users/42/settings',
    '/config.php.bak',
    '/api/v1/users/550e8400-e29b-41d4-a716-446655440000',
    // A named parent is a hint, not a licence to blank the next word.
    '/auth/login',
    '/auth/callback',
    '/verify/email',
  ]

  it.each(kept)('keeps the evidence in %s', (path) => {
    expect(redactPath(path)).toBe(path)
  })
})

/**
 * REDACTION MUST NOT BECOME AN EVASION.
 *
 * The path rule above was measured suppressing the very evidence the product
 * reports: `/keys/backup.sql` became `/keys/[redacted]`, the sensitive-path
 * table missed it, and a 16-request sweep under `/keys/` fell from
 * 60/critical/FIRED to 0/info/silent. A matrix suffix did the same to any word:
 * `;a1b2c3` glued on made the segment look opaque and a 40-word sweep lost
 * `path_entropy`, 56.6 -> 30. Both were a free hiding place.
 */
describe('the path rule cannot be used to hide from the detector', () => {
  it.each([
    ['a filename under a credential-named parent', '/keys/backup.sql'],
    ['a dotfile under one', '/token/.env'],
    ['a php file under one', '/secret/config.php'],
  ])('keeps %s', (_name, path) => {
    expect(redactPath(path)).toBe(path)
  })

  it.each([
    ['/.env;jsessionid=abc', '/.env'],
    ['/admin;foo=bar', '/admin'],
    ['/wordlist;a1b2c3', '/wordlist'],
  ])('drops the matrix suffix of %s', (path, expected) => {
    expect(redactPath(path)).toBe(expected)
  })

  /** And none of that may weaken the redaction it sits next to. */
  it.each([
    ['/pw/hunter2'],
    ['/token/abc123'],
    ['/reset/a1b2c3d4e5f6g7h8'],
    ['/keys/AKIAIOSFODNN7EXAMPLE'],
  ])('still hides %s', (path) => {
    expect(redactPath(path)).toContain(REDACTED)
  })
})

/** An encoded directory name is still that directory name. */
describe('the parent rule is not defeated by encoding the parent', () => {
  it.each(['/pw/hunter2', '/%2570w/hunter2', '/%70w/hunter2', '/%74oken/abc123'])(
    'hides the child of %s',
    (path) => {
      expect(redactPath(path)).toContain(REDACTED)
    }
  )

  it.each(['/auth/login', '/verify/email', '/keys/backup.sql'])('still keeps %s', (path) => {
    expect(redactPath(path)).toBe(path)
  })
})

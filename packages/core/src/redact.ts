import { FIELD_CAPS, MAX_EVENT_BYTES, type TrafficEvent } from './types.js'
import { byteLength, guard, safeStringify } from './guard.js'

/**
 * Redaction and size discipline, applied BEFORE anything is queued.
 *
 * The ordering is the whole point. A secret that reaches the queue has left
 * the customer's process boundary in our buffer; a secret that reaches the
 * wire has left their infrastructure. Neither is recoverable by redacting
 * later, so redaction happens at the moment of capture and the server applies
 * the same rules again as a superset — a collector inside a customer's
 * application is code we do not control and cannot update on our own schedule.
 */

/**
 * Parameter names whose VALUES are dropped.
 *
 * Substring-matched and deliberately broad: `csrf_token`, `access_token` and
 * `tokenId` must all match. The asymmetry is intentional — a false positive
 * costs one parameter of detection signal, a false negative writes somebody's
 * session token to our disk.
 */
const REDACT_KEY = /pass|pwd|token|secret|key|auth|session|sid|card|ssn|cvv|otp|code|signature|sig/i

/**
 * Value shapes that are secrets whatever the parameter is called.
 *
 * The name-based list cannot catch these: the name belongs to the customer's
 * application, not to us. A JWT in `?next=` is still a JWT.
 */
const REDACT_VALUE: RegExp[] = [
  /^ey[A-Za-z0-9_-]{10,}\./,
  /^[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/,
  /\b(sk|pk|rk)_(live|test)_[A-Za-z0-9]{16,}\b/i,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
  /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/,
]

/** Path segments that are a credential rather than a resource id. */
const SECRET_SEGMENT = /^(ey[A-Za-z0-9_-]{10,}\.|[A-Za-z0-9_-]{40,}$)/

export const REDACTED = '[redacted]'

/** Headers that must never be captured at all, at any tier. */
export const NEVER_CAPTURE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-csrf-token',
  'x-xsrf-token',
])

export function clip(value: unknown, max: number): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  if (!trimmed) return undefined
  return trimmed.length > max ? trimmed.slice(0, max) : trimmed
}

function isSecretValue(value: string): boolean {
  for (const pattern of REDACT_VALUE) {
    if (pattern.test(value)) return true
  }
  return false
}

/**
 * Redact secret-shaped path segments.
 *
 * A password-reset link is `/reset/<40-char-token>` — the credential is in the
 * path, and a query-only redactor would happily store it. Numeric and uuid ids
 * are left alone: they are not secrets, and the detection engine collapses
 * them anyway.
 */
export function redactPath(path: string): string {
  if (path.indexOf('/') === -1) return path
  const parts = path.split('/')
  for (let i = 0; i < parts.length; i++) {
    const segment = parts[i]
    if (segment && SECRET_SEGMENT.test(segment)) parts[i] = REDACTED
  }
  return parts.join('/')
}

/**
 * Redact a query string.
 *
 * The KEY is always kept, even when the value is dropped: that a request
 * carried `?token=` is signal, and the value is the part that must not exist
 * here.
 */
export function redactQuery(
  input: Record<string, string> | URLSearchParams
): Record<string, string> {
  const out: Record<string, string> = {}
  let count = 0

  const entries: Iterable<[string, string]> =
    input instanceof URLSearchParams ? input.entries() : Object.entries(input)

  for (const [rawKey, rawValue] of entries) {
    if (count >= FIELD_CAPS.queryKeys) break
    const key = clip(rawKey, FIELD_CAPS.queryKeyLen)
    if (!key) continue
    // An empty value keeps its KEY, per the contract above. `clip` returns
    // undefined for `''`, and skipping on that dropped the key too — so
    // `?debug&admin&token=` arrived as `{}`. Valueless-parameter probing is a
    // standard fuzzing shape and precisely what `param_fuzzing` counts.
    const value = clip(rawValue, FIELD_CAPS.queryValueLen)
    out[key] =
      value === undefined ? '' : REDACT_KEY.test(key) || isSecretValue(value) ? REDACTED : value
    count++
  }

  return out
}

/**
 * Redact a Referer.
 *
 * A Referer is a whole URL, and `redactPath` alone is the wrong tool for one:
 * it splits on `/` and tests each segment against `SECRET_SEGMENT`, so a query
 * string — which lives inside the last segment and contains `?`, `=` and `&`,
 * none of them in that character class — can never match. All three collectors
 * fed the raw header through `redactPath` and shipped
 * `…/reset-password?token=SUPERSECRET123` verbatim.
 *
 * That is the highest-value secret the browser hands out unasked. A user lands
 * on a password-reset or magic-link URL, the page loads any cross-origin
 * sub-resource, and the default `strict-origin-when-cross-origin` policy sends
 * the full URL to same-origin requests — which is what a first-party
 * instrumented app is making.
 *
 * The origin and path shape are kept because that is the referer's entire
 * detection value; only the parts that can hold a credential are rewritten.
 */
export function redactReferer(value: string): string {
  // Fragments never reach a server, but a browser-tier referer is read from
  // `document.referrer`/`location.href`, where they do exist.
  const hash = value.indexOf('#')
  const withoutHash = hash === -1 ? value : value.slice(0, hash)

  const mark = withoutHash.indexOf('?')
  if (mark === -1) return redactPath(withoutHash)

  const head = redactPath(withoutHash.slice(0, mark))
  const rawQuery = withoutHash.slice(mark + 1)
  if (!rawQuery) return head

  // Reuse the query redactor rather than a second policy: two lists of secret
  // parameter names would drift, and the one that drifts is the one that leaks.
  let redacted: Record<string, string>
  try {
    redacted = redactQuery(new URLSearchParams(rawQuery))
  } catch {
    // Unparseable query: it cannot be inspected, so it cannot be kept.
    return head
  }

  const parts: string[] = []
  for (const key in redacted) parts.push(`${key}=${redacted[key]}`)
  return parts.length === 0 ? head : `${head}?${parts.join('&')}`
}

/** Header names only — never values. Sensitive names are dropped entirely. */
export function safeHeaderNames(names: Iterable<string>): string[] {
  const out: string[] = []
  for (const raw of names) {
    if (out.length >= FIELD_CAPS.headerNames) break
    const name = clip(raw, FIELD_CAPS.headerNameLen)
    if (!name) continue
    // The ORDER of a sensitive header still leaks nothing, but omitting it
    // avoids any argument about whether we "capture" it at all.
    if (NEVER_CAPTURE_HEADERS.has(name.toLowerCase())) continue
    out.push(name)
  }
  return out
}

/**
 * Shrink an event until it fits the per-event byte budget.
 *
 * Optional fields are shed in ascending order of signal value: `query` is
 * largest, `referer` is rarely load-bearing, `headerNames` goes last because
 * it is the tool fingerprint. Degrading the event keeps the observation;
 * rejecting it means the request never happened as far as every counter is
 * concerned.
 *
 * `headerOrder` is not in the shed list at all. It is not a field with a value
 * of its own — it is a claim ABOUT `headerNames` — so it leaves in the same step
 * as the thing it describes rather than in a step of its own. Both directions of
 * the pairing are failures: `headerOrder` without `headerNames` reads
 * server-side as a wire-ordered empty list, and `headerNames` without
 * `headerOrder` silently defaults back to `wire` over a list that may be
 * alphabetised, which is the exact defect the field was added to prevent.
 * Ordering the two entries in a list does not achieve this, because shedding
 * stops the moment the event fits.
 *
 * Returns null only when even a path-truncated event will not fit, which
 * requires a pathological input.
 */
export const fitEvent = guard(
  'redact.fitEvent',
  (event: TrafficEvent): TrafficEvent | null => {
    // Enforced unconditionally, not only on the shedding path: an orphaned
    // claim is wrong however it got that way.
    if (event.headerNames === undefined) delete event.headerOrder

    if (sizeOf(event) <= MAX_EVENT_BYTES) return event

    const shed: Array<keyof TrafficEvent> = ['query', 'referer', 'headerNames']
    for (const field of shed) {
      if (event[field] === undefined) continue
      delete event[field]
      if (field === 'headerNames') delete event.headerOrder
      if (sizeOf(event) <= MAX_EVENT_BYTES) return event
    }

    // Guarded rather than bare, and the hostile-globals suite is why: reading
    // `event.path` here invokes a property getter, and a host that hands us an
    // object with a throwing getter would otherwise escape every try/catch
    // inside `sizeOf`. `safeStringify` protects the serialisation, not the
    // property access.
    event.path = event.path.slice(0, 256)
    return sizeOf(event) <= MAX_EVENT_BYTES ? event : null
  },
  null
)

function sizeOf(event: TrafficEvent): number {
  const json = safeStringify(event)
  return json === null ? Number.POSITIVE_INFINITY : byteLength(json)
}

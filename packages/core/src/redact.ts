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
/**
 * Parameter NAMES whose value is never worth keeping.
 *
 * Measured additions, not guesses. Driven against the built collector and this
 * backstop with 45 real parameter shapes, every one of these arrived and was
 * persisted IN CLEAR before they were added:
 *
 *   pin  cc  credentials  creds  bearer  jwt  security_answer  phone  tel
 *   dob  birthdate  iban  account_number  routing  national_id  passport
 *
 * `cc` and `pin` are the sharp ones: the list already had `card` and `cvv`, so
 * it reads as though payment data were covered, and `looksLikeCard` is
 * Luhn-checked so a non-Luhn card REFERENCE sails through as well. Observed on
 * the wire: {"query":{"pin":"4821"}} and {"query":{"cc":"CCPLAINVALUE123"}}.
 *
 * `cc` and `pin` are anchored or boundary-bound rather than substring-matched,
 * because bare `cc` inside a substring test would blank `account`, `success`
 * and every other innocent name containing those letters.
 *
 * This list is necessarily incomplete — it is a name heuristic over a
 * namespace the customer owns. It is the first of three layers: the value
 * shapes in REDACT_VALUE catch what the name does not, and the collector runs
 * the same two before anything is sent.
 */
const REDACT_KEY =
  /pass|pwd|token|secret|key|auth|session|sid|card|ssn|cvv|otp|code|signature|sig|^cc$|_cc$|\bcc_|^pin$|_pin$|\bpin_|credential|\bcreds?\b|bearer|jwt|iban|swift|routing|account_number|accountnumber|sort_code|security_answer|securityanswer|mothers_maiden|maiden|passport|national_id|nationalid|tax_id|taxid|nino|\bdob\b|birthdate|birth_date|\bphone\b|telephone|\btel\b|mobile_number/i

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
  /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/,
  /\b\d{3}-\d{2}-\d{4}\b/,
]

/**
 * Digit runs that could be a payment card, checked with Luhn before redacting.
 *
 * A bare "13 to 19 digits" rule would blank order numbers, timestamps in
 * milliseconds and database ids, all of which are ordinary path and parameter
 * content and all of which the detection engine reads. Luhn costs a few
 * microseconds and takes the false-positive rate on those to roughly one in
 * ten, so the rule can be applied everywhere rather than only where a
 * `card`-shaped parameter name already gave the game away.
 */
const DIGIT_RUN = /\b(?:\d[ -]?){12,18}\d\b/g

function looksLikeCard(value: string): boolean {
  DIGIT_RUN.lastIndex = 0
  for (let match = DIGIT_RUN.exec(value); match !== null; match = DIGIT_RUN.exec(value)) {
    const digits = match[0].replace(/[ -]/g, '')
    if (digits.length < 13 || digits.length > 19) continue
    let sum = 0
    let double = false
    for (let i = digits.length - 1; i >= 0; i--) {
      let digit = digits.charCodeAt(i) - 48
      if (double) {
        digit *= 2
        if (digit > 9) digit -= 9
      }
      sum += digit
      double = !double
    }
    if (sum % 10 === 0) return true
  }
  return false
}

/**
 * Path segments that are a credential rather than a resource id.
 *
 * The 40-character arm stays where it is deliberately. Lowering it is the
 * obvious way to catch a 32-hex reset token and it is the wrong one: ordinary
 * article slugs reach the mid-thirties, and blanking those would take the path
 * shape out of `path_entropy` and out of the evidence a customer reads. The
 * hex arm is separate and anchored instead — `crypto.randomBytes(16).toString('hex')`
 * is the common reset-token shape and no slug is 32 unbroken hex characters.
 */
const SECRET_SEGMENT = /^(ey[A-Za-z0-9_-]{10,}\.|[A-Za-z0-9_-]{40,}$|[a-f0-9]{32,}$)/i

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

/**
 * How much of a value the secret shapes may look at.
 *
 * Matching moved from the CLIPPED value to the RAW one so a secret sitting past
 * the clip point could still be caught. Raw also means untrimmed and unbounded,
 * and both of those bit:
 *
 *   UNTRIMMED — the two highest-value shapes are `^`-anchored, so one leading
 *   space defeated them. Measured on the shipped build: `?next=<JWT>` redacted,
 *   `?next=%20<JWT>` transmitted the bearer token verbatim.
 *
 *   UNBOUNDED — the email shape backtracked quadratically on a long value.
 *   Measured against the same input: 1 KB 5.8 ms, 4 KB 82 ms, 16 KB 915 ms,
 *   32 KB 3.4 s, a clean 4x per doubling. That runs inside the CUSTOMER's Node
 *   process, so one crafted query string froze their whole server. The build
 *   before this diff clipped first and stayed flat at ~0.2 ms.
 *
 * The email shape is now unambiguous as well, so the bound is belt to its
 * braces rather than the only thing holding the cost down.
 */
const SECRET_SCAN_MAX = 2048

function isSecretValue(value: string): boolean {
  const trimmed = value.trim()
  const scanned = trimmed.length > SECRET_SCAN_MAX ? trimmed.slice(0, SECRET_SCAN_MAX) : trimmed
  for (const pattern of REDACT_VALUE) {
    if (pattern.test(scanned)) return true
  }
  return looksLikeCard(scanned)
}

/**
 * A value that carries a URL of its own.
 *
 * `?next=`, `?returnUrl=`, `?continue=` and OAuth's `?redirect_uri=` are the
 * standard shapes on every login and SSO page, and what they carry back is
 * routinely a one-time token or an authorization code. Neither list above can
 * see it: the outer NAME is innocent and the outer VALUE, taken whole, matches
 * no secret shape — so `?next=/reset-password?token=SUPERSECRET123` was stored
 * verbatim, which is the exact string `redactReferer` exists to prevent one
 * level up.
 *
 * Truncated at the separator rather than parsed and recursively redacted. The
 * nested query is not necessarily URL-shaped, may be encoded more than once,
 * and every additional decode is another chance to be wrong in the direction
 * that keeps the secret. What survives — `/reset-password?[redacted]` — still
 * says a reset flow was involved, which is all any scorer reads from it.
 */
const NESTED_QUERY = /(\?|%3f)/i

function truncateNestedQuery(value: string): string | null {
  const match = NESTED_QUERY.exec(value)
  if (!match) return null
  return `${value.slice(0, match.index)}?${REDACTED}`
}

/**
 * Redact secret-shaped path segments.
 *
 * A password-reset link is `/reset/<40-char-token>` — the credential is in the
 * path, and a query-only redactor would happily store it. Numeric and uuid ids
 * are left alone: they are not secrets, and the detection engine collapses
 * them anyway.
 */
/* -------------------------------------------------------------------------- */
/* Credential-shaped path segments                                             */
/* -------------------------------------------------------------------------- */

/**
 * A PATH SEGMENT IS EVIDENCE OR IT IS A CREDENTIAL, and the difference is
 * decidable from two things: what the segment before it calls it, and whether
 * it carries any information a person would recognise.
 *
 * `SECRET_SEGMENT` alone tested JWT prefixes, 40+ character runs and 32+ hex,
 * which is the long tail and not the common case. Measured before this, 9 of 11
 * credential shapes reached storage, the LLM prompt and outbound alert bodies
 * intact: `/reset/a1b2c3d4e5f6g7h8`, `/pw/hunter2`, `/token/abc123`,
 * `/auth/s3cr3t`, `/invite/Xk9mQ2vB7pLz`, a UUID, a padded base64 blob and a
 * magic-link token among them.
 *
 * THE RULE IS DELIBERATELY NOT "REDACT ANYTHING LONG". The product's whole
 * output is which paths were probed — `/admin/login`, `/wp-admin`, `/.git/config`,
 * `/config.php.bak` — and a redactor that eats those has removed the finding
 * along with the secret. So the same 12 evidence paths that passed before still
 * pass unchanged.
 */

/** Segments whose CHILD is a credential by convention, not by shape. */
const SECRET_PARENT =
  /^(tokens?|auth|authorize|oauth|sso|key|keys|apikey|secret|secrets|pw|password|passwd|reset|invite|invitation|magic|verify|confirm|activate|activation|unsubscribe|session|sessions|otp|nonce|signature|sig)$/i

/**
 * A named parent is a strong hint, not a licence to blank the next word.
 * `/auth/login`, `/auth/callback` and `/verify/email` are routes and are the
 * evidence; `/pw/hunter2` and `/token/abc123` are not. The discriminator is
 * whether the child looks like a word: lowercase letters only and short.
 */
/** Up to two decode rounds, for NAME COMPARISON only. Never stored. */
function decodeSegmentName(segment: string | undefined): string | undefined {
  if (!segment || !segment.includes('%')) return segment
  let current = segment
  for (let round = 0; round < 2; round++) {
    let next: string
    try {
      next = decodeURIComponent(current)
    } catch {
      break
    }
    if (next === current) break
    current = next
  }
  return current
}

function looksLikeRouteName(segment: string): boolean {
  if (segment.length < 16 && /^[a-z][a-z-]*$/.test(segment)) return true
  /**
   * A FILENAME IS NEVER THE SECRET — it is the thing being probed.
   *
   * Without this the parent rule blanked exactly the evidence the product
   * exists to report: `/keys/backup.sql` became `/keys/[redacted]`, the
   * sensitive-path table missed it, and a 16-request sweep under `/keys/` went
   * from 60/critical/FIRED to 0/info/silent. Redaction had turned into an
   * evasion primitive — an attacker only had to prefix their probe with a
   * directory named `keys` or `token` to disappear.
   *
   * A leading dot (`.env`, `.git`) or a short alphabetic extension
   * (`backup.sql`, `config.php`) is a filename. `hunter2` and `abc123` are not,
   * and stay redacted. The value SHAPES still run afterwards either way, so a
   * credential that happens to contain a dot is still caught.
   */
  return (
    segment.length < 40 &&
    /^\.?[a-z0-9][a-z0-9_-]*(\.[a-z0-9]{1,8})+$|^\.[a-z][a-z0-9-]*$/.test(segment)
  )
}

// At least one a-f, or this also matches a 16-digit card number and pre-empts
// the Luhn check that exists to tell cards from order numbers.
const HEX_SEGMENT = /^(?=.*[a-f])[0-9a-f]{16,}$/i
const BASE64_PADDED = /^[A-Za-z0-9+/_-]{16,}={1,2}$/

/** Alternations between digits and letters — random tokens have many, words none. */
function classTransitions(segment: string): number {
  let transitions = 0
  for (let i = 1; i < segment.length; i++) {
    const previous = /[0-9]/.test(segment[i - 1]!)
    const current = /[0-9]/.test(segment[i]!)
    if (previous !== current) transitions++
  }
  return transitions
}

/**
 * Does this segment carry information, or is it an opaque handle?
 *
 * `why-we-rebuilt-search` is 21 characters and stays: no digits, no case
 * mixing, no alternation. `Xk9mQ2vB7pLz` is 12 and goes: all three classes.
 */
const UUID_SEGMENT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function looksOpaque(segment: string): boolean {
  /**
   * A CANONICAL UUID IS A RESOURCE ID AND STAYS. `/api/v1/users/<uuid>` is the
   * ordinary REST shape, the id is not a secret, and `normalizePath` collapses
   * it anyway — the collector's own spec pins this and it is a product decision,
   * not an oversight. Without the exemption the digit/letter alternation rule
   * below eats every UUID in the corpus.
   *
   * A UUID that IS a credential arrives under a parent that says so —
   * `/reset/<uuid>`, `/invite/<uuid>`, `/magic/<uuid>` — and SECRET_PARENT
   * catches those before this function runs. THE RESIDUAL, stated rather than
   * hidden: a share token like `/s/<uuid>`, whose parent names nothing, is
   * kept. Closing it means either redacting resource ids or maintaining a list
   * of every customer's share route, and neither is worth the evidence it costs.
   */
  if (UUID_SEGMENT.test(segment)) return false

  /**
   * A UUID IS NOT REDACTED HERE, deliberately. `/api/v1/users/<uuid>` is the
   * canonical REST shape and the id is not a secret — the existing spec pins
   * that, and `normalizePath` collapses it anyway. A UUID that IS a credential
   * arrives as `/reset/<uuid>` or `/invite/<uuid>`, where SECRET_PARENT catches
   * it. What is left uncovered is a share token under a parent that names
   * nothing, e.g. `/s/<uuid>`; that is the price of keeping resource ids
   * legible and it is stated rather than hidden.
   */
  if (HEX_SEGMENT.test(segment)) return true
  if (segment.length >= 16 && BASE64_PADDED.test(segment)) return true
  if (segment.length < 12) return false
  if (classTransitions(segment) >= 4) return true
  return /[a-z]/.test(segment) && /[A-Z]/.test(segment) && /[0-9]/.test(segment)
}

export function redactPath(path: string): string {
  if (path.indexOf('/') === -1) return path
  const parts = path.split('/')
  for (let i = 0; i < parts.length; i++) {
    let segment = parts[i]
    if (!segment) continue

    /**
     * A QUERY STRING HIDING INSIDE A PATH SEGMENT. `redactPath` splits on '/',
     * so `/f/report.pdf?sig=…` puts the whole query in the last segment, where
     * none of the tests below can see it — the same blind spot `redactReferer`
     * exists to cover, reached by a different route.
     */
    const queryAt = segment.search(/[?#]|%3f|%23/i)
    if (queryAt !== -1) {
      segment = `${segment.slice(0, queryAt)}?${REDACTED}`
      parts[i] = segment
      continue
    }

    /**
     * A MATRIX SUFFIX IS NOT PART OF THE NAME. `/.env;jsessionid=abc` is a
     * request for `/.env`, and `;a1b2c3` glued to any word made `looksOpaque`
     * fire on the join — measured, a 40-word sweep lost `path_entropy` and fell
     * from 56.6 to 30 purely because the paths had been blanked. Dropping the
     * suffix before judging the segment keeps the name legible and takes the
     * evasion with it.
     */
    const matrixAt = segment.indexOf(';')
    if (matrixAt > 0) {
      segment = segment.slice(0, matrixAt)
      parts[i] = segment
    }

    // Named by its parent: `/pw/hunter2` is a credential, `/auth/login` is a
    // route. See SECRET_PARENT.
    /**
     * The parent is tested DECODED. `/%2570w/hunter2` is `/pw/hunter2`, and
     * matching the literal spelling let an encoded directory name carry the
     * child past the rule. Decoding only for the TEST keeps the stored path as
     * it arrived, which is the same split the server-side classifier makes.
     */
    const parent = i > 0 ? decodeSegmentName(parts[i - 1]) : undefined
    if (parent && SECRET_PARENT.test(parent) && !looksLikeRouteName(segment)) {
      parts[i] = REDACTED
      continue
    }

    if (looksOpaque(segment)) {
      parts[i] = REDACTED
      continue
    }
    // The VALUE shapes apply here too. They were applied to query values only,
    // so a credential was protected in `?key=` and stored in the clear one
    // character away in `/keys/<same value>` — `/u/john.doe@example.com`,
    // `/callback/AKIAIOSFODNN7EXAMPLE` and `/api/v1/keys/sk_live_…` all
    // survived, and paths are the one field that reaches the LLM prompt, the
    // dashboard and the evidence samples.
    if (SECRET_SEGMENT.test(segment) || isSecretValue(segment)) parts[i] = REDACTED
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
/* -------------------------------------------------------------------------- */
/* Structured values                                                           */
/* -------------------------------------------------------------------------- */

/**
 * A VALUE CAN BE A DOCUMENT, and until now nothing looked inside one.
 *
 * `REDACT_KEY` reads the parameter's name and `REDACT_VALUE` matches the value
 * against secret SHAPES. Neither sees a secret that is a FIELD of the value:
 * `?data={"username":"alice","password":"…"}` has an innocent name and a value
 * matching no shape, so it was forwarded verbatim. Measured before this: 17 of
 * 17 structured canaries left the machine, including plain objects, arrays of
 * objects, eight-deep nesting, escaped JSON, and URL- and double-URL-encoded
 * forms.
 *
 * Passing a query value as JSON is not exotic — it is how filters, table state
 * and SPA route params are routinely carried.
 *
 * THE INSPECTION MUST NOT BECOME THE VULNERABILITY. This runs inside the
 * customer's own process, on a string the visitor chooses the size and shape
 * of, so every dimension is bounded: bytes before parsing, depth and node
 * count while walking, and two decode rounds rather than a loop. Anything past
 * a bound is redacted rather than explored, because "too big to check" and
 * "safe" are not the same claim.
 */
const STRUCTURED_MAX_BYTES = 8192
const STRUCTURED_MAX_DEPTH = 8
const STRUCTURED_MAX_NODES = 512

/** `{` or `[` first, ignoring leading space. Cheap enough to run on everything. */
function looksStructured(value: string): boolean {
  const first = value.trimStart()[0]
  return first === '{' || first === '['
}

/**
 * Up to two `decodeURIComponent` rounds.
 *
 * One covers `?data=%7B%22password%22…`, two cover the double-encoded form a
 * proxy or a client-side router produces. Two rather than "until it stops
 * changing", because that loop is a decompression bomb with extra steps.
 */
function decodeCandidates(raw: string): string[] {
  const out = [raw]
  let current = raw
  for (let round = 0; round < 2; round++) {
    if (!current.includes('%')) break
    let next: string
    try {
      next = decodeURIComponent(current)
    } catch {
      break
    }
    if (next === current) break
    out.push(next)
    current = next
  }
  return out
}

/**
 * Does this string NAME a sensitive field anywhere in it?
 *
 * The backstop for structured content this function cannot parse: a JSON
 * document escaped inside a string, a fragment with a prefix glued to it, a
 * form-encoded blob. Matching a `name:` or `name=` shape rather than the bare
 * word keeps `?note=my password is weak` out of it while catching
 * `{"password":"…"}` in any wrapping.
 */
const KEYISH = /["'[{,]?\s*\\?["']?([A-Za-z0-9_\-.]{1,64})\\?["']?\s*[:=]/g

function mentionsSensitiveKey(value: string): boolean {
  // Past the bound the honest answer is "cannot tell", and the safe reading of
  // "cannot tell" is yes.
  if (value.length > STRUCTURED_MAX_BYTES) return true
  KEYISH.lastIndex = 0
  for (let match = KEYISH.exec(value); match !== null; match = KEYISH.exec(value)) {
    if (REDACT_KEY.test(match[1]!)) return true
  }
  return false
}

interface WalkState {
  nodes: number
  changed: boolean
}

function walkStructured(node: unknown, depth: number, state: WalkState): unknown {
  if (state.nodes++ > STRUCTURED_MAX_NODES || depth > STRUCTURED_MAX_DEPTH) {
    state.changed = true
    return REDACTED
  }

  if (typeof node === 'string') {
    // A string leaf can itself be a document — `{"payload":"{\"secret\":…}"}`
    // is one escape away from the case above and must not be a way through.
    if (isSecretValue(node) || mentionsSensitiveKey(node)) {
      state.changed = true
      return REDACTED
    }
    return node
  }

  if (Array.isArray(node)) return node.map((item) => walkStructured(item, depth + 1, state))

  if (node !== null && typeof node === 'object') {
    const out: Record<string, unknown> = {}
    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      if (REDACT_KEY.test(key)) {
        // The WHOLE subtree, not just a scalar: `{"credentials":{…}}` and
        // `{"tokens":[…]}` are as sensitive as `{"token":"…"}`.
        out[key] = REDACTED
        state.changed = true
      } else {
        out[key] = walkStructured(value, depth + 1, state)
      }
    }
    return out
  }

  return node
}

/**
 * Inspect a value that carries structure. Returns the replacement, or null when
 * the value is not structured and the caller should keep its own behaviour.
 */
export function redactStructuredValue(raw: string): string | null {
  for (const candidate of decodeCandidates(raw)) {
    if (!looksStructured(candidate)) continue

    // Too large to parse within a bound we are willing to spend on a request
    // path. Not an argument for sending it.
    if (candidate.length > STRUCTURED_MAX_BYTES) return REDACTED

    let parsed: unknown
    try {
      parsed = JSON.parse(candidate)
    } catch {
      /**
       * MALFORMED IS NOT INNOCENT. A truncated or hand-mangled document is
       * exactly where a secret sits unexamined, and `{"password":"…"` differs
       * from valid JSON by one character. Refusing to guess means redacting.
       */
      return REDACTED
    }

    const state: WalkState = { nodes: 0, changed: false }
    const walked = walkStructured(parsed, 0, state)
    if (!state.changed) return null

    try {
      return JSON.stringify(walked)
    } catch {
      return REDACTED
    }
  }

  /**
   * Not structured at any decoding. It may still be a document wearing a prefix
   * or form-encoded credentials — but if it carries its own QUERY STRING, the
   * caller's `truncateNestedQuery` already removes the secret while keeping the
   * page it points at, and `/reset-password?[redacted]` is worth more than
   * `[redacted]`. Only reach for the whole-value redaction when nothing else
   * will.
   */
  if (NESTED_QUERY.test(raw)) return null
  return mentionsSensitiveKey(raw) ? REDACTED : null
}

export function redactQuery(
  input: Record<string, string> | URLSearchParams
): Record<string, string> {
  /**
   * A Map, not an object literal, and then `fromEntries`.
   *
   * `out['__proto__'] = value` on a `{}` goes through the inherited setter,
   * which ignores a string operand: no own property is created and the
   * parameter silently vanished — while `count` still counted it. Probing for
   * prototype pollution is a fuzzing shape worth seeing, and losing the one
   * parameter name that proves it happened is the opposite of what this
   * function is for. `Object.fromEntries` defines rather than sets, so the key
   * survives as ordinary data and still cannot reach a prototype.
   */
  const out = new Map<string, string>()
  let count = 0

  const entries: Iterable<[string, string]> =
    input instanceof URLSearchParams ? input.entries() : Object.entries(input)

  for (const [rawKey, rawValue] of entries) {
    if (count >= FIELD_CAPS.queryKeys) break
    /**
     * MATCHED ON THE RAW NAME, stored clipped.
     *
     * Testing the clipped name meant the 48-character cap doubled as a
     * redaction bypass: `registration[user_attributes][credentials_attributes][password]`
     * loses `password` to the clip and the plaintext was stored. Nested
     * parameter names of that length are the default wire format for Rails
     * `accepts_nested_attributes_for` and Django formsets, so this was reachable
     * from an ordinary sign-up form, not from a crafted request.
     */
    const rawName = typeof rawKey === 'string' ? rawKey : ''
    const key = clip(rawName, FIELD_CAPS.queryKeyLen)
    if (!key) continue

    // An empty value keeps its KEY, per the contract above. `clip` returns
    // undefined for `''`, and skipping on that dropped the key too — so
    // `?debug&admin&token=` arrived as `{}`. Valueless-parameter probing is a
    // standard fuzzing shape and precisely what `param_fuzzing` counts.
    const rawText = typeof rawValue === 'string' ? rawValue : ''
    const value = clip(rawValue, FIELD_CAPS.queryValueLen)

    if (value === undefined) {
      out.set(key, '')
    } else if (REDACT_KEY.test(rawName) || isSecretValue(rawText)) {
      // Tested against the RAW value as well: a secret past the 96-character
      // clip is not stored, but one that straddles it would otherwise be
      // judged on a truncated string.
      out.set(key, REDACTED)
    } else {
      // Structured content is inspected before anything else, because the
      // name-and-shape tests above cannot see a secret that is a FIELD.
      const structured = redactStructuredValue(rawText)
      if (structured !== null) out.set(key, clip(structured, FIELD_CAPS.queryValueLen) ?? REDACTED)
      else out.set(key, truncateNestedQuery(value) ?? value)
    }
    count++
  }

  return Object.fromEntries(out)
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

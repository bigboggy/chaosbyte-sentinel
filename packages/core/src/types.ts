/**
 * The Sentinel wire contract, collector side.
 *
 * MIRRORS `chaosbyte-api/app/types/sentinel.ts`, which is the source of truth.
 * The two cannot import from each other — they are separate repositories with
 * separate release cadences, and a collector deployed inside a customer's
 * application may be months older than the API it talks to. Duplication here is
 * deliberate; silent divergence is not, which is why
 * `tests/wire_contract.spec.ts` asserts every shared constant against the same
 * literals the API's own test asserts. Change one side and the other fails.
 */

/** Bumped only on a breaking change. The API rejects an unknown major with 409. */
export const WIRE_VERSION = 1 as const

export type CollectorTier = 'script' | 'sdk'

export type TrafficEventKind = 'request' | 'pageview' | 'status'

/**
 * Provenance of `headerNames`. The API refuses to match anything but `wire`
 * and `proxy` against its wire-order fingerprint table.
 *
 *  - `wire`   — emission order, byte-faithful. Only a layer holding the raw
 *               socket can produce this: `req.rawHeaders`, or a CDN worker.
 *  - `sorted` — alphabetised by a Fetch `Headers` object. Carries the header
 *               SET and NO order. Every Next.js middleware/proxy is this, in
 *               both runtimes, because the Fetch spec mandates sorted
 *               iteration and `NextRequest` is a Fetch `Request`.
 *  - `proxy`  — reconstructed from an upstream `x-cb-header-order` header.
 *
 * Absent means `wire` ONLY for pre-v1.1 collectors that predate this field.
 * Every collector in this repository sets it explicitly.
 */
export type HeaderOrderSource = 'wire' | 'sorted' | 'proxy'

export interface TrafficEvent {
  v?: number
  /** Client clock, epoch ms. The server clamps it to ±5 minutes of receipt. */
  ts: number
  /** Monotonic per-collector-instance counter. Gaps are evidence of drop. */
  seq: number
  kind: TrafficEventKind
  method: string
  path: string
  query?: Record<string, string>
  status?: number
  durationMs?: number
  ua?: string
  referer?: string
  /**
   * Request header names, order as declared by `headerOrder`.
   *
   * The strongest tool signal available and the only one that survives a
   * spoofed User-Agent: measured on the API side, `python-requests` emits a
   * byte-identical ordering with its own UA and with a browser one.
   *
   * READ `headerOrder` BEFORE TRUSTING THE ORDER. This field used to be
   * documented as unconditionally wire-ordered, and the tier-2 edge collector
   * quietly violated that for its whole life.
   */
  headerNames?: string[]
  /** Where `headerNames` came from. Absent iff `headerNames` is absent. */
  headerOrder?: HeaderOrderSource
  contentType?: string
  bodySize?: number
  clientId?: string
  /**
   * Resolved client address, as seen by the collector.
   *
   * The collector has to send this because the API cannot derive it: for a
   * server tier the ingest POST originates from the CUSTOMER'S OWN SERVER, so
   * the connection address the API sees is the same for every visitor. Without
   * this field every tier-2 visitor collapses into one actor and every
   * per-actor counter is meaningless.
   *
   * Only the customer's deployment knows how many proxies sit in front of it,
   * which is why resolution happens here rather than server-side. The API
   * honours it ONLY on `attested` batches — a value carried by the untrusted
   * browser tier is authenticated by a key printed in the page source and
   * would be an actor-impersonation primitive.
   */
  ip?: string
  /**
   * Correlation id joining a `request` event to a deferred `status` event.
   *
   * Server tiers that cannot see the response status at request time (every
   * Next.js middleware) emit the request now and the status later, from the
   * layer that knows. This is the only thing that lets the two be rejoined.
   */
  rid?: string
  /** Tier 2 only: did the request carry the marker cookie the script sets? */
  jsExec?: boolean
}

export interface IngestBatch {
  v: number
  siteKey: string
  tier: CollectorTier
  collector: string
  events: TrafficEvent[]
}

/* -------------------------------------------------------------------------- */
/* Size budget — kept in lockstep with the server                              */
/* -------------------------------------------------------------------------- */

export const FIELD_CAPS = {
  method: 12,
  path: 1024,
  queryKeys: 16,
  queryKeyLen: 48,
  queryValueLen: 96,
  headerNames: 32,
  headerNameLen: 40,
  ua: 384,
  referer: 768,
  contentType: 64,
  clientId: 64,
  rid: 64,
  /** 45 is the longest textual IPv6: `::ffff:255.255.255.255` forms included. */
  ip: 45,
} as const

/** One serialized event. Optional fields are shed until it fits. */
export const MAX_EVENT_BYTES = 4096

/** Derived: 50 × 4096 = 204 800 B, under the server's 256 KB body cap. */
export const MAX_BATCH_EVENTS = 50

/**
 * `navigator.sendBeacon` returns FALSE above roughly 64 KB rather than
 * throwing, so a queue that does not split before this simply loses data at
 * page unload — the one moment beacons exist for.
 */
export const MAX_BEACON_BYTES = 60_000

/* -------------------------------------------------------------------------- */
/* Queue behaviour                                                             */
/* -------------------------------------------------------------------------- */

/** Ring buffer capacity. Full → drop OLDEST: recent traffic is the useful kind. */
export const QUEUE_CAPACITY = 500

/** Flush triggers. Whichever comes first. */
export const FLUSH_AT_EVENTS = 20
export const FLUSH_AFTER_MS = 5_000

/* -------------------------------------------------------------------------- */
/* Response → collector action                                                 */
/* -------------------------------------------------------------------------- */

/**
 * What the collector does about a server response.
 *
 * Delivery is AT-MOST-ONCE. A failed flush is never re-sent, because a
 * collector that retries is a collector that can amplify an outage into a
 * stampede — and duplicated telemetry corrupts exactly the rate-shaped signals
 * the product depends on. The single exception is `split`, where the server
 * accepted nothing and told us why.
 */
export type CollectorAction =
  /** Accepted. Reset any backoff. */
  | 'ok'
  /** Drop this batch, keep collecting. */
  | 'drop'
  /** Split in half and send both halves once. Only for 413. */
  | 'split'
  /** Stop for this page load / process lifetime. Credentials are wrong. */
  | 'stop'
  /** Stop permanently: this collector build is too old for the server. */
  | 'stop_permanently'
  /** Hold the queue for `retryAfter` seconds. */
  | 'hold'
  /** Hold until the next UTC day. */
  | 'hold_day'
  /** Server-side failure: back off, do not retry the payload. */
  | 'backoff'

export interface ResponseDecision {
  action: CollectorAction
  retryAfterMs: number
}

/**
 * Map a response to an action. Pure, so the whole table is unit-testable
 * without a network — see `tests/response_table.spec.ts`.
 */
/**
 * Ceiling on any server-instructed silence.
 *
 * `Retry-After` is a number chosen by whatever answered the request, and both
 * collector shapes convert it straight into `holdUntil` with no upper bound.
 * `Retry-After: 999999999999` therefore silenced a collector for 31,688 years,
 * and nothing but a process restart would clear it. Six hours is longer than
 * any real outage this system should ride out silently and short enough that a
 * mistake — or an attacker who has found a way to answer one ingest response,
 * or a misconfigured proxy in front of the customer's egress — costs at most
 * one working session of telemetry rather than the lifetime of the deployment.
 */
export const MAX_HOLD_MS = 6 * 3600_000

export function decideFromResponse(
  status: number,
  headers: { get(name: string): string | null }
): ResponseDecision {
  /**
   * Decimal seconds only, then clamped.
   *
   * `Number()` accepts `0x10`, `1e5`, `.5` and leading/trailing whitespace,
   * none of which is a `delta-seconds` per RFC 9110. Honouring them means the
   * hold length is decided by JavaScript's coercion rules rather than by the
   * protocol. An HTTP-date is also legal in the header and is deliberately not
   * parsed: it yields NaN here and falls through to the documented per-status
   * default, which is the conservative answer.
   */
  const raw = headers.get('retry-after') ?? ''
  const seconds = /^\d{1,10}$/.test(raw.trim()) ? Number(raw.trim()) : 0
  const retryAfterMs = seconds > 0 ? Math.min(seconds * 1000, MAX_HOLD_MS) : 0

  if (status >= 200 && status < 300) return { action: 'ok', retryAfterMs: 0 }

  switch (status) {
    case 400:
    case 422:
      // Malformed. Repeating it cannot make it well-formed.
      return { action: 'drop', retryAfterMs: 0 }
    case 401:
    case 403:
      // Unknown key, disabled site, wrong secret, origin mismatch — the server
      // deliberately does not distinguish these, and neither do we.
      return { action: 'stop', retryAfterMs: 0 }
    case 409:
      // Unsupported wire major. Retrying forever would be the worst outcome:
      // a customer's stale collector hammering an endpoint that will never
      // accept it.
      return { action: 'stop_permanently', retryAfterMs: 0 }
    case 413:
      return { action: 'split', retryAfterMs: 0 }
    case 429:
      return headers.get('x-cb-retry-scope') === 'day'
        ? // Clamped like every other hold. A daily quota can legitimately be
          // most of a day away, but a collector that has stopped talking for
          // longer than `MAX_HOLD_MS` is indistinguishable from a broken one,
          // and re-probing after six hours costs a single 429.
          { action: 'hold_day', retryAfterMs: Math.min(msUntilNextUtcDay(), MAX_HOLD_MS) }
        : { action: 'hold', retryAfterMs: retryAfterMs || 30_000 }
    case 503:
      return { action: 'backoff', retryAfterMs: retryAfterMs || 300_000 }
    default:
      return status >= 500
        ? { action: 'backoff', retryAfterMs: retryAfterMs || 60_000 }
        : { action: 'drop', retryAfterMs: 0 }
  }
}

export function msUntilNextUtcDay(now = Date.now()): number {
  const day = 24 * 60 * 60 * 1000
  return day - (now % day)
}

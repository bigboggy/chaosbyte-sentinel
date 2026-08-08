/**
 * `@chaosbyte/core` — the shared collector runtime.
 *
 * Platform-neutral: no DOM, no Node built-ins, no bundler assumptions. The
 * browser tier, the Next.js tier and any future collector all import from
 * here, which is what makes "thin collectors, fat backend" a property of the
 * code rather than an aspiration.
 */

export {
  WIRE_VERSION,
  FIELD_CAPS,
  MAX_EVENT_BYTES,
  MAX_BATCH_EVENTS,
  MAX_BEACON_BYTES,
  MAX_HOLD_MS,
  QUEUE_CAPACITY,
  FLUSH_AT_EVENTS,
  FLUSH_AFTER_MS,
  decideFromResponse,
  msUntilNextUtcDay,
} from './types.js'
export type {
  CollectorTier,
  HeaderOrderSource,
  TrafficEvent,
  TrafficEventKind,
  IngestBatch,
  CollectorAction,
  ResponseDecision,
} from './types.js'

export { randomId, safeClientId } from './id.js'

export {
  guard,
  guardAsync,
  attempt,
  safeStringify,
  byteLength,
  now,
  setErrorSink,
} from './guard.js'

export {
  clip,
  fitEvent,
  redactPath,
  redactQuery,
  redactReferer,
  safeHeaderNames,
  NEVER_CAPTURE_HEADERS,
  REDACTED,
} from './redact.js'

export {
  beaconTransport,
  fetchKeepaliveTransport,
  serverTransport,
  selectBrowserTransport,
  exceedsTransport,
} from './transport.js'
export type { Transport, SendResult } from './transport.js'

export { EventQueue } from './queue.js'
export type { QueueOptions } from './queue.js'

export { clientIp, normalizeIp } from './ip.js'
export type { ClientIpOptions } from './ip.js'

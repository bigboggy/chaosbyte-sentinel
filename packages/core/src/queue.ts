import {
  FLUSH_AFTER_MS,
  FLUSH_AT_EVENTS,
  MAX_BATCH_EVENTS,
  QUEUE_CAPACITY,
  WIRE_VERSION,
  type CollectorTier,
  type IngestBatch,
  type TrafficEvent,
} from './types.js'
import { attempt, guardAsync, now, safeStringify } from './guard.js'
import { exceedsTransport, type Transport } from './transport.js'

/**
 * The batching queue.
 *
 * Delivery is AT-MOST-ONCE and that is a design decision, not a limitation.
 * A collector that retries can amplify an outage into a stampede against the
 * very service it is reporting to, and duplicated events corrupt precisely the
 * rate-shaped signals the product depends on — a burst counted twice is a
 * burst that did not happen. A failed flush therefore arms a circuit breaker
 * and the payload is dropped.
 *
 * The single exception is a 413 or a refused beacon: the server accepted
 * nothing, so splitting and sending the halves once cannot duplicate anything.
 */

/**
 * How long the reentrancy latch may stay held before a new flush may proceed.
 *
 * Longer than any transport deadline in this package, so it never fires in
 * normal operation and never turns the reentrancy guard into a source of
 * duplicates. It exists for the case the guard cannot survive: a transport that
 * never settles at all.
 */
const FLUSH_LATCH_MAX_MS = 30_000

export interface QueueOptions {
  endpoint: string
  siteKey: string
  tier: CollectorTier
  /** Package and version, e.g. `@chaosbyte/next@0.1.0`. Diagnostics only. */
  collector: string
  transport: Transport
  maxEvents?: number
  flushAfterMs?: number
  /** Injected for tests; defaults to `setTimeout`. */
  schedule?: (fn: () => void, ms: number) => unknown
}

export class EventQueue {
  private readonly buffer: TrafficEvent[] = []
  private seq = 0
  private timer: unknown = null
  private flushing = false
  /**
   * When the in-flight flush started, so the latch cannot hold forever.
   *
   * `flushing` is cleared in a `finally`, which is sound as long as the
   * transport always settles. Every transport in this package now has a
   * deadline, but the queue takes one by injection and a customer or a future
   * shape can supply anything. A latch that only a settled promise can release
   * is a single point of failure for the whole collector, so it releases on
   * time as well.
   */
  private flushStartedAt = 0

  /** Set while the circuit is open; nothing is sent until this passes. */
  private holdUntil = 0
  /** Terminal states are never re-armed for the lifetime of this instance. */
  private stopped = false

  private consecutiveFailures = 0

  constructor(private readonly options: QueueOptions) {}

  /**
   * Add an event.
   *
   * Never throws, never blocks, and never grows without bound. When the ring
   * is full the OLDEST event is dropped: recent traffic is what a detector
   * needs, and a queue that drops the newest would go blind exactly when the
   * site is busiest — which is when an attack looks like an attack.
   */
  push(event: Omit<TrafficEvent, 'seq' | 'v'>): void {
    if (this.stopped) return

    attempt('queue.push', () => {
      const full: TrafficEvent = { ...event, v: WIRE_VERSION, seq: ++this.seq }
      if (this.buffer.length >= QUEUE_CAPACITY) this.buffer.shift()
      this.buffer.push(full)

      if (this.buffer.length >= (this.options.maxEvents ?? FLUSH_AT_EVENTS)) {
        void this.flush()
      }

      // ALWAYS armed, including on the threshold path.
      //
      // This used to be the `else` of the branch above, which made
      // "buffer is non-empty AND no timer is pending" an absorbing state: a
      // push over the threshold calls `flush`, `flush` returns early when one
      // is already in flight or the breaker is holding, and nothing ever
      // rescheduled the residue. A 300-event burst — a scanner, i.e. exactly
      // the traffic this exists to capture — delivered 70 events and stranded
      // 230 forever. `arm` is idempotent, so the cost of doing it here is one
      // comparison; the cost of not doing it was the tail of every burst.
      this.arm()
    })
  }

  /** How many events are waiting. Exposed for tests and diagnostics. */
  get size(): number {
    return this.buffer.length
  }

  get isStopped(): boolean {
    return this.stopped
  }

  private arm(): void {
    if (this.timer !== null) return
    const schedule =
      this.options.schedule ??
      ((fn: () => void, ms: number) => {
        const handle = setTimeout(fn, ms)
        // Never hold a Node process open for telemetry.
        if (typeof handle === 'object' && handle && 'unref' in handle) {
          ;(handle as { unref(): void }).unref()
        }
        return handle
      })

    this.timer = schedule(() => {
      this.timer = null
      void this.flush()
    }, this.options.flushAfterMs ?? FLUSH_AFTER_MS)
  }

  /**
   * Send whatever is buffered.
   *
   * Reentrancy-guarded: a timer firing during an in-flight flush must not
   * send the same events twice, which would be the one way this at-most-once
   * queue could duplicate.
   *
   * DRAINS, rather than sending one batch and returning. A single
   * `MAX_BATCH_EVENTS` slice left the rest of a burst behind with nothing
   * scheduled to collect it, and the buffer holds `QUEUE_CAPACITY` = 10× a
   * batch, so the overflow case is ordinary rather than exotic. The loop
   * terminates because every iteration splices at least one event out, and it
   * yields to the breaker and to `stop` on every pass so a failing endpoint
   * still gets exactly one attempt before the hold takes effect.
   */
  flush = guardAsync(
    'queue.flush',
    async (): Promise<void> => {
      if (this.stopped) return
      if (this.flushing && now() - this.flushStartedAt < FLUSH_LATCH_MAX_MS) return
      if (this.buffer.length === 0) return
      if (now() < this.holdUntil) return

      this.flushing = true
      this.flushStartedAt = now()
      try {
        while (this.buffer.length > 0 && !this.stopped && now() >= this.holdUntil) {
          const batch = this.buffer.splice(0, MAX_BATCH_EVENTS)
          await this.send(batch, true)
        }
      } finally {
        this.flushing = false
        // Whatever the loop could not take — events pushed while it ran, or a
        // residue left by the breaker — must have a timer behind it. Without
        // this, a hold that begins mid-drain strands the remainder.
        if (this.buffer.length > 0) this.arm()
      }
    },
    undefined
  )

  /**
   * Send one batch, splitting once if the transport or the server refuses on
   * size grounds.
   *
   * `allowSplit` bounds the recursion: a batch is halved at most until it
   * reaches a single event, and a single oversized event is dropped rather
   * than retried forever.
   */
  private async send(events: TrafficEvent[], allowSplit: boolean): Promise<void> {
    if (events.length === 0) return

    const batch: IngestBatch = {
      v: WIRE_VERSION,
      siteKey: this.options.siteKey,
      tier: this.options.tier,
      collector: this.options.collector,
      events,
    }

    const body = safeStringify(batch)
    if (body === null) return // Unserialisable: drop, never throw.

    // Pre-emptive split: cheaper than a round trip that we know will fail.
    if (exceedsTransport(this.options.transport, body) && events.length > 1 && allowSplit) {
      const middle = Math.floor(events.length / 2)
      await this.send(events.slice(0, middle), true)
      await this.send(events.slice(middle), true)
      return
    }

    let result
    try {
      result = await this.options.transport.send(this.options.endpoint, body)
    } catch {
      // Network failure. At-most-once: the payload is gone.
      this.onFailure()
      return
    }

    const { action, retryAfterMs } = result.decision

    switch (action) {
      case 'ok':
        this.consecutiveFailures = 0
        this.holdUntil = 0
        return

      case 'split':
        if (events.length > 1 && allowSplit) {
          const middle = Math.floor(events.length / 2)
          await this.send(events.slice(0, middle), false)
          await this.send(events.slice(middle), false)
        }
        // A single event the server or transport will not take: drop it.
        return

      case 'stop':
      case 'stop_permanently':
        // Credentials are wrong, or this build is too old. Either way, more
        // requests cannot help and would only add load to a service that has
        // already told us to go away.
        this.stopped = true
        this.buffer.length = 0
        return

      case 'hold':
      case 'hold_day':
        this.holdUntil = now() + retryAfterMs
        return

      case 'backoff':
        this.onFailure(retryAfterMs)
        return

      case 'drop':
      default:
        return
    }
  }

  /** Exponential circuit breaker: 1 min → 5 min → 15 min, then hold. */
  private onFailure(explicitMs = 0): void {
    this.consecutiveFailures++
    const ladder = [60_000, 300_000, 900_000]
    const index = Math.min(this.consecutiveFailures - 1, ladder.length - 1)
    this.holdUntil = now() + (explicitMs || ladder[index]!)
  }

  /**
   * Flush on page unload.
   *
   * Deliberately does not await: at unload the browser may terminate the
   * document at any moment, and `sendBeacon` is specified to survive that
   * whereas an awaited promise is not.
   */
  flushOnUnload(): void {
    attempt('queue.flushOnUnload', () => {
      if (this.buffer.length === 0) return
      void this.flush()
    })
  }
}

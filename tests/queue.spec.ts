import { describe, expect, it } from 'vitest'
import { EventQueue, QUEUE_CAPACITY, decideFromResponse } from '../packages/core/src/index.js'
import type { SendResult, Transport } from '../packages/core/src/index.js'

/**
 * Queue semantics and the response→action table.
 *
 * These are the rules that decide what a customer's collector does when
 * something goes wrong, and every one of them is a decision that is invisible
 * until the day it matters. A collector that retries a 401 hammers an endpoint
 * that will never accept it; one that retries a 500 turns our outage into
 * their outage; one that duplicates a batch corrupts the rate-shaped signals
 * the whole product rests on.
 */

function headers(map: Record<string, string> = {}) {
  return { get: (name: string) => map[name.toLowerCase()] ?? null }
}

function recordingTransport(responses: SendResult[]): Transport & { sent: string[] } {
  const sent: string[] = []
  let index = 0
  return {
    name: 'recording',
    maxBytes: 1_000_000,
    sent,
    async send(_url, body) {
      sent.push(body)
      return responses[Math.min(index++, responses.length - 1)] ?? ok()
    },
  }
}

const ok = (): SendResult => ({ sent: true, decision: { action: 'ok', retryAfterMs: 0 } })
const decision = (status: number, map?: Record<string, string>): SendResult => ({
  sent: true,
  decision: decideFromResponse(status, headers(map)),
})

function makeQueue(transport: Transport, maxEvents = 1000) {
  return new EventQueue({
    endpoint: 'http://example.invalid/ingest',
    siteKey: 'cbp_live_test',
    tier: 'sdk',
    collector: 'test',
    transport,
    maxEvents,
    schedule: () => 0,
  })
}

const event = (path: string) => ({ ts: 1, kind: 'request' as const, method: 'GET', path })

describe('response → collector action', () => {
  it('2xx is ok', () => {
    expect(decideFromResponse(202, headers()).action).toBe('ok')
  })

  it('401 and 403 are terminal for this instance, not retryable', () => {
    // The server deliberately returns an identical 401 for an unknown key, a
    // disabled site, a wrong secret and an origin mismatch, so it can never
    // become a key-enumeration oracle. The collector treats them the same way.
    expect(decideFromResponse(401, headers()).action).toBe('stop')
    expect(decideFromResponse(403, headers()).action).toBe('stop')
  })

  it('409 is permanently terminal — the collector build is too old', () => {
    expect(decideFromResponse(409, headers()).action).toBe('stop_permanently')
  })

  it('413 splits rather than dropping', () => {
    expect(decideFromResponse(413, headers()).action).toBe('split')
  })

  it('429 honours Retry-After', () => {
    const result = decideFromResponse(429, headers({ 'retry-after': '12' }))
    expect(result.action).toBe('hold')
    expect(result.retryAfterMs).toBe(12_000)
  })

  it('429 with a day scope holds until the next UTC day', () => {
    const result = decideFromResponse(429, headers({ 'x-cb-retry-scope': 'day' }))
    expect(result.action).toBe('hold_day')
    expect(result.retryAfterMs).toBeGreaterThan(0)
  })

  it('5xx backs off; 4xx that is not one of the above is dropped', () => {
    expect(decideFromResponse(500, headers()).action).toBe('backoff')
    expect(decideFromResponse(503, headers()).action).toBe('backoff')
    expect(decideFromResponse(418, headers()).action).toBe('drop')
    expect(decideFromResponse(422, headers()).action).toBe('drop')
  })
})

describe('queue', () => {
  it('sends buffered events as one batch', async () => {
    const transport = recordingTransport([ok()])
    const queue = makeQueue(transport)
    queue.push(event('/a'))
    queue.push(event('/b'))
    await queue.flush()

    expect(transport.sent).toHaveLength(1)
    const batch = JSON.parse(transport.sent[0]!)
    expect(batch.events).toHaveLength(2)
    expect(batch.siteKey).toBe('cbp_live_test')
    expect(batch.tier).toBe('sdk')
  })

  it('assigns a monotonic seq so the server can detect drops', async () => {
    const transport = recordingTransport([ok()])
    const queue = makeQueue(transport)
    queue.push(event('/a'))
    queue.push(event('/b'))
    await queue.flush()

    const batch = JSON.parse(transport.sent[0]!)
    expect(batch.events.map((e: { seq: number }) => e.seq)).toEqual([1, 2])
  })

  it('drops the OLDEST event when full, never the newest', () => {
    const queue = makeQueue(recordingTransport([ok()]), 100_000)
    for (let i = 0; i < QUEUE_CAPACITY + 10; i++) queue.push(event(`/p${i}`))
    // Bounded: an unbounded buffer in a long-lived process is a memory leak,
    // and dropping the newest would go blind exactly when the site is busiest.
    expect(queue.size).toBe(QUEUE_CAPACITY)
  })

  it('stops permanently on 401 and discards what it was holding', async () => {
    const transport = recordingTransport([decision(401)])
    const queue = makeQueue(transport)
    queue.push(event('/a'))
    await queue.flush()

    expect(queue.isStopped).toBe(true)
    queue.push(event('/b'))
    await queue.flush()
    // One request total: no amount of further traffic makes it try again.
    expect(transport.sent).toHaveLength(1)
  })

  it('does not retry the payload after a 500 — at-most-once', async () => {
    const transport = recordingTransport([decision(500)])
    const queue = makeQueue(transport)
    queue.push(event('/a'))
    await queue.flush()

    expect(transport.sent).toHaveLength(1)
    // A retry here would turn our outage into a stampede against ourselves.
    await queue.flush()
    expect(transport.sent).toHaveLength(1)
  })

  it('holds the queue after a 429 instead of hammering', async () => {
    const transport = recordingTransport([decision(429, { 'retry-after': '60' })])
    const queue = makeQueue(transport)
    queue.push(event('/a'))
    await queue.flush()

    queue.push(event('/b'))
    await queue.flush()
    expect(transport.sent).toHaveLength(1)
  })

  it('splits a batch on 413 and sends both halves once', async () => {
    const transport = recordingTransport([decision(413), ok(), ok()])
    const queue = makeQueue(transport)
    for (let i = 0; i < 4; i++) queue.push(event(`/p${i}`))
    await queue.flush()

    // The original attempt plus two halves. The server accepted nothing on the
    // first, so this cannot duplicate anything.
    expect(transport.sent).toHaveLength(3)
    const halves = transport.sent.slice(1).map((body) => JSON.parse(body).events.length)
    expect(halves).toEqual([2, 2])
  })

  it('splits pre-emptively when the payload exceeds the transport limit', async () => {
    const tiny: Transport = {
      name: 'tiny',
      maxBytes: 400,
      async send() {
        return ok()
      },
    }
    const sent: number[] = []
    const counting: Transport = {
      ...tiny,
      async send(_url, body) {
        sent.push(JSON.parse(body).events.length)
        return ok()
      },
    }
    const queue = makeQueue(counting)
    for (let i = 0; i < 8; i++) queue.push(event(`/some/longer/path/number/${i}`))
    await queue.flush()

    // Split rather than one oversized request that sendBeacon would silently
    // refuse.
    expect(sent.length).toBeGreaterThan(1)
    expect(sent.reduce((a, b) => a + b, 0)).toBe(8)
  })

  it('never sends the same event twice when a flush overlaps', async () => {
    // A holder rather than a `let`: control-flow analysis cannot see the
    // assignment inside the executor and narrows a bare variable to `null`.
    const gate: { release?: () => void } = {}
    const bodies: string[] = []
    const slow: Transport = {
      name: 'slow',
      maxBytes: 1e6,
      async send(_url, body) {
        bodies.push(body)
        await new Promise<void>((resolve) => {
          gate.release = resolve
        })
        return ok()
      },
    }
    const queue = makeQueue(slow)
    queue.push(event('/a'))

    const first = queue.flush()
    const second = queue.flush() // must be a no-op while the first is in flight
    gate.release?.()
    await Promise.all([first, second])

    expect(bodies).toHaveLength(1)
  })
})

/**
 * Burst drainage.
 *
 * The queue holds `QUEUE_CAPACITY` = 10× `MAX_BATCH_EVENTS`, so "more buffered
 * than one batch can carry" is the ordinary case under exactly the traffic this
 * product exists to catch, not an exotic one. Before these tests `flush` sent a
 * single batch and returned, and `push` armed the timer only on the branch
 * BELOW the flush threshold — which made "buffer non-empty, no timer pending"
 * an absorbing state. A 300-event scanner burst delivered 70 events and
 * stranded 230 permanently.
 */
describe('a burst larger than one batch', () => {
  it('drains completely rather than sending one batch and stopping', async () => {
    const transport = recordingTransport([])
    // `maxEvents` above the burst so nothing auto-flushes: this asserts the
    // behaviour of ONE flush call, with no in-flight flush to race.
    const queue = makeQueue(transport, 1_000_000)

    for (let i = 0; i < 300; i++) queue.push(event('/p' + i))
    expect(queue.size).toBe(300)

    await queue.flush()

    const delivered = transport.sent.reduce(
      (total, body) => total + (JSON.parse(body).events as unknown[]).length,
      0
    )
    expect(queue.size).toBe(0)
    expect(delivered).toBe(300)
    // 300 events at MAX_BATCH_EVENTS=50 is six round trips, not one.
    expect(transport.sent.length).toBe(6)
  })

  it('leaves a timer armed for any residue, so nothing is stranded', async () => {
    let armed = 0
    const queue = new EventQueue({
      endpoint: 'http://example.invalid/ingest',
      siteKey: 'cbp_live_test',
      tier: 'sdk',
      collector: 'test',
      transport: recordingTransport([]),
      maxEvents: 20,
      // Never actually fires: the assertion is that one was REQUESTED, which
      // is the property whose absence stranded the residue.
      schedule: () => {
        armed++
        return 0
      },
    })

    for (let i = 0; i < 300; i++) queue.push(event('/p' + i))
    expect(armed).toBeGreaterThan(0)
  })

  it('re-arms rather than spinning when the breaker holds mid-drain', async () => {
    let armed = 0
    const queue = new EventQueue({
      endpoint: 'http://example.invalid/ingest',
      siteKey: 'cbp_live_test',
      tier: 'sdk',
      collector: 'test',
      // 429 with a Retry-After sets holdUntil, which must break the drain loop
      // and leave the remainder scheduled instead of discarded.
      transport: recordingTransport([decision(429, { 'retry-after': '30' })]),
      maxEvents: 1_000_000,
      schedule: () => {
        armed++
        return 0
      },
    })

    for (let i = 0; i < 300; i++) queue.push(event('/p' + i))
    await queue.flush()

    expect(queue.size).toBeGreaterThan(0)
    expect(queue.isStopped).toBe(false)
    expect(armed).toBeGreaterThan(0)
  })

  it('still drops the whole buffer on a terminal 401, drain loop or not', async () => {
    const queue = makeQueue(recordingTransport([decision(401)]), 1_000_000)
    for (let i = 0; i < 300; i++) queue.push(event('/p' + i))
    await queue.flush()

    expect(queue.isStopped).toBe(true)
    expect(queue.size).toBe(0)
  })

  it('never exceeds the ring capacity while filling', () => {
    const queue = makeQueue(recordingTransport([]), 1_000_000)
    for (let i = 0; i < QUEUE_CAPACITY * 2; i++) queue.push(event('/p' + i))
    expect(queue.size).toBeLessThanOrEqual(QUEUE_CAPACITY)
  })
})

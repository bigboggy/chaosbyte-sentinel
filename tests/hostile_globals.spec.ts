import { describe, expect, it, afterEach } from 'vitest'

/**
 * The never-throw proof.
 *
 * `@chaosbyte/core` promises it cannot throw into the host application. That
 * promise is easy to make and easy to get wrong: a try/catch does not cover a
 * throw in an argument expression, a rejected promise nobody awaited, or a
 * built-in the host has replaced. Analytics vendors, anti-bot scripts and
 * consent managers replace built-ins routinely, so "the host is hostile" is
 * the normal case rather than the paranoid one.
 *
 * These specs replace the globals the collector depends on with throwing stubs
 * and assert that every entry point still returns normally. They exercise the
 * BUILT bundle, not the source, because the build is what a customer runs.
 */

const core = await import('../packages/core/dist/index.js')

/** Swap a global, run, restore — even if the assertion fails. */
const restores: Array<() => void> = []

function poison(object: object, key: string, value: unknown): void {
  const descriptor = Object.getOwnPropertyDescriptor(object, key)
  Object.defineProperty(object, key, { value, configurable: true, writable: true })
  restores.push(() => {
    if (descriptor) Object.defineProperty(object, key, descriptor)
    else delete (object as Record<string, unknown>)[key]
  })
}

afterEach(() => {
  while (restores.length > 0) restores.pop()!()
})

const THROWS = () => {
  throw new Error('hostile global')
}

describe('never throws into the host', () => {
  it('survives JSON.stringify being replaced', () => {
    poison(JSON, 'stringify', THROWS)
    expect(() => core.safeStringify({ a: 1 })).not.toThrow()
    expect(core.safeStringify({ a: 1 })).toBeNull()
  })

  it('survives Date.now being replaced', () => {
    poison(Date, 'now', THROWS)
    expect(() => core.now()).not.toThrow()
    expect(core.now()).toBe(0)
  })

  it('survives a circular structure', () => {
    const circular: Record<string, unknown> = {}
    circular.self = circular
    expect(() => core.safeStringify(circular)).not.toThrow()
    expect(core.safeStringify(circular)).toBeNull()
  })

  it('survives a throwing getter on an event field', () => {
    // The classic escape from a naive wrapper: the throw happens while the
    // argument is being READ, which for many implementations is outside the
    // try block.
    const event = {
      ts: 0,
      seq: 1,
      kind: 'request' as const,
      method: 'GET',
      get path(): string {
        throw new Error('hostile getter')
      },
    }
    expect(() => core.fitEvent(event as never)).not.toThrow()
  })

  it('guard() returns the fallback rather than propagating', () => {
    const wrapped = core.guard('test', THROWS, 'fallback')
    expect(wrapped()).toBe('fallback')
  })

  it('guardAsync() rejects nothing — an unhandled rejection can kill a Node process', async () => {
    const wrapped = core.guardAsync(
      'test',
      async () => {
        throw new Error('boom')
      },
      'fallback'
    )
    await expect(wrapped()).resolves.toBe('fallback')
  })

  it('a throwing error sink cannot escape either', () => {
    core.setErrorSink(THROWS)
    try {
      const wrapped = core.guard('test', THROWS, null)
      expect(() => wrapped()).not.toThrow()
    } finally {
      core.setErrorSink(null)
    }
  })

  it('the queue swallows a transport that throws synchronously', async () => {
    const queue = new core.EventQueue({
      endpoint: 'http://example.invalid/ingest',
      siteKey: 'cbp_live_test',
      tier: 'sdk',
      collector: 'test',
      transport: {
        name: 'hostile',
        maxBytes: 1_000_000,
        send: THROWS as never,
      },
      schedule: () => 0,
    })

    expect(() => queue.push(event('/'))).not.toThrow()
    await expect(queue.flush()).resolves.toBeUndefined()
  })

  it('the queue swallows a transport that rejects', async () => {
    const queue = new core.EventQueue({
      endpoint: 'http://example.invalid/ingest',
      siteKey: 'cbp_live_test',
      tier: 'sdk',
      collector: 'test',
      transport: {
        name: 'rejecting',
        maxBytes: 1_000_000,
        send: async () => {
          throw new Error('network down')
        },
      },
      schedule: () => 0,
    })

    queue.push(event('/'))
    await expect(queue.flush()).resolves.toBeUndefined()
  })

  it('push never throws even when Array.prototype.push is hostile', () => {
    const queue = new core.EventQueue({
      endpoint: 'http://example.invalid/ingest',
      siteKey: 'cbp_live_test',
      tier: 'sdk',
      collector: 'test',
      transport: { name: 'noop', maxBytes: 1e6, send: async () => ok() },
      schedule: () => 0,
    })

    // Restored immediately rather than in afterEach: leaving
    // `Array.prototype.push` poisoned across an await boundary breaks the test
    // runner itself, which shows up as an unhandled error and hides whatever
    // the spec was actually asserting.
    const original = Array.prototype.push
    Array.prototype.push = THROWS as never
    let threw = false
    try {
      queue.push(event('/'))
    } catch {
      threw = true
    } finally {
      Array.prototype.push = original
    }

    expect(threw).toBe(false)
  })
})

function event(path: string) {
  return { ts: 1, kind: 'request' as const, method: 'GET', path }
}

function ok() {
  return { sent: true, decision: { action: 'ok' as const, retryAfterMs: 0 } }
}

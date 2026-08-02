/**
 * Failure isolation.
 *
 * THE hard guarantee of this package: nothing here may ever throw into the
 * host application. A telemetry collector that breaks a customer's checkout
 * page has done more damage than every attack it would ever have detected.
 *
 * This is enforced structurally rather than by discipline:
 *
 *  1. No `throw` statement may appear anywhere in a package `src` directory.
 *     `eslint.config.mjs` forbids the syntax outright via `no-restricted-syntax`
 *     on the `ThrowStatement` node, and `tests/never_throw.spec.ts` asserts the
 *     same thing over the TypeScript AST so the rule holds even for a tree
 *     nobody remembered to lint.
 *  2. Every exported entry point is wrapped by `guard` / `guardAsync`, which
 *     swallow anything the wrapped function raises, including errors from
 *     built-ins the host has monkey-patched. Rule 2 of
 *     `tests/never_throw.spec.ts` enforces this structurally for the two tier
 *     packages, with a written allowlist for the handful of factories that
 *     cannot be expressed that way.
 *  3. `tests/hostile_globals.spec.ts` and `tests/hostile_entrypoints.spec.ts`
 *     re-import the BUILT bundles with `JSON.stringify`, `fetch`,
 *     `navigator.sendBeacon`, `localStorage`, `Date.now`, `URL` and
 *     `Array.prototype.push` all replaced by throwing stubs, and assert every
 *     export still returns normally — and promptly.
 *
 * Point 3 is the one that matters. Wrapping in try/catch is easy to believe
 * and easy to get wrong: a throw in the *argument expression*, or inside a
 * `.then` that was never awaited, escapes a naive wrapper. Only running the
 * built artefact against hostile globals proves it. Point 1 alone could not see
 * `reportNotFound`, which contained no `throw` and simply propagated a
 * `TypeError` from a builtin straight into a customer's 404 render.
 */

/** Optional sink for diagnostics. Never console by default — it is not our page. */
let onError: ((error: unknown, context: string) => void) | null = null

export function setErrorSink(sink: ((error: unknown, context: string) => void) | null): void {
  onError = sink
}

function report(error: unknown, context: string): void {
  if (!onError) return
  try {
    onError(error, context)
  } catch {
    // A throwing sink is the host's problem, and still not allowed to surface.
  }
}

/**
 * Wrap a synchronous function so it can never throw.
 *
 * Returns `fallback` on failure. The wrapped function is invoked inside the
 * try block — not before it — so a throwing getter on one of its arguments is
 * caught too.
 */
export function guard<A extends unknown[], R>(
  context: string,
  fn: (...args: A) => R,
  fallback: R
): (...args: A) => R {
  return (...args: A): R => {
    try {
      return fn(...args)
    } catch (error) {
      report(error, context)
      return fallback
    }
  }
}

/**
 * Wrap an async function so it neither throws nor rejects.
 *
 * Both paths matter: an unhandled rejection in a customer's Node process can
 * terminate it outright, which is a worse outcome than a thrown error in a
 * browser tab.
 */
export function guardAsync<A extends unknown[], R>(
  context: string,
  fn: (...args: A) => Promise<R>,
  fallback: R
): (...args: A) => Promise<R> {
  return async (...args: A): Promise<R> => {
    try {
      return await fn(...args)
    } catch (error) {
      report(error, context)
      return fallback
    }
  }
}

/** Run a side effect that has no useful return value. Never throws. */
export function attempt(context: string, fn: () => void): void {
  try {
    fn()
  } catch (error) {
    report(error, context)
  }
}

/**
 * `JSON.stringify` that cannot throw.
 *
 * Two distinct failure modes, both real: a circular reference in a value we
 * were handed, and a host that has replaced `JSON.stringify` itself (some
 * analytics and anti-bot vendors do exactly that).
 */
export function safeStringify(value: unknown): string | null {
  try {
    const json = JSON.stringify(value)
    return typeof json === 'string' ? json : null
  } catch (error) {
    report(error, 'safeStringify')
    return null
  }
}

/** Byte length of a string, without assuming `Buffer` or `TextEncoder` exists. */
export function byteLength(value: string): number {
  try {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(value).length
  } catch {
    // fall through
  }
  // Worst case over-estimates for multi-byte input, which is the safe
  // direction: it splits a batch sooner rather than exceeding a hard cap.
  return value.length * 3
}

/** `Date.now` that survives a host having replaced it. */
export function now(): number {
  try {
    const value = Date.now()
    return Number.isFinite(value) ? value : 0
  } catch {
    return 0
  }
}

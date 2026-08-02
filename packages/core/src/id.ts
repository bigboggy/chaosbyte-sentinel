import { now } from './guard.js'

/**
 * Correlation ids, and the one shape the server will accept for them.
 *
 * Both tiers mint ids that the API matches against the same pattern — tier 1's
 * `clientId` and tier 2's `rid` — so there is exactly one generator and one
 * validator here rather than one per package. Two implementations of "a random
 * hex id" drift, and the drift only shows up as a correlation that silently
 * stops working.
 *
 * These are NOT credentials. They are handles: a `rid` joins a request to its
 * own deferred status, and a `clientId` may only ever MERGE two actor sessions,
 * never split them (see the identity rules on the API side). A collision
 * therefore costs one merged session, not an authorization decision, which is
 * why a non-cryptographic fallback is acceptable when `crypto` is unavailable.
 */

/** The shape the API accepts. Anything else is dropped rather than truncated. */
const ID_PATTERN = /^[0-9a-f]{16,64}$/

/**
 * A random lowercase-hex id, `bytes * 2` characters long.
 *
 * Never throws, including when the host has removed `crypto` or replaced
 * `Math.random` — see `guard.ts` for why "the host is hostile" is the normal
 * case rather than the paranoid one.
 */
export function randomId(bytes = 16): string {
  const length = bytes * 2

  try {
    const buffer = new Uint8Array(bytes)
    crypto.getRandomValues(buffer)
    let out = ''
    for (const byte of buffer) out += byte.toString(16).padStart(2, '0')
    return out
  } catch {
    // No `crypto` (older http origins, some edge shims) — fall through.
  }

  try {
    let out = ''
    while (out.length < length) out += Math.random().toString(16).slice(2)
    return out.slice(0, length)
  } catch {
    // `Math.random` replaced by the host — fall through.
  }

  // Both sources gone. Degrade to the clock rather than throwing: a
  // predictable id still joins a request to its status, which is all it is for.
  return now().toString(16).padStart(length, '0').slice(-length)
}

/**
 * Accept a client-supplied correlation id, or nothing.
 *
 * The value arrives in a cookie the VISITOR sent, so it is attacker-controlled
 * even on an attested batch. Clipping it to a length cap is not enough: the id
 * is rendered into detection evidence and into the analyst prompt, so it must
 * be constrained to a shape that cannot carry a message. Reject rather than
 * sanitise — a malformed id is worth nothing, and correlating on a mangled one
 * would be worse than not correlating.
 */
export function safeClientId(value: string | null | undefined): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim().toLowerCase()
  return ID_PATTERN.test(trimmed) ? trimmed : undefined
}

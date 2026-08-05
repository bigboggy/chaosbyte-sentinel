/**
 * Real client IP extraction from a forwarding chain.
 *
 * RIGHT-anchored by default, and this is a security property rather than a
 * preference. `X-Forwarded-For` is a list that each proxy APPENDS to, so the
 * leftmost entry is whatever the original client sent — fully attacker
 * supplied. A collector that reads the leftmost value lets anyone impersonate
 * any address by setting one header, which would make every per-actor counter,
 * every rate limit and every future blocklist trivially evadable.
 *
 * The rightmost entries are the ones appended by infrastructure we trust, so
 * the real client is `chain[length - trustedProxyHops]`.
 *
 * The default of one hop matches the deployed topology (a single Caddy in
 * front of the API). A customer behind Cloudflare plus their own proxy has two
 * and must say so — there is no way to detect it, and guessing would silently
 * pick the wrong address.
 */

export interface ClientIpOptions {
  /** How many proxies append to the chain. Caddy alone = 1. */
  trustedProxyHops?: number
  /** Prefer `cf-connecting-ip` when present. */
  trustCloudflare?: boolean
  /**
   * Escape hatch for topologies where the chain length varies per request.
   * Picks the leftmost entry that is not a private address.
   *
   * OPT-IN ONLY, and documented as weaker: it is heuristic, and an attacker who
   * knows it is enabled can prepend a public address of their choosing.
   */
  leftmostNonPrivate?: boolean
}

const PRIVATE_V4 =
  /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/

function isPrivate(ip: string): boolean {
  if (PRIVATE_V4.test(ip)) return true
  const lower = ip.toLowerCase()
  return (
    lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80')
  )
}

/**
 * Strip brackets, an IPv6 zone, an IPv4-mapped prefix and a port.
 *
 * The ORDER matters and got this wrong once: `::ffff:198.51.100.7` contains
 * both a dot and a colon, so a port-stripping branch that runs first cuts at
 * index 0 and yields an empty string. The IPv4-mapped prefix has to go before
 * any colon-based reasoning.
 */
export function normalizeIp(value: string): string {
  let ip = value.trim()

  // `[2001:db8::1]:443` — brackets exist precisely to disambiguate the port.
  if (ip.startsWith('[')) {
    const close = ip.indexOf(']')
    ip = close === -1 ? ip.slice(1) : ip.slice(1, close)
  }

  const zone = ip.indexOf('%')
  if (zone !== -1) ip = ip.slice(0, zone)

  if (ip.toLowerCase().startsWith('::ffff:') && ip.includes('.')) {
    ip = ip.slice(7)
  } else if (ip.includes('.') && ip.includes(':')) {
    // Now unambiguous: a dotted address with a colon is IPv4 plus a port.
    ip = ip.slice(0, ip.indexOf(':'))
  }

  return ip.toLowerCase()
}

export function clientIp(
  headers: { get(name: string): string | null },
  remoteAddress: string,
  options: ClientIpOptions = {}
): string {
  const hops = options.trustedProxyHops ?? 1

  if (options.trustCloudflare) {
    const cf = headers.get('cf-connecting-ip')
    if (cf) return normalizeIp(cf)
  }

  const forwarded = headers.get('x-forwarded-for')
  if (!forwarded) return normalizeIp(remoteAddress)

  const chain = forwarded
    .split(',')
    .map((part) => normalizeIp(part))
    .filter(Boolean)
  if (chain.length === 0) return normalizeIp(remoteAddress)

  if (options.leftmostNonPrivate) {
    for (const candidate of chain) {
      if (!isPrivate(candidate)) return candidate
    }
    return chain[0]!
  }

  const index = chain.length - hops

  /**
   * A chain SHORTER than the configured topology means this request did not
   * arrive the way the customer said requests arrive.
   *
   * The old fallback here was `?? chain[0]` — the leftmost entry, which the
   * header of this file spends a paragraph explaining must never be trusted. It
   * turned a misconfiguration, or a request that bypassed the front proxy, into
   * exactly the impersonation this module exists to prevent: a customer behind
   * Cloudflare plus their own proxy sets `trustedProxyHops: 2`, an attacker who
   * has found the origin address hits the proxy directly with a one-entry
   * `X-Forwarded-For`, and every per-actor counter is keyed on an address they
   * chose.
   *
   * The socket address is the only thing left that nobody downstream can forge.
   * Where there is no socket — Next middleware has none — this yields an empty
   * string, the collector omits `ip`, and the API falls back to the connection
   * address itself. Losing resolution is the correct failure; inventing it is
   * not.
   */
  if (index < 0) return normalizeIp(remoteAddress)

  return chain[index] ?? normalizeIp(remoteAddress)
}

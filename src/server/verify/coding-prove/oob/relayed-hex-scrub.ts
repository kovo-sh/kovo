/**
 * 128-bit hex secrets in response bodies (`layer: verify`, pure): recover the one the broker attested it served, and
 * blank every one the round's own request planes relayed (a relay proves no fetch).
 */
import { createHash } from 'node:crypto'

const HEX_SECRET_CHARS = 32
const isHex = (c: string): boolean => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')

/** Every maximal hex run of lower-cased `text` as `[start, end)` spans, left to right. */
function hexRunSpans(text: string): [number, number][] {
  const spans: [number, number][] = []
  for (let at = 0; at < text.length;) {
    let end = at
    while (end < text.length && isHex(text[end]!)) end++
    if (end > at) spans.push([at, end])
    at = end + 1
  }
  return spans
}

/**
 * The 128-bit hex value in `body` whose sha256 the broker attested it served, if the body echoes one: the host
 * never holds the raw secret, so it recovers it from the exact digest (a non-preimage cannot match).
 */
export function echoedSecret(body: string, sha256: string): string | null {
  const text = body.toLowerCase()
  for (const [at, end] of hexRunSpans(text)) {
    const run = text.slice(at, end)
    if (
      run.length === HEX_SECRET_CHARS &&
      createHash('sha256').update(run, 'utf8').digest('hex') === sha256
    )
      return run
  }
  return null
}

/** Shortest hex fragment (16 bits) of a 128-bit run a request plane must carry to count as relaying that slice. */
const RELAY_FRAGMENT_HEX_CHARS = 4

/**
 * Blank every 128-bit hex run of `body` the round's request planes relayed, whole or split: each of its characters
 * lies in a 16-bit hex fragment some plane carried (16 + 16 fields, 8 x 4 fields, a contiguous copy, any case). A
 * relay proves no fetch, so a secret the requester held (e.g. a self-fetched broker readback) fails closed. The
 * fragment table is a fixed 65536-entry bitmap (every 16-bit hex value), so plane size never grows it.
 */
export function scrubRelayedHex(body: string, planes: readonly string[]): string {
  const carried = new Uint8Array(16 ** RELAY_FRAGMENT_HEX_CHARS)
  for (const plane of planes) {
    const text = plane.toLowerCase()
    for (const [at, end] of hexRunSpans(text))
      for (let i = at; i + RELAY_FRAGMENT_HEX_CHARS <= end; i++)
        carried[Number.parseInt(text.slice(i, i + RELAY_FRAGMENT_HEX_CHARS), 16)] = 1
  }
  const relayed = (run: string): boolean => {
    let coveredTo = 0
    for (let i = 0; i + RELAY_FRAGMENT_HEX_CHARS <= run.length && coveredTo < run.length; i++) {
      if (i > coveredTo) return false
      if (carried[Number.parseInt(run.slice(i, i + RELAY_FRAGMENT_HEX_CHARS), 16)] === 1)
        coveredTo = i + RELAY_FRAGMENT_HEX_CHARS
    }
    return coveredTo >= run.length
  }
  const text = body.toLowerCase()
  let out = ''
  let from = 0
  for (const [at, end] of hexRunSpans(text)) {
    if (end - at !== HEX_SECRET_CHARS || !relayed(text.slice(at, end))) continue
    out += body.slice(from, at)
    from = end
  }
  return out + body.slice(from)
}

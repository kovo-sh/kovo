/**
 * Negative-controls B1 (pure kernel support): forgery-plane drift between a denied control and its probe.
 *
 * The broker scrubs every anti-forgery token it takes into jar custody to a digest-attested placeholder
 * (`[redacted:csrf:<session>:<name>#sha256-<64 lowercase hex>]`) and rehydrates a placeholder on egress ONLY from the
 * sending hop's OWN jar. A control that replays the probe's request under another principal (or anonymously) therefore
 * presents the probe principal's placeholder: its jar cannot fill it, so the target receives a foreign or literal token
 * and its `403` may be the anti-forgery plane refusing the request, never an authorization answer. Distinct principals'
 * jars hold distinct tokens, so an attested digest that BOTH arms present is that drift.
 *
 * Structural only: carriers are located by the host's placeholder syntax (header values, request target, raw body,
 * each also read once percent-decoded); no carrier, field or token name is classified. A shared digest only ever
 * removes a premise (fail closed); a target with one static token for every session loses the premise, never gains it.
 */
import type { FactExchange } from '../fact-graph/types.ts'

/** One sealed arm's request plane: its fact (header values, request target) and its raw sealed request body. */
export interface ForgeryPlaneSide {
  readonly fact: Pick<FactExchange, 'requestHeaders' | 'pathAndQuery'>
  readonly body: string | null
}

const OPEN = '[redacted:csrf:'
const DIGEST_MARK = '#sha256-'
const DIGEST_HEX = 64

const isLowerHex = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 97 && c <= 102)
const isHex = (c: number): boolean => isLowerHex(c) || (c >= 65 && c <= 70)

/** The attested digest when `v` is exactly one host CSRF placeholder (no `]` inside its label), else `null`. */
function placeholderDigest(v: string): string | null {
  const sep = v.lastIndexOf(DIGEST_MARK)
  if (!v.startsWith(OPEN) || !v.endsWith(']') || sep < OPEN.length) return null
  if (v.slice(OPEN.length, sep).includes(']')) return null
  const hex = v.slice(sep + DIGEST_MARK.length, -1)
  if (hex.length !== DIGEST_HEX) return null
  for (let k = 0; k < hex.length; k++) if (!isLowerHex(hex.charCodeAt(k))) return null
  return hex
}

/** `text` with every `%XX` octet decoded to its code unit and `+` read as a space (never throws). */
function percentDecoded(text: string): string {
  let out = ''
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!
    if (
      ch === '%' &&
      i + 2 < text.length &&
      isHex(text.charCodeAt(i + 1)) &&
      isHex(text.charCodeAt(i + 2))
    ) {
      out += String.fromCharCode(Number.parseInt(text.slice(i + 1, i + 3), 16))
      i += 2
    } else out += ch === '+' ? ' ' : ch
  }
  return out
}

/** Adds every attested digest a placeholder in `text` carries to `out`. */
function collectDigests(text: string, out: Set<string>): void {
  for (let at = text.indexOf(OPEN); at >= 0; at = text.indexOf(OPEN, at + 1)) {
    const close = text.indexOf(']', at)
    if (close < 0) return
    const digest = placeholderDigest(text.slice(at, close + 1))
    if (digest !== null) out.add(digest)
  }
}

/** Every attested anti-forgery digest one arm presents on its request plane (raw and percent-decoded carriers). */
function presentedDigests(side: ForgeryPlaneSide): Set<string> {
  const out = new Set<string>()
  const texts = [
    ...Object.values(side.fact.requestHeaders),
    side.fact.pathAndQuery,
    side.body ?? '',
  ]
  for (const text of texts) {
    collectDigests(text, out)
    collectDigests(percentDecoded(text), out)
  }
  return out
}

/** Whether `control` and `probe` present one shared attested anti-forgery digest (forgery-plane drift). */
export function sharesAttestedForgeryToken(
  control: ForgeryPlaneSide,
  probe: ForgeryPlaneSide,
): boolean {
  const c = presentedDigests(control)
  if (c.size === 0) return false
  for (const d of presentedDigests(probe)) if (c.has(d)) return true
  return false
}

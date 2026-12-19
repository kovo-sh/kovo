/**
 * C84-W2 (M5): host-minted custody values (pure k2 support leaf): the opaque-value floor, exact host-mint matching by
 * digest, and the one carrier matcher that decides whether a plane holds a value.
 *
 * A plane holds a value when any view `plane-decode.ts` reaches (raw, escaped, base64 / hex unwrapped, bounded by its
 * registered `OOB_PLANE_DECODE_DEPTH` / `OOB_PLANE_DECODE_BYTES` ceilings) shows it case-folded, as UTF-8 decoded bytes,
 * or as the hex of the view's raw bytes. Absence polarity also reads the base64 of the view's raw bytes at all three
 * byte alignments: a base64-shaped value whose decoded bytes sit in a plane is held there even though no text form of it
 * appears. That arm only widens a veto (an absence witness fails), so it never mints a presence credit.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { hash } from 'node:crypto'
import {
  planeWitnessed,
  planesWitnessAbsence,
  searchDecodedPlane,
  type PlanePolarity,
} from './plane-decode.ts'

/** Minimum length (bytes): matches `plane-decode.ts` 16-byte floor for base64 (>=22 chars) / hex (>=32 chars). */
const MIN_OPAQUE_CHARS = 16
const MIN_HEX_OPAQUE_CHARS = 32
/** One base64 quantum: 4 chars carry 3 bytes, so a byte run has 3 alignments against the quantum grid. */
const BASE64_QUANTUM_CHARS = 4
const BASE64_QUANTUM_BYTES = 3

const isHexCode = (c: number): boolean =>
  (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66)
const isAlnumCode = (c: number): boolean =>
  (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)

/** Trimmed non-empty token / watched secret above `plane-decode.ts`'s 16-byte base64 / hex decoding floor. */
export function isOpaqueCustodyValue(v: unknown): v is string {
  if (typeof v !== 'string' || v.length < MIN_OPAQUE_CHARS || v !== v.trim()) return false
  let allHex = true
  for (let i = 0; i < v.length; i++) {
    if (!isHexCode(v.charCodeAt(i))) {
      allHex = false
      break
    }
  }
  return !allHex || v.length >= MIN_HEX_OPAQUE_CHARS
}

/**
 * The value's whole leading base64 quanta in the standard alphabet (`-` / `_` read as `+` / `/`, trailing `=` padding
 * dropped), or `null` when the value is not base64 / base64url text.
 */
function base64CoreOf(value: string): string | null {
  let end = value.length
  while (end > 0 && value.charCodeAt(end - 1) === 0x3d) end--
  let core = ''
  for (let i = 0; i < end; i++) {
    const c = value.charCodeAt(i)
    if (isAlnumCode(c) || c === 0x2b || c === 0x2f) core += value[i]
    else if (c === 0x2d) core += '+'
    else if (c === 0x5f) core += '/'
    else return null
  }
  const whole = core.length - (core.length % BASE64_QUANTUM_CHARS)
  return whole > 0 ? core.slice(0, whole) : null
}

/** The view matcher for `value` under `polarity` (see the module doc). */
function carrierOf(value: string, polarity: PlanePolarity): (view: string) => boolean {
  const needle = value.toLowerCase()
  const core = polarity === 'absence' ? base64CoreOf(value) : null
  return (view: string): boolean => {
    if (view.toLowerCase().includes(needle)) return true
    const raw = Buffer.from(view, 'latin1')
    if (raw.toString('hex').includes(needle) || raw.toString('utf8').toLowerCase().includes(needle))
      return true
    if (core === null) return false
    for (let k = 0; k < BASE64_QUANTUM_BYTES; k++) {
      if (raw.subarray(k).toString('base64').includes(core)) return true
    }
    return false
  }
}

/**
 * `presence`: some plane provably holds `value`; `absence`: every plane is provably free of it. An exhausted decode
 * witnesses neither, so both fail closed.
 */
export function custodyWitness(
  planes: readonly string[],
  value: string,
  polarity: PlanePolarity,
): boolean {
  const matches = carrierOf(value, polarity)
  return polarity === 'absence'
    ? planesWitnessAbsence(planes, matches)
    : planes.some(p => planeWitnessed(searchDecodedPlane(p, matches), 'presence'))
}

/** One host mint joined by the exact sha256 of its plaintext (`digest` = lower-case hex, never the raw value). */
interface MintJoin<O extends string> {
  readonly digest: string
  readonly owner: O
  readonly plaintext: string
}

/**
 * Exact host-minted value matching: a claimed digest joins a mint only when it equals the sha256 of that mint's
 * plaintext (trimmed, case-folded hex). A digest that joins no mint is an unattested claim (`null`).
 */
export function mintLedger<O extends string>(
  mints: readonly { readonly owner: O; readonly plaintext: string }[],
): (claimedDigest: string) => MintJoin<O> | null {
  const byDigest = new Map<string, MintJoin<O>>()
  for (const m of mints) {
    const digest = hash('sha256', m.plaintext, 'hex')
    byDigest.set(digest, Object.freeze({ digest, owner: m.owner, plaintext: m.plaintext }))
  }
  return claimedDigest => byDigest.get(claimedDigest.trim().toLowerCase()) ?? null
}

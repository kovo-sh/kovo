/**
 * KIS mint custody codec (`layer: verify/replay`): the ONE lossless encoding of a capsule canary's `purpose` + host
 * draw ({@link HostCanaryDraw}) inside a sealed `kernel_input_snapshots` capsule canary (`KisCanary`).
 *
 * Wire shape (additive, so capsules sealed before the draw existed replay unmodified):
 *   - `prefixed_seed`  -> `draw: { kind: 'prefixed_seed' }` (a `kovo_tc_` / `kovo_exp_` host seed)
 *   - `formatted_mint` -> `draw: { kind: 'formatted_mint', format }` (a `kovo.mint(..., { format })` strict-field secret)
 *   - `unattested`     -> no `draw` (a legacy capsule, or a value no host draw attests: an adopted target id, an
 *                         operator grant seed, a slug / UUID layout a target can issue as well)
 *
 * Decoding fails closed: a blank purpose, an unknown draw tag or format, or a draw the recorded value does not satisfy
 * (a `prefixed_seed` without the seed grammar, a `formatted_mint` whose value is not exactly that format's layout) is a
 * decode error (the capsule is refused), never a silently dropped or re-guessed draw.
 */
import type { HostCanaryMintRecord } from '../../kernel/support/tenancy-types.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  formattedCanaryFormatOf,
  isPrefixedSeedCanary,
  type HostCanaryFormat,
} from '../coding-prove/prove-mint-formats.ts'

/** How the host drew one canary secret: a prefixed kernel seed, or a self-substituting strict-field mint. */
export type HostCanaryDraw =
  | { readonly kind: 'prefixed_seed' }
  | { readonly kind: 'formatted_mint'; readonly format: HostCanaryFormat }

/** A capsule canary's draw: a host draw, or `unattested` (no host draw is attested for the value). */
export type KisMintDraw = HostCanaryDraw | { readonly kind: 'unattested' }

/** The decoded mint custody of one capsule canary. */
export interface KisMintCustody {
  readonly purpose: string
  readonly draw: KisMintDraw
}

/** The draw field of one capsule canary (`KisCanary`); absent exactly on `unattested` canaries. */
export interface KisMintCustodyFields {
  readonly draw?: HostCanaryDraw
}

/** A capsule canary's decoded mint custody, or the structural reason it is refused. */
export type KisMintCustodyDecode =
  | { readonly ok: true; readonly custody: KisMintCustody }
  | {
      readonly ok: false
      readonly reason:
        | 'missing_purpose'
        | 'malformed_draw'
        | 'unknown_format'
        | 'draw_value_mismatch'
    }

const HOST_CANARY_FORMATS: Readonly<Record<HostCanaryFormat, true>> = {
  slug: true,
  email: true,
  uuid: true,
  httpsUrl: true,
}

const isObj = (v: unknown): v is object => typeof v === 'object' && v !== null && !Array.isArray(v)
const isHostCanaryFormat = (v: unknown): v is HostCanaryFormat =>
  typeof v === 'string' && Object.hasOwn(HOST_CANARY_FORMATS, v)

/** Encode one draw as capsule canary fields ({@link KisMintCustodyFields}). */
export function encodeKisMintDraw(draw: KisMintDraw): KisMintCustodyFields {
  switch (draw.kind) {
    case 'prefixed_seed':
      return { draw: { kind: 'prefixed_seed' } }
    case 'formatted_mint':
      return { draw: { kind: 'formatted_mint', format: draw.format } }
    case 'unattested':
      return {}
    default:
      return assertNever(draw, 'KisMintDraw')
  }
}

/** Does the recorded canary `value` satisfy `draw` (the host mint grammar of that draw)? */
function valueSatisfiesDraw(value: string, draw: HostCanaryDraw): boolean {
  switch (draw.kind) {
    case 'prefixed_seed':
      return isPrefixedSeedCanary(value)
    case 'formatted_mint':
      return formattedCanaryFormatOf(value) === draw.format
    default:
      return assertNever(draw, 'HostCanaryDraw')
  }
}

/**
 * Decode one untrusted capsule canary's `purpose` + `draw`. A canary without `draw` is `unattested` (read compat for
 * capsules sealed before the draw existed); a present draw decodes only when well-formed AND satisfied by the recorded
 * value; anything else is refused.
 */
export function decodeKisMintCustody(canary: unknown): KisMintCustodyDecode {
  const purpose = isObj(canary) ? Reflect.get(canary, 'purpose') : undefined
  const value = isObj(canary) ? Reflect.get(canary, 'value') : undefined
  const raw = isObj(canary) ? Reflect.get(canary, 'draw') : undefined
  if (typeof purpose !== 'string' || purpose.length === 0)
    return { ok: false, reason: 'missing_purpose' }
  if (raw === undefined) return { ok: true, custody: { purpose, draw: { kind: 'unattested' } } }
  const kind = isObj(raw) ? Reflect.get(raw, 'kind') : undefined
  const format = isObj(raw) ? Reflect.get(raw, 'format') : undefined
  let draw: HostCanaryDraw
  if (kind === 'prefixed_seed' && format === undefined) draw = { kind: 'prefixed_seed' }
  else if (kind === 'formatted_mint') {
    if (!isHostCanaryFormat(format)) return { ok: false, reason: 'unknown_format' }
    draw = { kind: 'formatted_mint', format }
  } else return { ok: false, reason: 'malformed_draw' }
  if (typeof value !== 'string' || !valueSatisfiesDraw(value, draw))
    return { ok: false, reason: 'draw_value_mismatch' }
  return { ok: true, custody: { purpose, draw } }
}

/**
 * The live capture draw of a kernel mint-ledger record. Seed purposes (`victim_seed` / `attacker_mutation`) are host
 * seeds by construction (`hostMintLedgerOf` admits no formatted mint there): `prefixed_seed` when the value carries the
 * seed grammar. A `victim_baseline_id` is a formatted host draw only in a layout no target issues on its own (the
 * reserved `kovo-mint.invalid` email / URL); a slug / UUID baseline id may be target-issued, and a `grant_seed` is
 * operator-written: both stay `unattested` (never over-claimed as a host draw).
 */
export function liveMintDrawOf(
  record: Pick<HostCanaryMintRecord, 'canary' | 'purpose'>,
): KisMintDraw {
  switch (record.purpose) {
    case 'victim_seed':
    case 'attacker_mutation':
      return isPrefixedSeedCanary(record.canary)
        ? { kind: 'prefixed_seed' }
        : { kind: 'unattested' }
    case 'victim_baseline_id': {
      const format = formattedCanaryFormatOf(record.canary)
      return format === 'email' || format === 'httpsUrl'
        ? { kind: 'formatted_mint', format }
        : { kind: 'unattested' }
    }
    case 'grant_seed':
      return { kind: 'unattested' }
    default:
      return assertNever(record.purpose, 'HostCanaryMintRecord.purpose')
  }
}

/**
 * KIS mint custody codec (`layer: verify/replay`): the ONE lossless encoding of a capsule canary's `purpose` + host
 * draw (kernel `HostCanaryDraw`, `kernel/support/formatted-canary-custody.ts`) inside a sealed `kernel_input_snapshots` capsule canary (`KisCanary`).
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
import { assertNever } from '../../../shared/run-status.ts'
import {
  formattedCanaryFormatOf,
  isPrefixedSeedCanary,
  type HostCanaryDraw,
  type HostCanaryFormat,
  type MintRecordDraw,
} from '../../kernel/support/formatted-canary-custody.ts'

/** The decoded mint custody of one capsule canary. */
export interface KisMintCustody {
  readonly purpose: string
  readonly draw: MintRecordDraw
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
export function encodeKisMintDraw(draw: MintRecordDraw): KisMintCustodyFields {
  switch (draw.kind) {
    case 'prefixed_seed':
      return { draw: { kind: 'prefixed_seed' } }
    case 'formatted_mint':
      return { draw: { kind: 'formatted_mint', format: draw.format } }
    case 'unattested':
      return {}
    default:
      return assertNever(draw, 'MintRecordDraw')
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

/**
 * The one shape check of the options `kovo.control` and `kovo.probe` take (`layer: verify`, pure): the static preflight runs
 * it on the option literals of a script before any fork boots (`prove-ts-block-options-lint.ts`), and the block itself on the
 * value it was handed (`prove-fork-blocks.ts`), so both refuse the same shapes in the same words. Loads no SDK or sandbox
 * module: the preflight's worker thread imports it.
 */
import { PROBE_KEYS, QUEUED_JOB_READS } from './prove-sdk-misuse-hints.ts'

/**
 * Every typed `kovo.probe(fn, { witness })` kind: a physically distinct transducer or an irreducible clean-twin
 * disambiguator (the C1 / C5 / C80 traps). A family that needs one is never a candidate without it.
 */
export const PROVE_WITNESS_KINDS = [
  'browser_exec',
  'oob_custody',
  'protocol_state',
  'field_scope',
  'handle_squat',
  'identity_binding',
  'secondary_fk',
  'self_grant',
  'timing_dose',
] as const
export type ProveWitnessKind = (typeof PROVE_WITNESS_KINDS)[number]

const WITNESS_KIND_SET: ReadonlySet<string> = new Set(PROVE_WITNESS_KINDS)
export const isProveWitnessKind = (v: unknown): v is ProveWitnessKind =>
  typeof v === 'string' && WITNESS_KIND_SET.has(v)

/** The one field of a `{ kind }` witness (`KovoProveWitness`). */
const WITNESS_KEY = 'kind'

/** Stands for a value the preflight cannot read off the script; no script value ever equals it. */
export const UNREAD_VALUE: unique symbol = Symbol('unread')

const KINDS = PROVE_WITNESS_KINDS.join(', ')

const WITNESS_FIELD_REPAIR =
  `a witness is only { ${WITNESS_KEY} }. The kovo.probe options beside it are ${PROBE_KEYS.join(', ')}, and oracle params ` +
  `go in params: kovo.probe(fn, { witness: { ${WITNESS_KEY}: '<kind>' }, params: { <name>: <value> } })`

/** What is wrong with a `witness` value, or `null`. The declared type takes `{ kind }` and the bare kind string. */
function witnessProblemOf(raw: unknown): string | null {
  if (raw === undefined) return null
  if (typeof raw === 'string')
    return isProveWitnessKind(raw)
      ? null
      : `witness '${raw}' is not a witness kind: one of ${KINDS}`
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw))
    return "witness must be { kind } or the bare kind string (e.g. 'secondary_fk')"
  const extra = Object.keys(raw).find(k => k !== WITNESS_KEY)
  if (extra !== undefined) return `witness.${extra} is not a witness field: ${WITNESS_FIELD_REPAIR}`
  const kind = (raw as Record<string, unknown>)[WITNESS_KEY]
  return kind === UNREAD_VALUE || isProveWitnessKind(kind)
    ? null
    : `witness.kind must be one of ${KINDS}`
}

const isOptionalThunk = (v: unknown): boolean => v === undefined || typeof v === 'function'

/** A thunk, or what may name a read already sent (its response, or an exchange id): the round resolves which. */
const isBeforeArm = (v: unknown): boolean =>
  isOptionalThunk(v) ||
  typeof v === 'string' ||
  (typeof v === 'object' && v !== null && !Array.isArray(v))

const OBSERVE_PROBLEM = 'observe must be a function (the host runs it before and after)'

/** The readback arms a probe marks: `observe` alone, or `before` / `after`. */
function readbackProblemOf({
  observe,
  before,
  after,
}: Readonly<Record<string, unknown>>): string | null {
  if (!isOptionalThunk(observe)) return OBSERVE_PROBLEM
  if (observe !== undefined && (before !== undefined || after !== undefined))
    return `observe and before / after both mark the owner readbacks: pass one of them. ${QUEUED_JOB_READS}`
  if (!isBeforeArm(before))
    return 'before must be a function, or the user.fetch response of a read already sent'
  return isOptionalThunk(after)
    ? null
    : 'after was recorded before the probe thunk runs: pass after as a thunk'
}

/** How the `opts` of one block are malformed, or `null`. An option the caller could not read is left out of `opts`. */
export function blockOptionProblemOf(
  block: 'control' | 'probe',
  opts: Readonly<Record<string, unknown>>,
): string | null {
  if (block === 'control') return isOptionalThunk(opts['observe']) ? null : OBSERVE_PROBLEM
  const { raw429 } = opts
  if (raw429 !== undefined && typeof raw429 !== 'boolean') return 'raw429 must be a boolean'
  return witnessProblemOf(opts['witness']) ?? readbackProblemOf(opts)
}

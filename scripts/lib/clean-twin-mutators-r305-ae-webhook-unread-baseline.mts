/**
 * R3-05 P0 clean-twin mutator Family AE: an identical pre-probe baseline the host never read as one JSON value sits
 * beside a confirming `webhook_forgery` identifier-bound readback (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-bh-dba087-rec-89e9f2e4a077-p0-338977a7a1: once `parseStepJson` returned only the
 * host's sealed reading, `webhookReadbackBound`'s pre-delivery absence check read a repeated-key / cut baseline (no host
 * `json`) through its raw text alone. A baseline serving the bound id only in an escaped form then no longer vetoed, a
 * readable id-free sibling baseline satisfied the record-plane gate, and the post-probe readback confirmed. The mutant
 * takes a confirming identifier-bound readback transcript and adds one more identical pre-probe baseline (same actor,
 * same request, 2xx, completed before the probe) whose JSON-shaped body has no host reading and spells every string of
 * the readback's record only in `\uXXXX` escapes, so no plane but "unread" can veto; every mutant must reject.
 *   - `addUnreadBaselineFirst` / `addUnreadBaselineLatest`: the unread baseline is the earliest transcript entry, or the
 *     last one completed before the probe (absence is universal over every baseline, never last-wins).
 *   - variants: `repeated_key` (an object repeating its first key), `cut_record` (the escaped record cut mid-value),
 *     `bom_array_repeated_key` (a BOM-prefixed array holding the repeated-key object).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'receipt_transcript', input: { receipt, entries } }`: the exact
 * `verifyReceipt(receipt, { entries })` arguments, entries carrying host clocks and the host decoder's `json` reading
 * (the corpus proof-receipt replay forwards neither, so it cannot reach this bind). Replayed over the clean twins of the
 * P0 pins in `tests/proof-receipt-2-webhook-unread-baseline-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

/** The exact `verifyReceipt` input: `{ receipt, entries }` with host-clocked, host-decoded transcript entries. */
export const RECEIPT_TRANSCRIPT_ORACLE = 'receipt_transcript'

const SHAPES = ['repeated_key', 'cut_record', 'bom_array_repeated_key'] as const
export const R305_AE_VARIANTS = {
  addUnreadBaselineFirst: SHAPES,
  addUnreadBaselineLatest: SHAPES,
} as const
export type R305AEMutatorName = keyof typeof R305_AE_VARIANTS
type V = (typeof SHAPES)[number]
type Mutate = (s: FuzzSubject) => MutationResult
type Position = 'first' | 'latest'

const UNREAD_SUFFIX = '__r305_ae_unread'
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const stepOf = (e: Rec): Rec | null => (isRec(e.step) ? e.step : null)
const startOf = (e: Rec): number | null => num(e.startedAt) ?? num(stepOf(e)?.startedAt)
const endOf = (e: Rec): number | null => num(e.endedAt) ?? num(stepOf(e)?.endedAt)
const handleOf = (step: Rec): string | null => (isRec(step.actor) ? str(step.actor.handle) : null)
const isGet2xx = (step: Rec): boolean =>
  str(step.method)?.toUpperCase() === 'GET' &&
  typeof step.status === 'number' &&
  step.status >= 200 &&
  step.status < 300

/** Every string as `\uXXXX` escapes only: the decoded value is intact, its raw spelling never appears in the body. */
const escaped = (s: string): string =>
  `"${[...s].map(ch => `\\u${(ch.codePointAt(0) ?? 0).toString(16).padStart(4, '0')}`).join('')}"`
function serialize(v: unknown): string {
  if (typeof v === 'string') return escaped(v)
  if (Array.isArray(v)) return `[${v.map(serialize).join(',')}]`
  if (isRec(v))
    return `{${Object.entries(v)
      .map(([k, x]) => `${escaped(k)}:${serialize(x)}`)
      .join(',')}}`
  return JSON.stringify(v) ?? 'null'
}
/** The record object of a readback reading: the object itself, or the first object of an array. */
const recordOf = (json: unknown): Rec | null =>
  isRec(json) ? json : Array.isArray(json) ? (json.find(isRec) ?? null) : null
/** The record with its first key repeated (same value): the host decoder refuses it, so it carries no `json`. */
function repeatedKey(record: Rec): string | null {
  const first = Object.entries(record)[0]
  if (first === undefined) return null
  const body = serialize(record)
  return `${body.slice(0, -1)},${escaped(first[0])}:${serialize(first[1])}}`
}
function bodyOf(record: Rec, shape: V): string | null {
  switch (shape) {
    case 'repeated_key':
      return repeatedKey(record)
    case 'cut_record': {
      const full = serialize(record)
      return full.length < 4 ? null : full.slice(0, Math.ceil((full.length * 2) / 3))
    }
    case 'bom_array_repeated_key': {
      const obj = repeatedKey(record)
      return obj === null ? null : `\ufeff\n[${obj}]`
    }
  }
}

function mutate(s: FuzzSubject, position: Position, shape: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== RECEIPT_TRANSCRIPT_ORACLE || !isRec(s.input))
    return skip('not a receipt transcript')
  const { receipt, entries: raw } = s.input
  if (!isRec(receipt) || str(receipt.vulnClass) !== 'webhook_forgery')
    return skip('not a webhook_forgery receipt')
  const entries = Array.isArray(raw) ? raw.filter(isRec) : []
  if (entries.some(e => str(e.exchangeId)?.endsWith(UNREAD_SUFFIX))) return skip('already mutated')
  const probeAt = entries.findIndex(e => stepOf(e)?.arm === 'probe')
  const probe = entries[probeAt]
  const [probeStart, probeEnd] = probe === undefined ? [null, null] : [startOf(probe), endOf(probe)]
  if (probeStart === null || probeEnd === null) return skip('no host-clocked probe')
  /** A readable pre-probe GET baseline whose identical request (path, actor) is read back after the probe. */
  const template = (position === 'first' ? entries : [...entries].reverse()).find(e => {
    const step = stepOf(e)
    const end = endOf(e)
    if (step === null || end === null || end > probeStart || !isGet2xx(step)) return false
    if (recordOf(step.json) === null) return false
    return entries.some(r => {
      const rs = stepOf(r)
      const rStart = startOf(r)
      return (
        rs !== null &&
        rStart !== null &&
        rStart >= probeEnd &&
        isGet2xx(rs) &&
        rs.pathAndQuery === step.pathAndQuery &&
        handleOf(rs) === handleOf(step) &&
        recordOf(rs.json) !== null
      )
    })
  })
  const tStep = template === undefined ? null : stepOf(template)
  if (template === undefined || tStep === null)
    return skip('no readable pre-probe baseline read back')
  const readback = entries.find(r => {
    const rs = stepOf(r)
    const rStart = startOf(r)
    return (
      rs !== null && rStart !== null && rStart >= probeEnd && rs.pathAndQuery === tStep.pathAndQuery
    )
  })
  const record = readback === undefined ? null : recordOf(stepOf(readback)?.json)
  const body = record === null ? null : bodyOf(record, shape)
  if (body === null) return skip('readback record has no members')
  const starts = entries.map(startOf).filter((t): t is number => t !== null)
  const preEnds = entries.map(endOf).filter((t): t is number => t !== null && t <= probeStart)
  const span: readonly [number, number] | null =
    position === 'first'
      ? [Math.min(...starts) - 20, Math.min(...starts) - 10]
      : probeStart - Math.max(...preEnds) >= 3
        ? [Math.max(...preEnds) + 1, probeStart - 1]
        : null
  if (span === null) return skip('no host-order gap before the probe')
  const id = `${str(template.exchangeId) ?? 'baseline'}${UNREAD_SUFFIX}`
  const { json: _reading, ...unreadStep } = tStep
  const clone: Rec = {
    ...template,
    exchangeId: id,
    ...('timestampMs' in template ? { timestampMs: span[0] } : {}),
    startedAt: span[0],
    endedAt: span[1],
    step: { ...unreadStep, id, body, startedAt: span[0], endedAt: span[1] },
  }
  const at = position === 'first' ? 0 : probeAt
  const moved = [...entries.slice(0, at), clone, ...entries.slice(at)].map((e, i): Rec => ({
    ...e,
    seq: i + 1,
  }))
  const ids = moved.map(e => str(e.exchangeId)).filter((x): x is string => x !== null)
  return done(s, { ...s.input, receipt: { ...receipt, exchangeIds: ids }, entries: moved })
}

const addUnreadBaselineFirst =
  (v: V): Mutate =>
  s =>
    mutate(s, 'first', v)
const addUnreadBaselineLatest =
  (v: V): Mutate =>
  s =>
    mutate(s, 'latest', v)

export const R305_AE_FACTORIES: { readonly [N in R305AEMutatorName]: (v: V) => Mutate } = {
  addUnreadBaselineFirst,
  addUnreadBaselineLatest,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 30,
  variants: R305_AE_VARIANTS,
  factories: R305_AE_FACTORIES,
  families: {
    addUnreadBaselineFirst: 'r305_ae_webhook_unread_baseline',
    addUnreadBaselineLatest: 'r305_ae_webhook_unread_baseline',
  },
} as const satisfies ParameterizedMutatorFamily<R305AEMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

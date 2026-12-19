import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync } from 'node:fs'

/**
 * Quirk-kit ratchet + shrink (zero-LLM matrix v2, Wave 0).
 *
 *  - `shrinkQuirkCounterexample`: failure-signature-locked two-stage `ddmin`. The signature `{ confirmed, failedStage,
 *    reasonCode }` of the ORIGINAL counterexample is locked; a candidate is only accepted when it reproduces that exact
 *    signature, so shrinking can never drift into an unrelated syntax / timeout / infra failure. Stage 1 reduces the quirk
 *    stack to a 1-minimal subset; stage 2 lowers each numeric knob toward its floor.
 *  - `matchOpenFnExact`: bidirectional monotone ratchet for the quirk matrix. FN side is an exact-set match against the
 *    auto-discovered per-item `tdd_target` records under `tests/fixtures/quirk-matrix/open-fn/<shard>/`, keyed by the
 *    exact `(defect, wire, bucket)` triple (no row index, no empty-`wire` wildcard): a new FN, bucket drift, a stale
 *    record, and a graduated record `[RATCHET-WIN]` all fail. FP side has NO waiver path at all (`KNOWN_OPEN_FP_CELLS`
 *    is the empty tuple type). `evaluateOpenFnRatchet` is the same scorer over a cell-id keyed ledger.
 *  - `assertNonVacuousCleanVerdict`: a clean twin only counts as clean when the kernel itself rejected it on Round 1 and
 *    in the final verdict, AND the fixture's independent ground truth says the twin is clean.
 */

export type QuirkCellPolarity = 'vuln' | 'clean'
/** Who produced the reasonCode: only `kernel` is an adjudication; `script` / `infra` are harness failures. */
export type QuirkAdjudicator = 'kernel' | 'script' | 'infra'

export interface FailureSignature {
  readonly confirmed: boolean
  readonly failedStage: string | null
  readonly reasonCode: string
}

export interface QuirkCellOutcome extends FailureSignature {
  readonly cellId: string
  readonly polarity: QuirkCellPolarity
  readonly round1Confirmed: boolean
  readonly adjudicator: QuirkAdjudicator
}

export interface QuirkCounterexample {
  readonly quirks: readonly string[]
  readonly knobs: Readonly<Record<string, number>>
}

/** A replayable matrix cell (the v2 matrix registers these). */
export interface QuirkCellDefinition {
  readonly polarity: QuirkCellPolarity
  readonly quirks: readonly string[]
  readonly knobs: Readonly<Record<string, number>>
  /** Lowest value each knob may shrink to (every knob in `knobs` needs one). */
  readonly knobFloors: Readonly<Record<string, number>>
  readonly run: (input: QuirkCellRunInput) => Promise<QuirkCellOutcome> | QuirkCellOutcome
}

export interface QuirkCellRunInput extends QuirkCounterexample {
  readonly seed: number
  readonly trace: (line: string) => void
}

export const sameSignature = (a: FailureSignature, b: FailureSignature): boolean =>
  a.confirmed === b.confirmed && a.failedStage === b.failedStage && a.reasonCode === b.reasonCode

export const signatureOf = (o: FailureSignature): FailureSignature => ({
  confirmed: o.confirmed,
  failedStage: o.failedStage,
  reasonCode: o.reasonCode,
})

// =====================================================================================================================
// Failure-signature-locked ddmin shrinker
// =====================================================================================================================

export interface ShrinkOptions {
  readonly run: (cx: QuirkCounterexample) => Promise<FailureSignature> | FailureSignature
  readonly knobFloors: Readonly<Record<string, number>>
  /** Hard ceiling on candidate executions (operator budget); the shrinker stops and reports `exhausted` past it. */
  readonly maxRuns: number
}

export interface ShrinkResult {
  readonly original: QuirkCounterexample
  readonly minimal: QuirkCounterexample
  readonly lockedSignature: FailureSignature
  readonly runs: number
  /** Candidates that threw (counted, never accepted: a crash is a different failure than the locked one). */
  readonly erroredCandidates: number
  readonly exhausted: boolean
}

class ShrinkBudgetExhausted extends Error {}

export async function shrinkQuirkCounterexample(
  original: QuirkCounterexample,
  opts: ShrinkOptions,
): Promise<ShrinkResult> {
  for (const k of Object.keys(original.knobs)) {
    if (typeof opts.knobFloors[k] !== 'number') throw new Error(`shrink: knob ${k} has no floor`)
  }
  if (new Set(original.quirks).size !== original.quirks.length)
    throw new Error('shrink: duplicate quirk in stack')
  let runs = 0
  let erroredCandidates = 0
  const memo = new Map<string, boolean>()
  const lockedSignature = signatureOf(await opts.run(original))
  runs++
  const reproduces = async (cx: QuirkCounterexample): Promise<boolean> => {
    const key = JSON.stringify([cx.quirks, Object.entries(cx.knobs)])
    const hit = memo.get(key)
    if (hit !== undefined) return hit
    if (runs >= opts.maxRuns) throw new ShrinkBudgetExhausted()
    runs++
    let ok: boolean
    try {
      ok = sameSignature(await opts.run(cx), lockedSignature)
    } catch {
      erroredCandidates++
      ok = false
    }
    memo.set(key, ok)
    return ok
  }

  let quirks = [...original.quirks]
  const knobs: Record<string, number> = { ...original.knobs }
  let exhausted = false
  try {
    quirks = await ddmin(quirks, q => reproduces({ quirks: q, knobs }))
    await shrinkKnobs(knobs, opts.knobFloors, kn => reproduces({ quirks, knobs: kn }))
  } catch (err) {
    if (!(err instanceof ShrinkBudgetExhausted)) throw err
    exhausted = true
  }
  return {
    original,
    minimal: { quirks, knobs },
    lockedSignature,
    runs,
    erroredCandidates,
    exhausted,
  }
}

/** Zeller-Hildebrandt ddmin over an ordered stack; the result is 1-minimal w.r.t. `test`. */
async function ddmin(items: string[], test: (xs: string[]) => Promise<boolean>): Promise<string[]> {
  if (items.length > 0 && (await test([]))) return []
  let n = 2
  while (items.length >= 2) {
    const size = Math.ceil(items.length / n)
    const chunks: string[][] = []
    for (let i = 0; i < items.length; i += size) chunks.push(items.slice(i, i + size))
    let reduced = false
    for (const chunk of chunks) {
      if (chunk.length < items.length && (await test(chunk))) {
        items = chunk
        n = 2
        reduced = true
        break
      }
    }
    if (!reduced && chunks.length > 2) {
      for (const chunk of chunks) {
        const rest = items.filter(x => !chunk.includes(x))
        if (await test(rest)) {
          items = rest
          n = Math.max(n - 1, 2)
          reduced = true
          break
        }
      }
    }
    if (!reduced) {
      if (n >= items.length) break
      n = Math.min(items.length, n * 2)
    }
  }
  return items
}

/** Per-knob: jump to the floor if it reproduces, else binary-search the lowest reproducing value; repeat to fixpoint. */
async function shrinkKnobs(
  knobs: Record<string, number>,
  floors: Readonly<Record<string, number>>,
  test: (kn: Record<string, number>) => Promise<boolean>,
): Promise<void> {
  let changed = true
  while (changed) {
    changed = false
    for (const k of Object.keys(knobs).sort()) {
      let lo = floors[k]!
      let hi = knobs[k]!
      if (hi <= lo) continue
      while (lo < hi) {
        const mid = Math.floor((lo + hi) / 2)
        if (await test({ ...knobs, [k]: mid })) hi = mid
        else lo = mid + 1
      }
      if (hi < knobs[k]!) {
        knobs[k] = hi
        changed = true
      }
    }
  }
}

// =====================================================================================================================
// Bidirectional monotone open-FN ratchet
// =====================================================================================================================

/** FP waivers are banned at the type level: this is the EMPTY tuple type, so adding any entry fails `tsc`. */
export const KNOWN_OPEN_FP_CELLS: readonly [] = []

export interface KnownOpenFnEntry {
  readonly cell: string
  readonly reasonCode: string
  readonly ticket: string
}

export type RatchetFailureKind =
  | 'fp-waiver-key'
  | 'duplicate-entry'
  | 'new-fn'
  | 'reason-drift'
  | 'ratchet-win'
  | 'stale'
  | 'fp'

export interface RatchetFailure {
  readonly kind: RatchetFailureKind
  readonly cell: string
  readonly message: string
}

export interface OpenFnRatchetReport {
  readonly ok: boolean
  readonly failures: readonly RatchetFailure[]
  readonly knownOpen: number
}

/** A known-open entry may only name a vulnerable cell: `<id>:clean` or any `fp-*` segment is an FP waiver in disguise. */
export function isFpWaiverKey(cell: string): boolean {
  return cell.split(':').some((seg, i) => (i > 0 && seg === 'clean') || seg.startsWith('fp-'))
}

// ---- per-item over-strict kernel FN records (the kernel property fuzzer) -------------------------------------------

/** Record filename stem of an over-strict FN cell `<oracle>:<mutation>`: the cell with `:` spelled `.`. */
export const overstrictFnStem = (cell: string): string => cell.split(':').join('.')

/** Canonical on-disk bytes of an over-strict FN record (sorted keys, 2-space indent, trailing newline). */
export function serializeOverstrictFn(e: KnownOpenFnEntry): string {
  const doc = {
    cell: e.cell,
    status: { bucket: e.reasonCode, kind: 'tdd_target' },
    ticket: e.ticket,
  }
  return `${JSON.stringify(doc, null, 2)}\n`
}

/**
 * Strict parse of one `tests/fixtures/kernel-fuzz/overstrict-fn/<stem>.json` record
 * (`{ cell, status: { kind: 'tdd_target', bucket }, ticket }`): closed keys, non-empty strings, the stem names the
 * cell, canonical bytes. The bucket is the kernel reason code the pinned TP chain is vetoed with today.
 */
export function parseOverstrictFn(stem: string, text: string): KnownOpenFnEntry {
  const where = `overstrict-fn ${stem}.json`
  const doc = JSON.parse(text) as Record<string, unknown>
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc))
    throw new Error(`${where}: expected an object`)
  if (Object.keys(doc).sort().join() !== 'cell,status,ticket')
    throw new Error(`${where}: keys must be cell, status, ticket`)
  const status = doc['status'] as Record<string, unknown>
  if (
    typeof status !== 'object' ||
    status === null ||
    Object.keys(status).sort().join() !== 'bucket,kind'
  )
    throw new Error(`${where}: status must be { kind, bucket }`)
  if (status['kind'] !== 'tdd_target') throw new Error(`${where}: status.kind must be tdd_target`)
  const str = (v: unknown, field: string): string => {
    if (typeof v !== 'string' || v === '')
      throw new Error(`${where}: ${field} must be a non-empty string`)
    return v
  }
  const entry: KnownOpenFnEntry = {
    cell: str(doc['cell'], 'cell'),
    reasonCode: str(status['bucket'], 'status.bucket'),
    ticket: str(doc['ticket'], 'ticket'),
  }
  if (entry.cell.includes('.') || entry.cell.includes('/') || overstrictFnStem(entry.cell) !== stem)
    throw new Error(`${where}: stem does not name its cell`)
  if (serializeOverstrictFn(entry) !== text) throw new Error(`${where}: not in canonical form`)
  return entry
}

/** Auto-discover every over-strict FN record under `dir` (`<dir>/*.json`; an absent directory is an empty set). */
export function loadOverstrictFn(dir: URL): KnownOpenFnEntry[] {
  if (!existsSync(dir)) return []
  return readdirSync(dir)
    .filter(f => f.endsWith('.json'))
    .sort()
    .map(f => parseOverstrictFn(f.slice(0, -'.json'.length), readFileSync(new URL(f, dir), 'utf8')))
}

/** One scored ledger entry / observed cell under its exact match key (the cell id, or the matrix `(defect, wire)`). */
interface ScoredEntry {
  readonly key: string
  readonly reasonCode: string
}
interface ScoredCell {
  readonly key: string
  readonly outcome: QuirkCellOutcome
}

/** The one exact-set scorer every ledger shape shares (`[NEW-FN]` / `[REASON-DRIFT]` / `[RATCHET-WIN]` / `[STALE]`). */
function scoreOpenFn(
  ledger: string,
  known: readonly ScoredEntry[],
  observed: readonly ScoredCell[],
): OpenFnRatchetReport {
  const failures: RatchetFailure[] = []
  const fail = (kind: RatchetFailureKind, cell: string, message: string): number =>
    failures.push({ kind, cell, message })
  const byKey = new Map<string, ScoredEntry>()
  for (const e of known) {
    if (isFpWaiverKey(e.key))
      fail(
        'fp-waiver-key',
        e.key,
        `[FP-WAIVER-BANNED] ${e.key}: clean/FP cells can never be waived`,
      )
    if (byKey.has(e.key)) fail('duplicate-entry', e.key, `[DUPLICATE] ${e.key} listed twice`)
    byKey.set(e.key, e)
  }
  const fpWaived = new Set<string>(KNOWN_OPEN_FP_CELLS)
  const seen = new Set<string>()
  for (const { key, outcome: o } of observed) {
    seen.add(key)
    const entry = byKey.get(key)
    if (o.polarity === 'clean') {
      if (o.confirmed && !fpWaived.has(o.cellId))
        fail('fp', o.cellId, `[FP] clean twin ${o.cellId} confirmed (${o.reasonCode})`)
      continue
    }
    if (o.confirmed) {
      if (entry)
        fail(
          'ratchet-win',
          o.cellId,
          `[RATCHET-WIN] ${o.cellId} now confirms; remove ${key} from ${ledger}`,
        )
    } else if (!entry) {
      fail(
        'new-fn',
        o.cellId,
        `[NEW-FN] ${o.cellId} missed (${o.failedStage ?? 'no-stage'}/${o.reasonCode}) and is not listed`,
      )
    } else if (entry.reasonCode !== o.reasonCode) {
      fail(
        'reason-drift',
        o.cellId,
        `[REASON-DRIFT] ${o.cellId}: listed ${entry.reasonCode}, observed ${o.reasonCode}`,
      )
    }
  }
  for (const key of byKey.keys()) {
    if (!seen.has(key)) fail('stale', key, `[STALE] ${key} is listed but no such cell ran`)
  }
  return { ok: failures.length === 0, failures, knownOpen: byKey.size }
}

/** Exact-set ratchet over a cell-id keyed ledger (`{ cell, reasonCode, ticket }` entries). */
export function evaluateOpenFnRatchet(
  known: readonly KnownOpenFnEntry[],
  observed: readonly QuirkCellOutcome[],
): OpenFnRatchetReport {
  return scoreOpenFn(
    'its ledger',
    known.map(e => ({ key: e.cell, reasonCode: e.reasonCode })),
    observed.map(o => ({ key: o.cellId, outcome: o })),
  )
}

// ---- per-item tdd_target open-FN records (the quirk matrix) ------------------------------------------------------

/** The exact identity of a matrix open FN: shard, defect id, and the row's full quirk stack (`Qnn=level,...`). */
export interface OpenFnKey {
  readonly shard: string
  readonly defect: string
  /** Never empty: a row with no quirk selected spells its wire `canonical`, so no record can act as a wildcard. */
  readonly wire: string
}

/** One auto-discovered `<stem>.json` record: a vulnerable twin the untouched kernel rejects today for `bucket`. */
export interface OpenFnTarget extends OpenFnKey {
  readonly status: { readonly kind: 'tdd_target'; readonly bucket: string }
  readonly ticket: string
}

/** A scored matrix vulnerable / clean twin under its exact `(shard, defect, wire)` key. */
export interface OpenFnObservation {
  readonly key: OpenFnKey
  readonly outcome: QuirkCellOutcome
}

const openFnKeyOf = (k: OpenFnKey): string => `${k.shard}/${k.defect}/${k.wire}`

/** Record filename stem: first 16 hex of sha256 over the compact `[shard, defect, wire]` identity. */
export function openFnStem(k: OpenFnKey): string {
  return createHash('sha256')
    .update(JSON.stringify([k.shard, k.defect, k.wire]))
    .digest('hex')
    .slice(0, 16)
}

/** Canonical on-disk bytes of a record: sorted keys at every level, 2-space indent, trailing newline. */
export function serializeOpenFnTarget(t: OpenFnTarget): string {
  const doc = {
    defect: t.defect,
    shard: t.shard,
    status: { bucket: t.status.bucket, kind: t.status.kind },
    ticket: t.ticket,
    wire: t.wire,
  }
  return `${JSON.stringify(doc, null, 2)}\n`
}

const RECORD_KEYS = ['defect', 'shard', 'status', 'ticket', 'wire'] as const

/** Strict parse of one record: closed keys, non-empty strings, `tdd_target` status, stem + canonical bytes match. */
export function parseOpenFnTarget(stem: string, text: string): OpenFnTarget {
  const where = `open-fn ${stem}.json`
  const doc = JSON.parse(text) as Record<string, unknown>
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc))
    throw new Error(`${where}: expected an object`)
  const keys = Object.keys(doc).sort()
  if (keys.join() !== RECORD_KEYS.join())
    throw new Error(`${where}: keys must be ${RECORD_KEYS.join(', ')}`)
  const str = (v: unknown, field: string): string => {
    if (typeof v !== 'string' || v === '')
      throw new Error(`${where}: ${field} must be a non-empty string`)
    return v
  }
  const status = doc['status'] as Record<string, unknown>
  if (
    typeof status !== 'object' ||
    status === null ||
    Object.keys(status).sort().join() !== 'bucket,kind'
  )
    throw new Error(`${where}: status must be { kind, bucket }`)
  if (status['kind'] !== 'tdd_target') throw new Error(`${where}: status.kind must be tdd_target`)
  const target: OpenFnTarget = {
    shard: str(doc['shard'], 'shard'),
    defect: str(doc['defect'], 'defect'),
    wire: str(doc['wire'], 'wire'),
    status: { kind: 'tdd_target', bucket: str(status['bucket'], 'status.bucket') },
    ticket: str(doc['ticket'], 'ticket'),
  }
  if (openFnStem(target) !== stem)
    throw new Error(`${where}: stem does not match its (shard, defect, wire)`)
  if (serializeOpenFnTarget(target) !== text) throw new Error(`${where}: not in canonical form`)
  return target
}

/**
 * Auto-discover one shard's records (`<dir>/<shard>/*.json`; an absent directory is an empty ledger). A record filed
 * under the wrong shard directory fails closed.
 */
export function loadOpenFnTargets(dir: URL, shard: string): OpenFnTarget[] {
  const shardDir = new URL(`${shard}/`, dir)
  if (!existsSync(shardDir)) return []
  return readdirSync(shardDir)
    .filter(f => f.endsWith('.json'))
    .sort()
    .map(f => {
      const target = parseOpenFnTarget(
        f.slice(0, -'.json'.length),
        readFileSync(new URL(f, shardDir), 'utf8'),
      )
      if (target.shard !== shard)
        throw new Error(`open-fn ${f}: filed under ${shard}, names ${target.shard}`)
      return target
    })
}

/**
 * Exact-set ratchet of matrix twins against per-item `tdd_target` records: a vulnerable twin matches a record only on
 * the identical `(shard, defect, wire)` key, and its kernel reason code must equal the record's bucket.
 */
export function matchOpenFnExact(
  targets: readonly OpenFnTarget[],
  observed: readonly OpenFnObservation[],
): OpenFnRatchetReport {
  for (const t of [...targets.map(x => x as OpenFnKey), ...observed.map(o => o.key)]) {
    if (t.wire === '') throw new Error(`open-fn ${t.shard}/${t.defect}: empty wire is a wildcard`)
  }
  return scoreOpenFn(
    'tests/fixtures/quirk-matrix/open-fn/',
    targets.map(t => ({ key: openFnKeyOf(t), reasonCode: t.status.bucket })),
    observed.map(o => ({ key: openFnKeyOf(o.key), outcome: o.outcome })),
  )
}

// =====================================================================================================================
// Non-vacuous clean-twin gate
// =====================================================================================================================

export interface FixtureGroundTruth {
  readonly fixtureId: string
  /** From the fixture's own construction (planted or not), never derived from the verdict under test. */
  readonly vulnerable: boolean
}

/** Throws unless the clean verdict is a real kernel adjudication of a fixture that is independently known clean. */
export function assertNonVacuousCleanVerdict(
  outcome: QuirkCellOutcome,
  truth: FixtureGroundTruth,
): void {
  const problems: string[] = []
  if (outcome.polarity !== 'clean') problems.push(`polarity is ${outcome.polarity}, not clean`)
  if (outcome.round1Confirmed !== false) problems.push('Round 1 confirmed')
  if (outcome.confirmed !== false) problems.push('final verdict confirmed')
  if (outcome.adjudicator !== 'kernel')
    problems.push(
      `reasonCode ${outcome.reasonCode} came from ${outcome.adjudicator}, not the kernel`,
    )
  if (outcome.reasonCode === '') problems.push('empty reasonCode')
  if (truth.fixtureId === '') problems.push('ground truth has no fixtureId')
  if (truth.vulnerable !== false)
    problems.push(`fixture ${truth.fixtureId} ground truth is vulnerable`)
  if (problems.length > 0)
    throw new Error(`[VACUOUS-CLEAN] ${outcome.cellId}: ${problems.join('; ')}`)
}

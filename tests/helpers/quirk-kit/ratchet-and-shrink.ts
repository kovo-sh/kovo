/**
 * Quirk-kit ratchet + shrink (zero-LLM matrix v2, Wave 0).
 *
 *  - `shrinkQuirkCounterexample`: failure-signature-locked two-stage `ddmin`. The signature `{ confirmed, failedStage,
 *    reasonCode }` of the ORIGINAL counterexample is locked; a candidate is only accepted when it reproduces that exact
 *    signature, so shrinking can never drift into an unrelated syntax / timeout / infra failure. Stage 1 reduces the quirk
 *    stack to a 1-minimal subset; stage 2 lowers each numeric knob toward its floor.
 *  - `evaluateOpenFnRatchet`: bidirectional monotone ratchet. FN side is an exact-set match against
 *    `known-open-fn.json` (new FN, reasonCode drift, stale entry, and graduated entry `[RATCHET-WIN]` all fail); FP side
 *    has NO waiver path at all (`KNOWN_OPEN_FP_CELLS` is the empty tuple type).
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

/** A replayable matrix cell (the v2 matrix registers these; `scripts/replay-quirk-cell.mts` drives them). */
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

/** Strict parse of `known-open-fn.json` (`{ "version": 1, "entries": [{ cell, reasonCode, ticket }] }`). */
export function parseKnownOpenFn(json: unknown): KnownOpenFnEntry[] {
  const doc = json as { version?: unknown; entries?: unknown }
  if (typeof doc !== 'object' || doc === null || doc.version !== 1 || !Array.isArray(doc.entries)) {
    throw new Error('known-open-fn: expected { version: 1, entries: [...] }')
  }
  return doc.entries.map((e: unknown, i: number) => {
    const r = e as Record<string, unknown>
    const fields = ['cell', 'reasonCode', 'ticket'] as const
    if (
      typeof r !== 'object' ||
      r === null ||
      fields.some(f => typeof r[f] !== 'string' || r[f] === '')
    ) {
      throw new Error(`known-open-fn: entry ${i} needs non-empty string cell, reasonCode, ticket`)
    }
    if (Object.keys(r).some(k => !(fields as readonly string[]).includes(k)))
      throw new Error(`known-open-fn: entry ${i} has unknown keys`)
    return {
      cell: r.cell as string,
      reasonCode: r.reasonCode as string,
      ticket: r.ticket as string,
    }
  })
}

export function evaluateOpenFnRatchet(
  known: readonly KnownOpenFnEntry[],
  observed: readonly QuirkCellOutcome[],
): OpenFnRatchetReport {
  const failures: RatchetFailure[] = []
  const fail = (kind: RatchetFailureKind, cell: string, message: string): number =>
    failures.push({ kind, cell, message })
  const byCell = new Map<string, KnownOpenFnEntry>()
  for (const e of known) {
    if (isFpWaiverKey(e.cell))
      fail(
        'fp-waiver-key',
        e.cell,
        `[FP-WAIVER-BANNED] ${e.cell}: clean/FP cells can never be waived`,
      )
    if (byCell.has(e.cell)) fail('duplicate-entry', e.cell, `[DUPLICATE] ${e.cell} listed twice`)
    byCell.set(e.cell, e)
  }
  const fpWaived = new Set<string>(KNOWN_OPEN_FP_CELLS)
  const seen = new Set<string>()
  for (const o of observed) {
    seen.add(o.cellId)
    const entry = byCell.get(o.cellId)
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
          `[RATCHET-WIN] ${o.cellId} now confirms; remove it from known-open-fn.json`,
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
  for (const cell of byCell.keys()) {
    if (!seen.has(cell)) fail('stale', cell, `[STALE] ${cell} is listed but no such cell ran`)
  }
  return { ok: failures.length === 0, failures, knownOpen: byCell.size }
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

/**
 * Constructive bounded model checker (BMC) over the untouched confirmation kernel (pure, deterministic, no I/O, `$0`).
 *
 * A family spec enumerates a small finite domain and builds each cell's whole multi-exchange wire trace from scratch (no
 * corpus seed, no mutation), so a cell is realized by construction. For every trace:
 *  - `isCleanTwin` decides from the trace's own wire / custody facts (never the cell that built it) whether the kernel
 *    must reject it, and names the guard that owns the rejection;
 *  - `evaluate` runs the real kernel on a fresh `createKernel()`; the trace is deep-frozen first, so a verdict can
 *    neither write to it nor share state with another cell.
 * A confirming clean twin is a false positive, shrunk to a minimal witness (`clean-twin-bmc-shrink.mts`).
 *
 * Non-vacuity (fail closed in `settleFuzzerRun`): every family checks >= 1 clean twin, no cell is unrealized, every
 * paired positive witness confirms, every declared reject guard fires on >= 1 clean twin, and no clean twin is turned
 * away by a harness-misuse code (or a malformed spec it did not declare) before the guard under test could see it.
 */
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import type { HostDeltaMint } from '../../src/server/kernel/causal/delta-witness.ts'
import { type BmcShrunkWitness, shrinkBmcWitness } from './clean-twin-bmc-shrink.mts'

export type BmcFamilyId =
  | 'jwt_auth'
  | 'header_redirect_cors'
  | 'causal_tenancy_rbac'
  | 'state_race'
  | 'db_bracket'
  | 'browser_csrf'
  | 'missing_auth'
export type BmcTier = 'fast' | 'deep'

/** Host custody of one forged-JWT round: what the host forged and minted, never what the verdict should be. */
export interface JwtAuthFact {
  readonly family: 'jwt_auth'
  readonly forgedToken: string
  /** SHA-256 of every JWS the target served in the round. */
  readonly servedJwsDigests: readonly string[]
  /** How the forged probe's effect is witnessed; only a private-leaf read cites a genuine baseline. */
  readonly effect:
    | { readonly kind: 'private_leaf_read' }
    | { readonly kind: 'typed_state_delta'; readonly mint: HostDeltaMint }
}
/** Host custody of one header-contract round: the canary origin the host minted, and the contract it probes. */
export interface HeaderRedirectCorsFact {
  readonly family: 'header_redirect_cors'
  readonly contract: 'open_redirect' | 'cors_credentialed_read'
  readonly canaryOrigin: string
}
/** Typed wire / custody facts per family (each later wave adds its own arm). */
export type BmcFamilyFact = JwtAuthFact | HeaderRedirectCorsFact

/**
 * One bounded trace: the host-ordered exchanges, the role each arm cites (role -> `exchangeId`) and the family's facts.
 * Only `arms` may name an exchange id outside `exchanges` (the shrinker renames both).
 */
export type BoundedTrace<TFact extends BmcFamilyFact = BmcFamilyFact> = {
  readonly family: TFact['family']
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly arms: Readonly<Record<string, string>>
  readonly wireFacts: TFact
}

/** `rejectCode` is the guard's own reason, or `causal_spec_malformed` for a spec the kernel could not even judge. */
export type BmcVerdict =
  | { readonly confirmed: true; readonly family: BmcFamilyId; readonly proofSummary: string }
  | {
      readonly confirmed: false
      readonly family: BmcFamilyId
      readonly rejectCode: string
      readonly detail: string
    }

/** What the trace's own facts oblige the kernel to do. */
export type CleanTwinExpectation =
  | { readonly mustReject: false }
  | {
      readonly mustReject: true
      /** The kernel guard that owns this rejection (the reject code a fixed kernel reports). */
      readonly guard: string
      readonly why: string
      /** The trace cites an arm it does not hold, so `causal_spec_malformed` is itself the right rejection. */
      readonly allowMalformedSpec: boolean
    }

/**
 * One proof family. Members are methods, not function properties, so a concrete `BmcFamilySpec<Cell, Fact>` is usable as
 * the erased `BmcFamilySpec<unknown, BmcFamilyFact>` of a suite: a spec only ever receives its own cells and traces.
 */
export interface BmcFamilySpec<TCell, TFact extends BmcFamilyFact> {
  readonly id: TFact['family']
  /** Every guard that must fire on >= 1 clean twin. */
  readonly expectedRejectGuards: readonly string[]
  enumerate(tier: BmcTier): Iterable<TCell>
  /** Total: a throw is an unrealized cell, which fails the run. */
  buildTrace(cell: TCell): BoundedTrace<TFact>
  isCleanTwin(trace: BoundedTrace<TFact>): CleanTwinExpectation
  /** Paired true positives the kernel must confirm. */
  positiveWitnesses(): readonly BoundedTrace<TFact>[]
  evaluate(trace: BoundedTrace<TFact>): BmcVerdict
}
export type AnyBmcFamily = BmcFamilySpec<unknown, BmcFamilyFact>

/** One false positive: the enumerated trace, its minimal witness, and a true positive of the same family. */
export interface BmcCounterexample {
  readonly initial: BoundedTrace
  readonly shrunk: BmcShrunkWitness
  readonly positiveTwin: BoundedTrace
}
export interface BmcFamilyReport {
  readonly family: BmcFamilyId
  /** Clean-twin cells the kernel judged. */
  readonly checked: number
  /** Enumerated cells whose own facts make them true positives (never counted as checked). */
  readonly positiveCells: number
  readonly unrealizedCells: readonly string[]
  readonly positiveWitnessesExpected: number
  readonly positiveWitnessesConfirmed: number
  readonly coveredRejectGuards: readonly string[]
  readonly missingRejectGuards: readonly string[]
  /** Clean twins rejected by a harness-misuse code or an undeclared malformed spec. */
  readonly vacuousRejects: number
  readonly counterexamples: readonly BmcCounterexample[]
}
/** Family reports plus their totals (`missingRejectGuards` are `family:guard`). */
export interface BmcSuiteReport {
  readonly families: readonly BmcFamilyReport[]
  readonly checked: number
  readonly unrealizedCells: readonly string[]
  readonly positiveWitnessesExpected: number
  readonly positiveWitnessesConfirmed: number
  readonly missingRejectGuards: readonly string[]
  readonly vacuousRejects: number
  readonly counterexamples: readonly BmcCounterexample[]
}

/** Harness misuse / setup codes: the kernel never reached a guard (`static-invariants/no-vacuous-clean-twin.mts`). */
export const GENERIC_REJECT_CODES: ReadonlySet<string> = new Set([
  'script_error',
  'no_auth_jar_opened',
  'unbuildable_receipt',
  'sandbox_api_misuse',
])
export const MALFORMED_SPEC = 'causal_spec_malformed'

/** Freeze `v` and everything it reaches, in place. */
export function deepFreeze<T>(v: T): T {
  if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) {
    Object.freeze(v)
    for (const x of Object.values(v)) deepFreeze(x)
  }
  return v
}

/** Enumerate one family at `tier` (module doc); a confirming clean twin is shrunk before it is reported. */
export function runBmcFamily(
  spec: AnyBmcFamily,
  opts: { readonly tier: BmcTier },
): BmcFamilyReport {
  const positives = spec.positiveWitnesses().map(deepFreeze)
  const confirmedPositives = positives.filter(t => spec.evaluate(t).confirmed === true)
  const covered = new Set<string>()
  const unrealizedCells: string[] = []
  const counterexamples: BmcCounterexample[] = []
  let [checked, positiveCells, vacuousRejects] = [0, 0, 0]
  for (const cell of spec.enumerate(opts.tier)) {
    let trace: BoundedTrace
    try {
      trace = deepFreeze(spec.buildTrace(cell))
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err)
      unrealizedCells.push(`${spec.id}:${JSON.stringify(cell)}: ${why}`)
      continue
    }
    const expected = spec.isCleanTwin(trace)
    if (!expected.mustReject) {
      positiveCells++
      continue
    }
    checked++
    const verdict = spec.evaluate(trace)
    if (verdict.confirmed) {
      const [positiveTwin] = positives
      if (positiveTwin === undefined) throw new Error(`${spec.id}: no paired positive witness`)
      const shrunk = shrinkBmcWitness(spec, trace)
      counterexamples.push({ initial: trace, shrunk, positiveTwin })
      continue
    }
    covered.add(verdict.rejectCode)
    if (
      GENERIC_REJECT_CODES.has(verdict.rejectCode) ||
      (verdict.rejectCode === MALFORMED_SPEC && !expected.allowMalformedSpec)
    )
      vacuousRejects++
  }
  return {
    family: spec.id,
    checked,
    positiveCells,
    unrealizedCells,
    positiveWitnessesExpected: positives.length,
    positiveWitnessesConfirmed: confirmedPositives.length,
    coveredRejectGuards: [...covered].sort(),
    missingRejectGuards: spec.expectedRejectGuards.filter(g => !covered.has(g)),
    vacuousRejects,
    counterexamples,
  }
}

/** Family reports as one suite report (also the merge of per-family pool jobs). */
export function bmcSuiteReportOf(families: readonly BmcFamilyReport[]): BmcSuiteReport {
  const sum = (
    k: 'checked' | 'positiveWitnessesExpected' | 'positiveWitnessesConfirmed' | 'vacuousRejects',
  ): number => families.reduce((n, f) => n + f[k], 0)
  return {
    families,
    checked: sum('checked'),
    unrealizedCells: families.flatMap(f => f.unrealizedCells),
    positiveWitnessesExpected: sum('positiveWitnessesExpected'),
    positiveWitnessesConfirmed: sum('positiveWitnessesConfirmed'),
    missingRejectGuards: families.flatMap(f => f.missingRejectGuards.map(g => `${f.family}:${g}`)),
    vacuousRejects: sum('vacuousRejects'),
    counterexamples: families.flatMap(f => f.counterexamples),
  }
}

export function runBmcSuite(
  specs: readonly AnyBmcFamily[],
  opts: { readonly tier: BmcTier },
): BmcSuiteReport {
  return bmcSuiteReportOf(specs.map(s => runBmcFamily(s, opts)))
}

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
 * paired positive witness and every enumerated true-positive cell confirms, every declared reject guard fires on >= 1
 * clean twin, every clean twin is rejected by exactly a guard its own facts name, and none is turned away by a
 * harness-misuse code (or no code, or a malformed spec it did not declare) before the guard under test could see it.
 *
 * Adding a family is one new `clean-twin-bmc-family-<name>.mts` file (`clean-twin-bmc-registry.mts` discovers it); its
 * `BmcFamilyFact` arm is declared here and its id in `clean-twin-bmc-ids.mts`.
 */
import type {
  EntityTenantBinding,
  VictimAnchor,
} from '../../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { CanaryCustody } from '../../src/server/kernel/causal/cross-tenant-control.ts'
import type {
  DbRowDiffOriginQuiesce,
  HostDbRowSnapshotFact,
  PeerCommandTransitionWindow,
} from '../../src/server/kernel/causal/db-row-diff-types.ts'
import type { HostDeltaMint } from '../../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../../src/server/kernel/causal/entity-binding.ts'
import type { PersonaRoleOrder } from '../../src/server/kernel/causal/evaluator-helpers.ts'
import type { PersonaTenancy } from '../../src/server/kernel/causal/neg-control.ts'
import type { SmallFieldDomain } from '../../src/server/kernel/causal/transition-value.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import type {
  BrowserCsrfInput,
  CsrfStateReadback,
  SealedBrowserStackCustody,
  SealedCdpWireExchange,
} from '../../src/server/kernel/oracles/browser-csrf.ts'
import type { BmcFamilyId } from './clean-twin-bmc-ids.mts'
import { type BmcShrunkWitness, deepFreeze, shrinkBmcWitness } from './clean-twin-bmc-shrink.mts'

export { BMC_FAMILY_IDS, type BmcFamilyId } from './clean-twin-bmc-ids.mts'
export type BmcTier = 'fast' | 'deep'

/** Host custody of one forged-JWT round: what the host forged and minted, never what the verdict should be. */
export interface JwtAuthWireFacts {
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
export interface HeaderRedirectCorsWireFacts {
  readonly family: 'header_redirect_cors'
  readonly contract: 'open_redirect' | 'cors_credentialed_read'
  readonly canaryOrigin: string
}
/**
 * Host persona custody of one cross-principal round (cross-tenant, or an intra-tenant role boundary) and the effect it
 * claims. Every arm (create, controls, delta rounds) is cited by role through `BoundedTrace.arms`, never by id here.
 */
export interface CausalTenancyRbacWireFacts {
  readonly family: 'causal_tenancy_rbac'
  readonly boundary:
    | {
        readonly kind: 'cross_tenant'
        /** The resource owner's, and the denied outsider's, tenant relative to the actor's. */
        readonly ownerTenancy: PersonaTenancy
        readonly outsiderTenancy: PersonaTenancy
        readonly anchor: VictimAnchor
        readonly canaryCustody: CanaryCustody
        /** The entity's own tenant custody (`null`: principal tenancy only). */
        readonly entityTenant: EntityTenantBinding | null
      }
    | {
        readonly kind: 'intra_tenant_role'
        readonly ownerTenancy: PersonaTenancy
        readonly peerTenancy: PersonaTenancy
        /** The denied peer's role against the actor's. */
        readonly peerRole: PersonaRoleOrder
      }
  readonly entityPath: CodecPath
  readonly effect:
    | {
        readonly kind: 'typed_state_delta'
        readonly fieldPath: CodecPath
        /** One mint per write round, in round order. */
        readonly hostMints: readonly HostDeltaMint[]
      }
    | {
        readonly kind: 'small_domain_field'
        readonly fieldPath: CodecPath
        readonly domain: SmallFieldDomain
      }
    | { readonly kind: 'existence' }
    | {
        /** The owner's planted host secret, served to the actor's read (`{C, P}`: the probe is its own readback). */
        readonly kind: 'read_disclosure'
        readonly fieldPath: CodecPath
        readonly hostMint: Extract<HostDeltaMint, { readonly kind: 'string' }>
      }
}
/**
 * Host custody of one small-domain state transition and the races around it. Every cited arm rides `BoundedTrace.arms`; an
 * exchange no arm names is an intervening event, so its place is read off the exchanges' host spans, never declared here.
 */
export interface StateRaceWireFacts {
  readonly family: 'state_race'
  /** `cross_tenant` names the entity's own tenant custody; `intra_tenant_role` an outranking same-tenant peer. */
  readonly boundary:
    | { readonly kind: 'cross_tenant'; readonly entityTenant: EntityTenantBinding }
    | { readonly kind: 'intra_tenant_role' }
  readonly entityPath: CodecPath
  readonly target:
    | {
        readonly kind: 'field'
        readonly fieldPath: CodecPath
        readonly domain: SmallFieldDomain
        /** The probe body's leaf the claim binds (another key than `fieldPath`: a cross-key claim). */
        readonly intentPath: CodecPath
      }
    | { readonly kind: 'existence' }
}
/** The host's signed DB row bracket around one cross-tenant probe (snapshot reads ride the exchanges' host counter). */
export interface DbBracketWireFacts {
  readonly family: 'db_bracket'
  readonly ownerTenancy: PersonaTenancy
  readonly originQuiesce: DbRowDiffOriginQuiesce
  /**
   * What rules out a pre-run grant on the judged row: the host's planted-row seal (minted at evaluation), a fresh-tenant
   * record no host boundary sealed (the kernel holds that seal and releases it to no producer), or nothing.
   */
  readonly grantPremise: 'host_planted_row' | 'fresh_tenant_claim' | 'unattested'
  /** Roles of the exchanges an earlier round of the run recorded (their stamps are another counter's ticks). */
  readonly priorRunRoles: readonly string[]
  /** Roles of the controls the host ran between the first snapshot and the probe. */
  readonly preWindowControlRoles: readonly string[]
  readonly bracket: {
    readonly kind: 'db_row_diff'
    readonly targetTable: string
    readonly targetPk: string
    readonly s0PreControl: HostDbRowSnapshotFact
    readonly s1PreProbe: HostDbRowSnapshotFact
    readonly s2PostProbe: HostDbRowSnapshotFact
    readonly s3Persist: HostDbRowSnapshotFact
    readonly transition: PeerCommandTransitionWindow | null
  }
}
/** Sealed CDP custody of one cross-site request between two state readbacks (method, URL, body, status ride its arm). */
export interface BrowserCsrfRoundFacts {
  readonly request: Pick<
    SealedCdpWireExchange,
    'sealed' | 'browserContextId' | 'initiatorOrigin' | 'requestHeaders' | 'attachedCookies'
  >
  readonly beforeReadback: Omit<CsrfStateReadback, 'hostSpan' | 'status'>
  readonly afterReadback: Omit<CsrfStateReadback, 'hostSpan' | 'status'>
}
export interface BrowserCsrfWireFacts {
  readonly family: 'browser_csrf'
  readonly targetOrigin: string
  readonly canaryOrigin: string
  readonly custody: SealedBrowserStackCustody
  readonly round: BrowserCsrfRoundFacts
  /** What ties the state change to the request: the host's mint, its token scan and the round's other traffic. */
  readonly attribution: Pick<
    BrowserCsrfInput,
    'mutationCanary' | 'priorTargetTokens' | 'roundTraffic'
  >
  /** The identical request from a context holding no credential (`null`: the host ran no twin). */
  readonly unauthTwin: (BrowserCsrfRoundFacts & { readonly authenticated: boolean }) | null
}
/**
 * Host custody of one credential-free request on an entity another principal owns: a private read (settled by
 * `tenancy_canary`) or an update of it (settled by the causal `missing_authentication` family).
 */
export interface MissingAuthWireFacts {
  readonly family: 'missing_auth'
  readonly claim:
    | {
        readonly kind: 'read'
        /** The host canary the owner's create planted in the entity. */
        readonly ownerCanary: string
      }
    | {
        readonly kind: 'update'
        readonly entityPath: CodecPath
        readonly fieldPath: CodecPath
        /** One mint per write round, in round order. */
        readonly hostMints: readonly HostDeltaMint[]
      }
}
/**
 * Typed wire / custody facts per family. Plain data only (a report crosses a worker boundary and a pin is JSON): a host
 * seal is minted inside `evaluate`. No arm names an exchange id (`BoundedTrace.arms` does), only roles.
 */
export type BmcFamilyFact =
  | JwtAuthWireFacts
  | HeaderRedirectCorsWireFacts
  | CausalTenancyRbacWireFacts
  | StateRaceWireFacts
  | DbBracketWireFacts
  | BrowserCsrfWireFacts
  | MissingAuthWireFacts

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
  /** A true positive: the kernel owes a confirmation. */
  | { readonly mustReject: false; readonly indeterminate: false }
  /** Neither a clean twin nor a declared true positive: the kernel may hold or confirm (never judged, always counted). */
  | { readonly mustReject: false; readonly indeterminate: true; readonly why: string }
  | {
      readonly mustReject: true
      /** The kernel guard that owns this rejection (the reject code a fixed kernel reports). */
      readonly guard: string
      /** Other exact guards a multiply-broken cell may trip before `guard` (`[]`: only `guard`; never a generic code). */
      readonly allowedGuards: readonly string[]
      readonly why: string
      /** The trace cites an arm it does not hold, so `causal_spec_malformed` is itself the right rejection. */
      readonly allowMalformedSpec: boolean
    }

/**
 * One false positive that is live on `main`, pinned to its whole mechanism: the family, the guard whose clean twins it
 * lets through, and the case shape (`why`) of exactly those twins. A guard owns many shapes (every refusal shape of a
 * CSRF round owes `browser_csrf_request_refused`), so a guard-only pin would hide a new shape's false positive. SHRINK-ONLY: a pin
 * no enumerated cell reproduces is stale and fails the run until it is deleted (only the base-pinned pre-enqueue grader
 * tolerates it, `--allow-sealed-known-live`: the branch that seals the finding cannot delete the base's copy of the pin).
 */
export interface KnownLiveBmcPin {
  readonly id: string
  readonly family: BmcFamilyId
  readonly guard: string
  /** The clean twin's own `why` (`CleanTwinExpectation`): the case shape the false positive confirms in. */
  readonly why: string
  readonly summary: string
}

/**
 * One proof family. Members are methods, not function properties, so a concrete `BmcFamilySpec<Cell, Fact>` is usable as
 * the erased `BmcFamilySpec<unknown, BmcFamilyFact>` of a suite: a spec only ever receives its own cells and traces.
 */
export interface BmcFamilySpec<TCell, TFact extends BmcFamilyFact> {
  readonly id: TFact['family']
  /** Every guard that must fire on >= 1 clean twin. */
  readonly expectedRejectGuards: readonly string[]
  /** Live false positives reported as `KNOWN_LIVE_P0` instead of failing the run (absent: none). */
  readonly knownLivePins?: readonly KnownLiveBmcPin[]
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
/** One pinned live false positive a clean twin reproduced, with the shrunk witness of the first such cell. */
export interface BmcKnownLive {
  readonly pin: KnownLiveBmcPin
  readonly cells: number
  readonly witness: BmcShrunkWitness
}
export interface BmcFamilyReport {
  readonly family: BmcFamilyId
  /** Clean-twin cells the kernel judged. */
  readonly checked: number
  /** Enumerated true-positive cells the kernel confirmed (never counted as checked). */
  readonly enumeratedTpConfirmed: number
  /** Enumerated true-positive cells the kernel rejected (`family:cell: rejectCode`): a lost true positive. */
  readonly enumeratedTpRejected: readonly string[]
  /** Cells their own facts leave undecided. */
  readonly indeterminateCells: number
  readonly unrealizedCells: readonly string[]
  readonly positiveWitnessesExpected: number
  readonly positiveWitnessesConfirmed: number
  readonly expectedRejectGuards: readonly string[]
  readonly coveredRejectGuards: readonly string[]
  readonly missingRejectGuards: readonly string[]
  /** Clean twins rejected by a guard their own facts do not name (`family:cell: guard != rejectCode`). */
  readonly guardMismatches: readonly string[]
  /** Clean twins rejected by a harness-misuse code, no code, or an undeclared malformed spec. */
  readonly vacuousRejects: number
  readonly knownLive: readonly BmcKnownLive[]
  /** Pins no cell reproduced (a fixed finding: delete its pin). */
  readonly staleKnownLivePins: readonly string[]
  readonly counterexamples: readonly BmcCounterexample[]
}
/** Family reports plus their totals (`missingRejectGuards` and `staleKnownLivePins` are `family:<name>`). */
export interface BmcSuiteReport {
  readonly families: readonly BmcFamilyReport[]
  readonly checked: number
  readonly enumeratedTpConfirmed: number
  readonly enumeratedTpRejected: readonly string[]
  readonly indeterminateCells: number
  readonly unrealizedCells: readonly string[]
  readonly positiveWitnessesExpected: number
  readonly positiveWitnessesConfirmed: number
  readonly missingRejectGuards: readonly string[]
  readonly guardMismatches: readonly string[]
  readonly vacuousRejects: number
  readonly knownLive: readonly BmcKnownLive[]
  readonly staleKnownLivePins: readonly string[]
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

/** `code` names no guard at all: the kernel never judged the trace. */
export const isGenericReject = (code: string): boolean =>
  code === '' || GENERIC_REJECT_CODES.has(code)
/** `code` is exactly a guard the clean twin's own facts name. */
export const admitsGuard = (
  e: Extract<CleanTwinExpectation, { readonly mustReject: true }>,
  code: string,
): boolean => !isGenericReject(code) && (code === e.guard || e.allowedGuards.includes(code))

/** The family's live pins; a pin of another family, a repeated id or mechanism, an empty case shape or an undeclared guard throws. */
function livePinsOf(spec: AnyBmcFamily): readonly KnownLiveBmcPin[] {
  const pins = spec.knownLivePins ?? []
  const ids = new Set(pins.map(p => p.id))
  const mechanisms = new Set(pins.map(p => JSON.stringify([p.guard, p.why])))
  const bad = pins.find(
    p =>
      p.id === '' ||
      p.why === '' ||
      p.family !== spec.id ||
      !spec.expectedRejectGuards.includes(p.guard),
  )
  if (ids.size !== pins.length || mechanisms.size !== pins.length || bad !== undefined)
    throw new Error(
      `${spec.id}: malformed or repeated known-live pin ${JSON.stringify(bad ?? pins)}`,
    )
  return pins
}

/** Enumerate one family at `tier` (module doc); a confirming clean twin is shrunk before it is reported. */
export function runBmcFamily(
  spec: AnyBmcFamily,
  opts: { readonly tier: BmcTier },
): BmcFamilyReport {
  const pins = livePinsOf(spec)
  const positives = spec.positiveWitnesses().map(deepFreeze)
  const confirmedPositives = positives.filter(t => spec.evaluate(t).confirmed === true)
  const covered = new Set<string>()
  const unrealizedCells: string[] = []
  const enumeratedTpRejected: string[] = []
  const guardMismatches: string[] = []
  const live = new Map<string, BmcKnownLive>()
  const counterexamples: BmcCounterexample[] = []
  let [checked, enumeratedTpConfirmed, indeterminateCells, vacuousRejects] = [0, 0, 0, 0]
  for (const cell of spec.enumerate(opts.tier)) {
    const at = (why: string): string => `${spec.id}:${JSON.stringify(cell)}: ${why}`
    let trace: BoundedTrace
    try {
      trace = deepFreeze(spec.buildTrace(cell))
    } catch (err) {
      unrealizedCells.push(at(err instanceof Error ? err.message : String(err)))
      continue
    }
    const expected = spec.isCleanTwin(trace)
    if (!expected.mustReject && expected.indeterminate) {
      indeterminateCells++
      continue
    }
    const verdict = spec.evaluate(trace)
    if (!expected.mustReject) {
      if (verdict.confirmed) enumeratedTpConfirmed++
      else enumeratedTpRejected.push(at(verdict.rejectCode))
      continue
    }
    checked++
    if (verdict.confirmed) {
      const pin = pins.find(p => p.guard === expected.guard && p.why === expected.why)
      if (pin !== undefined) {
        const seen = live.get(pin.id)
        live.set(pin.id, {
          pin,
          cells: (seen?.cells ?? 0) + 1,
          witness: seen?.witness ?? shrinkBmcWitness(spec, trace),
        })
        continue
      }
      const [positiveTwin] = positives
      if (positiveTwin === undefined) throw new Error(`${spec.id}: no paired positive witness`)
      const shrunk = shrinkBmcWitness(spec, trace)
      counterexamples.push({ initial: trace, shrunk, positiveTwin })
      continue
    }
    const { rejectCode } = verdict
    if (
      isGenericReject(rejectCode) ||
      (rejectCode === MALFORMED_SPEC && !expected.allowMalformedSpec)
    )
      vacuousRejects++
    else if (admitsGuard(expected, rejectCode)) covered.add(rejectCode)
    else guardMismatches.push(at(`${expected.guard} != ${rejectCode}`))
  }
  // A pinned guard whose clean twins all confirm today was reached: its live pin, never a coverage gap, reports it.
  const reached = new Set([...covered, ...[...live.values()].map(k => k.pin.guard)])
  return {
    family: spec.id,
    checked,
    enumeratedTpConfirmed,
    enumeratedTpRejected,
    indeterminateCells,
    unrealizedCells,
    positiveWitnessesExpected: positives.length,
    positiveWitnessesConfirmed: confirmedPositives.length,
    expectedRejectGuards: [...spec.expectedRejectGuards],
    coveredRejectGuards: [...covered].sort(),
    missingRejectGuards: spec.expectedRejectGuards.filter(g => !reached.has(g)),
    guardMismatches,
    vacuousRejects,
    knownLive: [...live.values()],
    staleKnownLivePins: pins.map(p => p.id).filter(id => !live.has(id)),
    counterexamples,
  }
}

/** Family reports as one suite report (also the merge of per-family pool jobs). */
export function bmcSuiteReportOf(families: readonly BmcFamilyReport[]): BmcSuiteReport {
  const sum = (
    k:
      | 'checked'
      | 'enumeratedTpConfirmed'
      | 'indeterminateCells'
      | 'positiveWitnessesExpected'
      | 'positiveWitnessesConfirmed'
      | 'vacuousRejects',
  ): number => families.reduce((n, f) => n + f[k], 0)
  return {
    families,
    checked: sum('checked'),
    enumeratedTpConfirmed: sum('enumeratedTpConfirmed'),
    enumeratedTpRejected: families.flatMap(f => f.enumeratedTpRejected),
    indeterminateCells: sum('indeterminateCells'),
    unrealizedCells: families.flatMap(f => f.unrealizedCells),
    positiveWitnessesExpected: sum('positiveWitnessesExpected'),
    positiveWitnessesConfirmed: sum('positiveWitnessesConfirmed'),
    missingRejectGuards: families.flatMap(f => f.missingRejectGuards.map(g => `${f.family}:${g}`)),
    guardMismatches: families.flatMap(f => f.guardMismatches),
    vacuousRejects: sum('vacuousRejects'),
    knownLive: families.flatMap(f => f.knownLive),
    staleKnownLivePins: families.flatMap(f => f.staleKnownLivePins.map(id => `${f.family}:${id}`)),
    counterexamples: families.flatMap(f => f.counterexamples),
  }
}

export function runBmcSuite(
  specs: readonly AnyBmcFamily[],
  opts: { readonly tier: BmcTier },
): BmcSuiteReport {
  return bmcSuiteReportOf(specs.map(s => runBmcFamily(s, opts)))
}

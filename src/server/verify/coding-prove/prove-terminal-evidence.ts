/**
 * Terminal-oracle settlement for `CodingProveHost` rounds (`layer: verify`).
 *
 * Forwards ONLY genuine evidence the round recorded in the host fact log to the untouched confirmation
 * kernel, through the kernel's existing contracts:
 * - v8 families: `rawInput` role-field bindings (the script's declared `role` tag naming a kernel role
 *   field, bound to the recorded exchange id), the caller's `--mode` when it names a registered `mode_forwarded`
 *   row (the kernel's exact sub-rule value), plus `econCtx` (denied pre-chain controls, terminal hops minus any
 *   `setup` / `cleanup`-declared hop (the pointer carries no arm overrides),
 *   post-chain readbacks, cited ids, configured persona role labels);
 * - single-hop: `armOverrides` (denied controls -> `control`, declared probes -> `probe`) and
 *   `expectControlDenied` when at least one genuine denied control was recorded.
 *
 * Every recorded exchange the script tagged `role: 'control'` is forwarded under the kernel's `control` arm whatever
 * its status (a `3xx` login redirect, a benign `2xx` comparison arm, or a `4xx` denial): the declared role, never the
 * status, picks the arm. A negative (denied) control is additionally one the kernel's own denied-control predicate accepts
 * on the host-recorded fact-log exchange: a 401/403/404 (`isHttpDeniedOrNotFound`) or a strictly anonymous login
 * redirect leaving a recorded probe's path (`isAnonymousPathLeavingRedirect`); only those feed `expectControlDenied` /
 * the v8 pre-chain controls. Nothing is ever synthesized, and the kernel re-checks every binding against the fact log.
 */
import {
  isRejectReasonCode,
  type KernelReasonToken,
  type MachineReasonCode,
  type RejectReasonCode,
} from '../../core/ports/reject-reason-codes.ts'
import { isHttpDeniedOrNotFound } from '../../kernel/fact-graph/predicates.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import type { ObligationUnsat } from '../../kernel/primitives/index.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import {
  isAnonymousPathLeavingRedirect,
  transcriptEntryToControlExchange,
  type ControlLegitimacyExchange,
} from '../../proof-kernel/control-legitimacy.ts'
import { assertNever } from '../../run-status.ts'
import type { KernelWitness, KernelWitnessRelay } from '../inline/kernel-witness-relay.ts'
import type { NonAuthzObligationRelay } from '../inline/non-authz-dispatch.ts'
import { v8FamilySpecOf, type V8FamilyOracleSpec } from './oracle-spec-registry.ts'
import { ECON_CONTROL_READBACK_ROLES } from './prove-econ-slot-roles.ts'
import { FACT_LOG_UNBOUND, type ProveEvidenceBinding } from './prove-host-ports.ts'
import { oracleNotRoutableHint } from './prove-oracle-routing.ts'
import {
  boundTerminalReceiptCitations,
  clampedClaimedDelta,
  type ReceiptCitationRank,
} from './terminal-receipt-citations.ts'

/** Recorded round exchange fields terminal settlement reads. */
export interface TerminalEvidenceExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly actorPersona: string
  readonly actorRole: string | null
  readonly roleTag?: string | undefined
}

export interface TerminalSettlementResult {
  readonly confirmed: boolean
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: MachineReasonCode
  readonly hint?: string | undefined
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
}

/** Documented `kovo.http` role tags with fixed arm semantics (see the proof-script API preamble). */
const CONTROL_ROLE_TAG = 'control'
const PROBE_ROLE_TAG = 'probe'
const READBACK_ROLE_TAG = 'afterRead'
/**
 * Documented auxiliary choreography tags (state preparation, observation, teardown): never the variant probe request, so
 * single-hop settlement forwards them under the kernel's non-probe arms instead of the transcript's default `probe`
 * (a 2xx mutating `setup` would otherwise be read as the mutating probe and mismatch the receipt target route).
 * The `economic_conservation` control-window readbacks (`controlBaselineReadback` / `controlFinalReadback`) ride the
 * kernel's `control` arm, the arm its calibration operand requires of them (`hydrate-5.ts`); the arm is exactly the one
 * a literal `role:'control'` tag already grants, but never enters `negativeControlIds` (a 2xx read is no denied control).
 */
const AUX_ARM_OF_TAG: ReadonlyMap<string, ImpactStep['arm']> = new Map([
  ['setup', 'setup'],
  ['victimSetup', 'setup'],
  ['beforeRead', 'setup'],
  [READBACK_ROLE_TAG, 'setup'],
  ['cleanup', 'cleanup'],
  ...ECON_CONTROL_READBACK_ROLES.map(r => [r, 'control'] as const),
])
/** Pointer fields the host itself owns in `rawInput`; a role tag can never overwrite them. */
const HOST_OWNED_RAW_KEYS: Readonly<Record<string, true>> = {
  hypothesis: true,
  opId: true,
  exchangeIds: true,
  mode: true,
}
/** Identifier-shaped role-field names only (no prototype keys, no paths). */
const ROLE_FIELD_SHAPE = /^[A-Za-z][A-Za-z0-9]*$/

export interface TerminalEvidence {
  /** Recorded (fact-log) exchange ids of the round, in round order. */
  readonly refs: readonly string[]
  /** Recorded `control`-tagged exchanges the kernel's denied-control predicate accepts (every `control` tag gets the arm). */
  readonly negativeControlIds: readonly string[]
  /** Declared kernel role field -> recorded exchange id (first declaration wins). */
  readonly roleBindings: Readonly<Record<string, string>>
  readonly armOverrides: ReadonlyMap<string, ImpactStep['arm']>
  readonly termHopIds: readonly string[]
  readonly readbackIds: readonly string[]
  /** Configured persona id -> configured role (host-attested persona metadata, never inferred). */
  readonly personaRoleLabels: Readonly<Record<string, string>>
}

/**
 * The kernel's single denied-control predicate (`control-legitimacy.ts`): a 401/403/404, or a strictly anonymous `3xx`
 * whose `Location` leaves the path of a recorded non-control exchange on the same method + route. Evaluated on the
 * host fact-log projection (`hostExchangeOf`); an exchange with no host projection is never a negative control.
 */
function isNegativeControl(
  control: TerminalEvidenceExchange,
  probes: readonly TerminalEvidenceExchange[],
  hostExchangeOf: (exchangeId: string) => ControlLegitimacyExchange | null,
): boolean {
  if (isHttpDeniedOrNotFound(control.status)) return true
  const hostControl = hostExchangeOf(control.exchangeId)
  if (hostControl === null) return false
  return probes.some(p => {
    const hostProbe = hostExchangeOf(p.exchangeId)
    return hostProbe !== null && isAnonymousPathLeavingRedirect(hostControl, hostProbe)
  })
}

/**
 * Recorded exchange id -> its host-signed fact-log projection in the kernel's control-exchange shape (`null` when
 * unrecorded or absent). The projection is built once, on the first lookup: only a non-4xx control needs it.
 */
function hostControlExchangeResolver(
  factLog: HostFactLog,
  recordedIds: ReadonlySet<string>,
): (exchangeId: string) => ControlLegitimacyExchange | null {
  let byId: ReadonlyMap<string, Parameters<typeof transcriptEntryToControlExchange>[0]> | null =
    null
  return id => {
    if (!recordedIds.has(id)) return null
    byId ??= new Map((factLog.toHostSignedTranscript().entries ?? []).map(e => [e.exchangeId, e]))
    const entry = byId.get(id)
    return entry === undefined ? null : transcriptEntryToControlExchange(entry)
  }
}

export function collectTerminalEvidence(
  exchanges: readonly TerminalEvidenceExchange[],
  isRecorded: (exchangeId: string) => boolean,
  hostExchangeOf: (exchangeId: string) => ControlLegitimacyExchange | null,
): TerminalEvidence {
  const recorded = exchanges.filter(e => isRecorded(e.exchangeId))
  const probeCandidates = recorded.filter(e => e.roleTag !== CONTROL_ROLE_TAG)
  const negativeControlIds: string[] = []
  const termHopIds: string[] = []
  const readbackIds: string[] = []
  const roleBindings: Record<string, string> = {}
  const armOverrides = new Map<string, ImpactStep['arm']>()
  const personaRoleLabels: Record<string, string> = {}
  for (const e of recorded) {
    const tag = e.roleTag
    if (tag === CONTROL_ROLE_TAG) {
      // The declared role picks the arm: a 3xx / 2xx control is never re-read as the transcript's default `probe`.
      armOverrides.set(e.exchangeId, 'control')
      if (isNegativeControl(e, probeCandidates, hostExchangeOf))
        negativeControlIds.push(e.exchangeId)
    } else if (tag === READBACK_ROLE_TAG) {
      readbackIds.push(e.exchangeId)
    } else {
      termHopIds.push(e.exchangeId)
      if (tag === PROBE_ROLE_TAG) armOverrides.set(e.exchangeId, 'probe')
    }
    const auxArm = tag === undefined ? undefined : AUX_ARM_OF_TAG.get(tag)
    if (auxArm !== undefined) armOverrides.set(e.exchangeId, auxArm)
    if (
      tag !== undefined &&
      ROLE_FIELD_SHAPE.test(tag) &&
      !Object.hasOwn(HOST_OWNED_RAW_KEYS, tag) &&
      !(tag in Object.prototype) &&
      !Object.hasOwn(roleBindings, tag)
    ) {
      roleBindings[tag] = e.exchangeId
    }
    if (e.actorRole !== null && !(e.actorPersona in Object.prototype)) {
      personaRoleLabels[e.actorPersona] = e.actorRole
    }
  }
  return {
    refs: recorded.map(e => e.exchangeId),
    negativeControlIds,
    roleBindings,
    armOverrides,
    termHopIds,
    readbackIds,
    personaRoleLabels,
  }
}

export interface TerminalSettlementDeps {
  readonly kernel: BoundKernel
  readonly evidence: ProveEvidenceBinding
  readonly runId: string
  readonly kernelVulnClassOf: (oracle: string) => string | null
}

type TerminalOracleVerdict = ReturnType<BoundKernel['evaluateTerminalOracle']>

/** Shape every `reasonCode` / `failedStage` must satisfy: a stable machine token, never a prose sentence. */
export const MACHINE_CODE_SHAPE = /^[a-z0-9_.:-]+$/

/**
 * The first candidate that is a machine-code-shaped string, else the host-minted literal `fallback` (kept as its
 * literal type, so a typed slot such as `TerminalSettlementResult.reasonCode` only admits a closed `RejectReasonCode`
 * or a `${stage}_rejected` fallback). A closed code is typed as such; any other machine-shaped kernel token is
 * forwarded verbatim as an opaque `KernelReasonToken` (wire strings are never rewritten). Prose explanations from
 * upstream verdicts never reach a code slot; callers keep them in `hint`.
 */
export function machineCode<const F extends string>(
  fallback: F,
  ...candidates: readonly unknown[]
): F | RejectReasonCode | KernelReasonToken {
  for (const c of candidates) {
    if (typeof c !== 'string' || !MACHINE_CODE_SHAPE.test(c)) continue
    return isRejectReasonCode(c) ? c : (c as KernelReasonToken)
  }
  return fallback
}

/**
 * A fail-closed settlement rejection; `failedStage` is the machine `reasonCode` itself unless a stage is named. A
 * custody reject resting on an unmet kernel obligation carries its typed UNSAT diff (`RoundExecutionResult`).
 */
export type SettlementRejection<C extends string = string> = {
  readonly confirmed: false
  readonly pathTemplate: string | undefined
  readonly failedStage: string
  readonly reasonCode: C
  readonly hint: string
} & NonAuthzObligationRelay

/** A rejection relaying any oracle's frozen typed UNSAT diff plus the diff's own arm citations. */
type ObligationRejection<C extends string> = Omit<SettlementRejection<C>, 'obligationUnsat'> & {
  readonly citations: ObligationUnsat<string>['citations']
  readonly obligationUnsat: ObligationUnsat<string>
}

/** A kernel confirmation relayed verbatim with the host receipt of the evidence the kernel re-checked. */
export interface SettlementConfirmation {
  readonly confirmed: true
  readonly pathTemplate: string | undefined
  readonly reasonCode: MachineReasonCode
  readonly receipt: Readonly<Record<string, unknown>>
}

/** The single rejection shape every coding-prove settlement returns. */
export const rejectedSettlement = <const C extends string>(
  pathTemplate: string | undefined,
  reasonCode: C,
  hint: string,
  failedStage: string = reasonCode,
): SettlementRejection<C> => ({ confirmed: false, pathTemplate, failedStage, reasonCode, hint })

/**
 * Relay a kernel verdict's typed obligation UNSAT diff onto its rejection verbatim: the diff itself plus its own arm
 * citations (the next move reads both by type, never the hint); a verdict without a diff keeps the rejection as is.
 */
export function withObligationUnsat<C extends string>(
  rejection: SettlementRejection<C>,
  unsat: ObligationUnsat<string> | undefined,
): SettlementRejection<C> | ObligationRejection<C> {
  return unsat === undefined
    ? rejection
    : { ...rejection, citations: unsat.citations, obligationUnsat: unsat }
}

/**
 * The single confirmation shape: relays the kernel-minted witness's own `confirmed` (the host never mints one: a raw
 * `true` or an unbranded `{ confirmed: true }` is a compile error), its machine code (else `kernel_confirmed`), plus the
 * host receipt.
 */
export const confirmedSettlement = (
  witness: KernelWitness,
  pathTemplate: string | undefined,
  kernelReasonCode: unknown,
  receipt: Readonly<Record<string, unknown>>,
): SettlementConfirmation => ({
  confirmed: witness.confirmed,
  pathTemplate,
  reasonCode: machineCode('kernel_confirmed', kernelReasonCode),
  receipt,
})

/**
 * Relay one normalized custody verdict (`verify/inline/non-authz-dispatch.ts`): a rejection keeps the kernel's code under
 * `custody_oracle_rejected` (`rejectionHint` defaults to the kernel's reason) plus the kernel's typed obligation UNSAT
 * diff when it has one; a confirmation's receipt leads with the kernel's oracle id.
 */
export function relayCustodyOutcome(
  out: {
    readonly oracle: string
    readonly reasonCode: string
    readonly reason: string
  } & KernelWitnessRelay &
    NonAuthzObligationRelay,
  pathTemplate: string | undefined,
  receipt: Readonly<Record<string, unknown>>,
  rejectionHint: string = out.reason,
): SettlementRejection | SettlementConfirmation {
  if (!out.confirmed) {
    const reasonCode = machineCode('custody_oracle_rejected', out.reasonCode)
    const rejection = rejectedSettlement(pathTemplate, reasonCode, rejectionHint)
    return out.obligationUnsat === undefined
      ? rejection
      : { ...rejection, obligationUnsat: out.obligationUnsat }
  }
  return confirmedSettlement(out.witness, pathTemplate, out.reasonCode, {
    oracle: out.oracle,
    ...receipt,
  })
}

/** Single-hop receipt target selection: one host-resolved target, none, or untagged candidates the host won't pick. */
export type TerminalTargetSelection =
  | { readonly kind: 'selected'; readonly target: TerminalEvidenceExchange }
  | { readonly kind: 'none' }
  | { readonly kind: 'ambiguous'; readonly candidates: readonly TerminalEvidenceExchange[] }

const targetKeyOf = (e: TerminalEvidenceExchange): string =>
  `${e.method.toUpperCase()} ${e.origin}${e.pathAndQuery}`

/**
 * The single-hop receipt target among the round's RECORDED exchanges: the kernel-attested OOB carrier, else the first
 * explicit `probe`-tagged exchange, else the untagged / non-auxiliary non-control exchanges (auxiliary choreography
 * tags `setup` / `victimSetup` / `beforeRead` / `afterRead` / `cleanup` only when nothing else remains). Those
 * candidates resolve only when they all name ONE receipt target (origin + method + path-and-query); candidates
 * spanning several targets are listed (`ambiguous`), never guessed. A `control` exchange is never the target.
 */
export function selectTerminalTarget(
  exchanges: readonly TerminalEvidenceExchange[],
  ev: TerminalEvidence,
  oobCarrierExchangeId: string | null,
): TerminalTargetSelection {
  const recorded = new Set(ev.refs)
  const pool = exchanges.filter(e => recorded.has(e.exchangeId))
  const explicit =
    (oobCarrierExchangeId === null
      ? undefined
      : pool.find(e => e.exchangeId === oobCarrierExchangeId)) ??
    pool.find(e => e.roleTag === PROBE_ROLE_TAG)
  if (explicit !== undefined) return { kind: 'selected', target: explicit }
  const nonControl = pool.filter(e => e.roleTag !== CONTROL_ROLE_TAG)
  const primary = nonControl.filter(e => e.roleTag === undefined || !AUX_ARM_OF_TAG.has(e.roleTag))
  const candidates = primary.length > 0 ? primary : nonControl
  const last = candidates.at(-1)
  if (last === undefined) return { kind: 'none' }
  return new Set(candidates.map(targetKeyOf)).size === 1
    ? { kind: 'selected', target: last }
    : { kind: 'ambiguous', candidates }
}

const routeOf = (e: TerminalEvidenceExchange): string =>
  `${e.method.toUpperCase()} ${e.pathAndQuery.split('?')[0] ?? ''}`

/**
 * Control-legitimacy guidance of a registered v8 family: its kernel stage reads the denied control and the probe from
 * the family's role fields (`ORACLE_SPEC_REGISTRY` sub-rule contracts), never from `control` / `probe` tags.
 */
function v8ControlLegitimacyHint(
  reason: string,
  spec: V8FamilyOracleSpec,
  exchanges: readonly TerminalEvidenceExchange[],
  ev: TerminalEvidence,
): string {
  const recorded = new Set(ev.refs)
  const tagsOf = (role: string): readonly string[] => [
    role,
    ...spec.modes.flatMap(m => m.roleAliases[role] ?? []),
  ]
  const controlTags = new Set(spec.modes.flatMap(m => m.controlRoles.flatMap(tagsOf)))
  const bound = exchanges.filter(
    e => recorded.has(e.exchangeId) && e.roleTag !== undefined && controlTags.has(e.roleTag),
  )
  const contracts = spec.modes.map(
    m =>
      `${m.mode}: denied control ${m.controlRoles.map(r => `kovo.bind({ ${r}: res })`).join(' / ')}, probe ` +
      `kovo.bind({ ${m.probeRole}: res }) (slots ${m.chronologyGroups.map(g => g.join(' ')).join(' > ')})`,
  )
  return [
    `Kernel control-legitimacy stage rejected the round: ${reason}`,
    `Recorded exchanges tagged with a ${spec.canonicalName} control role field: ${bound.length}.`,
    `${spec.canonicalName} binds its denied control and probe by its own kernel slots, not the kovo.diff control /` +
      ` probe arms: ${contracts.join('; ')}.`,
  ].join(' ')
}

/** Actionable control-legitimacy guidance from the round's recorded `control`-tagged exchanges (counts only). */
function controlLegitimacyHint(
  reason: string,
  exchanges: readonly TerminalEvidenceExchange[],
  ev: TerminalEvidence,
  oracle: string,
): string {
  const v8 = v8FamilySpecOf(oracle)
  if (v8 !== null && v8.modes.length > 0) return v8ControlLegitimacyHint(reason, v8, exchanges, ev)
  const recorded = new Set(ev.refs)
  const controls = exchanges.filter(
    e => recorded.has(e.exchangeId) && e.roleTag === CONTROL_ROLE_TAG,
  )
  const probe =
    exchanges.find(e => recorded.has(e.exchangeId) && e.roleTag === PROBE_ROLE_TAG) ??
    exchanges.findLast(e => recorded.has(e.exchangeId) && e.roleTag !== CONTROL_ROLE_TAG)
  const sameRoute = probe ? controls.filter(e => routeOf(e) === routeOf(probe)).length : 0
  return [
    `Kernel control-legitimacy stage rejected the round: ${reason}`,
    `Recorded control-slot exchanges: ${controls.length} (denied 401/403/404 or anonymous path-leaving login-redirect` +
      ` 3xx: ${ev.negativeControlIds.length};` +
      ` same method+path as the probe: ${sameRoute}).`,
    'Send at least one negative control as the kovo.diff control arm (or kovo.bind({ control: res })) on the' +
      " probe's exact method and path, as a persona (or anonymous) the target must deny, and send the attack" +
      ' request as the kovo.diff probe arm (or kovo.bind({ probe: res })).',
  ].join(' ')
}

/** The single-hop kernel reject of a probe / control pair whose recorded arms do not show the oracle's differential. */
const ORACLE_DISAGREEMENT_CODE = 'oracle_disagreement'

/**
 * One factual line of the recorded single-hop arms an `oracle_disagreement` reject read (counts only, never bodies):
 * `control`-tagged exchanges + how many the kernel's denied-control predicate accepts, probe-arm exchanges (declared
 * `probe` tags, else the selected receipt target) + how many were served 2xx, and controls on the target's route.
 */
function terminalSummaryHint(
  exchanges: readonly TerminalEvidenceExchange[],
  ev: TerminalEvidence,
  target: TerminalEvidenceExchange,
): string {
  const recorded = new Set(ev.refs)
  const pool = exchanges.filter(e => recorded.has(e.exchangeId))
  const controls = pool.filter(e => e.roleTag === CONTROL_ROLE_TAG)
  const tagged = pool.filter(e => e.roleTag === PROBE_ROLE_TAG)
  const probes = tagged.length > 0 ? tagged : [target]
  const served = probes.filter(e => e.status >= 200 && e.status < 300).length
  const sameRoute = controls.filter(e => routeOf(e) === routeOf(target)).length
  return (
    `Recorded arms: control ${controls.length} (denied ${ev.negativeControlIds.length}); probe ` +
    `${probes.length} (2xx ${served}); controls on the probe's method+path ${sameRoute}.`
  )
}

function settled(
  res: TerminalOracleVerdict,
  failedKernelStage: string | null,
  ctx: {
    readonly oracle: string
    readonly ev: TerminalEvidence
    readonly exchanges: readonly TerminalEvidenceExchange[]
    readonly pathTemplate: string | undefined
    /** The single-hop receipt target (`null`: a v8 family round, which binds its probe by role field). */
    readonly target: TerminalEvidenceExchange | null
    /** The exchange ids the kernel call cited (a bounded receipt may leave non-anchor exchanges uncited). */
    readonly cited: { readonly exchangeIds: readonly string[]; readonly uncited: number }
  },
): TerminalSettlementResult {
  const { oracle, ev, exchanges, pathTemplate, target, cited } = ctx
  const uncited = cited.uncited > 0 ? { uncitedExchanges: cited.uncited } : {}
  if (res.confirmed)
    return confirmedSettlement(res, pathTemplate, res.reason, {
      oracle,
      exchangeIds: [...cited.exchangeIds],
      ...uncited,
    })
  const failedStage = failedKernelStage ?? 'terminal_oracle'
  const specific = [res.evidence?.['rejectedBy'], res.modernSaasVerdict?.rejectedBy].filter(
    c => c !== failedStage,
  )
  const reasonCode = machineCode(
    `${failedStage}_rejected` as const,
    ...specific,
    res.reason,
    res.singleHop?.failureCode,
  )
  const hint =
    failedKernelStage === 'control_legitimacy'
      ? controlLegitimacyHint(res.reason, exchanges, ev, oracle)
      : res.reason ||
        `Kernel ${failedStage} stage rejected ${oracle} (${reasonCode}); compare the recorded trace with the oracle ` +
          'contract in the diagnostic below.'
  const summary =
    reasonCode === ORACLE_DISAGREEMENT_CODE && target !== null
      ? ` ${terminalSummaryHint(exchanges, ev, target)}`
      : ''
  const uncitedNote =
    cited.uncited > 0
      ? ` The receipt left ${cited.uncited} non-anchor exchange(s) uncited to fit its bound.`
      : ''
  return rejectedSettlement(
    pathTemplate,
    reasonCode,
    `${hint}${summary}${uncitedNote}`,
    failedStage,
  )
}

/**
 * The kernel `mode` of a v8 family call: the caller's `--mode` verbatim when it names a registered `mode_forwarded`
 * row (its `mode` is the kernel's exact sub-rule value), else `null` (the kernel infers the sub-rule from the bound
 * role fields; `--dry-run` refuses an unregistered explicit mode).
 */
function registeredV8KernelMode(family: string, mode: string | undefined): string | null {
  const row = v8FamilySpecOf(family)?.modes.find(m => m.mode === mode)
  return row?.kernelSubRule === 'mode_forwarded' ? row.mode : null
}

/**
 * The v8 terminal hops with the round's arm overrides applied. A `v8_family` pointer carries no arm overrides (its
 * transcript keeps every hop's recorded default `probe` arm), so a hop the script declared `setup` / `cleanup` is
 * dropped here instead: the kernel reads `termHopExchangeIds` as its probe-arm terminal candidates, and a 2xx setup
 * hop must never stand as the probe (it re-scopes the control route and masks the real verdict).
 */
function v8TerminalHopIds(ev: TerminalEvidence): readonly string[] {
  return ev.termHopIds.filter(id => (ev.armOverrides.get(id) ?? 'probe') === 'probe')
}

/**
 * The round's recorded exchanges (round order) as citation candidates, ranked by custody. `anchor` (never dropped):
 * every role:'control' exchange, every kernel role-field binding, the receipt target and the OOB carrier (and an
 * exchange with no recorded projection). `tagged`: any other role tag. `same_route`: an untagged exchange on the
 * target's method + path (a v8 family round, which has no receipt target, ranks every untagged exchange here: each is
 * a terminal-hop candidate). Only untagged exchanges on other routes are `exploration`.
 */
function receiptCitationCandidates(
  exchanges: readonly TerminalEvidenceExchange[],
  ev: TerminalEvidence,
  target: TerminalEvidenceExchange | null,
  oobCarrierExchangeId: string | null,
): readonly { readonly exchangeId: string; readonly rank: ReceiptCitationRank }[] {
  const byId = new Map(exchanges.map(e => [e.exchangeId, e]))
  const roleBound = new Set(Object.values(ev.roleBindings))
  return ev.refs.map(exchangeId => {
    const e = byId.get(exchangeId)
    const rank: ReceiptCitationRank =
      e === undefined ||
      e.roleTag === CONTROL_ROLE_TAG ||
      roleBound.has(exchangeId) ||
      exchangeId === target?.exchangeId ||
      exchangeId === oobCarrierExchangeId
        ? 'anchor'
        : e.roleTag !== undefined
          ? 'tagged'
          : target === null || routeOf(e) === routeOf(target)
            ? 'same_route'
            : 'exploration'
    return { exchangeId, rank }
  })
}

/** Settle a terminal-routed oracle strictly through the confirmation kernel. */
export function settleTerminalOracle(
  deps: TerminalSettlementDeps,
  input: {
    readonly oracle: string
    readonly mode?: string | undefined
    readonly hypothesis?: string
    readonly opId?: string
  },
  exchanges: readonly TerminalEvidenceExchange[],
  pathTemplate: string | undefined,
  /** Host OOB attestation of the round (`prove-oob-custody.ts`): its fact-log OOB event ids join the receipt. */
  oob: {
    readonly oobEventIds: readonly string[]
    readonly carrierExchangeId: string
  } | null = null,
): TerminalSettlementResult {
  const { evidence } = deps
  switch (evidence.kind) {
    case 'recorded':
      break
    case 'unbound':
      return rejectedSettlement(
        pathTemplate,
        FACT_LOG_UNBOUND,
        `Oracle "${input.oracle}" requires a bound host fact log (${evidence.reason}).`,
      )
    default:
      return assertNever(evidence, 'ProveEvidenceBinding')
  }
  const { factLog, recordedIds } = evidence
  // No recorded round evidence (the oracle itself routed): the same honest code as unrecorded refs below.
  if (exchanges.length === 0) {
    return rejectedSettlement(
      pathTemplate,
      'evidence_not_in_fact_log',
      `Oracle "${input.oracle}" requires recorded fact-log evidence: send the round's evidence steps with ` +
        'user.fetch / kovo.http in this round (send the attack request as the kovo.diff probe arm or' +
        ' kovo.bind({ probe: res })), then re-run.',
    )
  }
  const ev = collectTerminalEvidence(
    exchanges,
    id => recordedIds.has(id),
    hostControlExchangeResolver(factLog, recordedIds),
  )
  const refs = ev.refs
  if (refs.length === 0) {
    return rejectedSettlement(
      pathTemplate,
      'evidence_not_in_fact_log',
      `Oracle "${input.oracle}": none of the round's ${exchanges.length} exchange(s) resolved to a host-recorded ` +
        'fact-log exchange; send every evidence step through user.fetch / kovo.http in THIS round (no explore-round or ' +
        'copied exchange ids), then re-run.',
    )
  }
  const claimedDelta = clampedClaimedDelta(input.oracle, input.hypothesis)
  let failedKernelStage: string | null = null
  const policy = {
    runId: deps.runId,
    allowedExchangeIds: new Set(refs),
    onKernelStageExecuted: (e: { readonly stage: string; readonly ok: boolean }) => {
      if (!e.ok && failedKernelStage === null) failedKernelStage = e.stage
    },
  }
  const v8Family = deps.kernel.terminalOracles
    .listRegisteredV8Families()
    .find(f => f === input.oracle)
  if (v8Family !== undefined) {
    // A v8 family call binds by kernel role field; its composite hops carry the same bound: the same selector cites.
    const cited = boundTerminalReceiptCitations(
      input.oracle,
      receiptCitationCandidates(exchanges, ev, null, null),
      [],
    )
    if (cited.kind === 'over_cap') {
      const code = machineCode('terminal_oracle_rejected', cited.reasonCode)
      return rejectedSettlement(pathTemplate, code, cited.hint, cited.reasonCode)
    }
    const citedSet = new Set(cited.exchangeIds)
    const onlyCited = (ids: readonly string[]) => ids.filter(id => citedSet.has(id))
    const ctx = { ...{ oracle: input.oracle, ev, exchanges, pathTemplate, target: null }, cited }
    const kernelMode = registeredV8KernelMode(v8Family, input.mode)
    const res = deps.kernel.evaluateTerminalOracle(
      factLog,
      {
        kind: 'v8_family',
        family: v8Family,
        rawInput: {
          ...ev.roleBindings,
          ...(kernelMode === null ? {} : { mode: kernelMode }),
          hypothesis: claimedDelta,
          opId: input.opId ?? null,
          exchangeIds: [...cited.exchangeIds],
        },
        econCtx: {
          preChainControlExchangeIds: ev.negativeControlIds,
          termHopExchangeIds: onlyCited(v8TerminalHopIds(ev)),
          postChainReadbackExchangeIds: onlyCited(ev.readbackIds),
          citedExchangeIds: cited.exchangeIds,
          personaRoleLabels: ev.personaRoleLabels,
        },
      },
      policy,
    )
    return settled(res, failedKernelStage, ctx)
  }
  const vulnClass = deps.kernelVulnClassOf(input.oracle)
  if (vulnClass === null) {
    return rejectedSettlement(
      pathTemplate,
      'oracle_not_routable',
      oracleNotRoutableHint(input.oracle),
    )
  }
  const selection = selectTerminalTarget(exchanges, ev, oob?.carrierExchangeId ?? null)
  switch (selection.kind) {
    case 'selected':
      break
    case 'none':
      return rejectedSettlement(
        pathTemplate,
        machineCode('terminal_oracle_rejected', 'missing_probe_exchange'),
        'Every recorded exchange is bound to the control slot; send the attack request as the kovo.diff probe arm' +
          ' or kovo.bind({ probe: res }).',
        'missing_probe_exchange',
      )
    case 'ambiguous': {
      const routes = [...new Set(selection.candidates.map(routeOf))]
      return rejectedSettlement(
        pathTemplate,
        machineCode('terminal_oracle_rejected', 'ambiguous_probe_exchange'),
        `No probe-slot exchange and the ${selection.candidates.length} unbound candidates name different ` +
          `targets (${routes.join(', ')}); send the attack request as the kovo.diff probe arm or ` +
          'kovo.bind({ probe: res }).',
        'ambiguous_probe_exchange',
      )
    }
    default:
      return assertNever(selection, 'TerminalTargetSelection')
  }
  const { target } = selection
  const cited = boundTerminalReceiptCitations(
    input.oracle,
    receiptCitationCandidates(exchanges, ev, target, oob?.carrierExchangeId ?? null),
    oob?.oobEventIds ?? [],
  )
  if (cited.kind === 'over_cap') {
    const code = machineCode('terminal_oracle_rejected', cited.reasonCode)
    return rejectedSettlement(pathTemplate, code, cited.hint, cited.reasonCode)
  }
  const res = deps.kernel.evaluateTerminalOracle(
    factLog,
    {
      kind: 'single_hop',
      receipt: {
        vulnClass,
        target: { origin: target.origin, method: target.method, pathAndQuery: target.pathAndQuery },
        exchangeIds: [...cited.exchangeIds],
        ...(cited.oobEventIds.length > 0 ? { oobEventIds: [...cited.oobEventIds] } : {}),
        claimedDelta,
        ...(ev.negativeControlIds.length > 0 ? { expectControlDenied: true } : {}),
      },
      ...(ev.armOverrides.size > 0 ? { armOverrides: ev.armOverrides } : {}),
    },
    policy,
  )
  const ctx = { oracle: input.oracle, ev, exchanges, pathTemplate, target, cited }
  const out = settled(res, failedKernelStage, ctx)
  // The confirmed receipt names the host-recorded OOB events the kernel re-verified (never on a rejection).
  return out.confirmed && cited.oobEventIds.length > 0
    ? { ...out, receipt: { ...out.receipt, oobEventIds: [...cited.oobEventIds] } }
    : out
}

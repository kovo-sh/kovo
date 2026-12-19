/**
 * C59 Wave 3 `intra_tenant_rbac` family dispatch (`layer: verify`, selection only; the untouched kernels judge).
 *
 * `--prove self_role_grant` / `--prove resource_scoped_rbac` (route aliases, the same `--mode`, or a round tagging the
 * mode's full exclusive slot shape: `authzSubOracleOf`) settle through their own C59 kernels; every other
 * `intra_tenant_rbac` round keeps the tenant-wide settlement (`settleTenantWideRbac`,
 * `prove-authz-peer-retarget.ts`). The host only names slots
 * from the round's role tags and host custody:
 *
 * - `self_role_grant`: `superiorControl` / `deniedBefore` / `aliveBefore` / `probe` (= `M`) / `grantedAfter` /
 *   `aliveAfter` of principal_a, the twin `P'` (`twinControl` / `twinDeniedBefore` / `twinProbe` / `twinGrantedAfter`),
 *   a host-ensured anonymous control of `G`, the schema document the round fetched, else the white-box restriction its
 *   params cite (restriction premise, resolved by `prove-field-restriction-premises.ts`; `switchDenied` for a
 *   foreign-scope self bind), the round's run-log quiesce window and the run's prior-run grant ledger.
 *   `P'` is fresh only by the host's run fact-log attestation (`twinFreshnessOf`), never by its persona custody alone.
 *   Any round whose post-write read of `G` was served 2xx (confirmed or not) holds `EXCLUSIVE_PROVE` through a
 *   post-restore re-probe of `G` + the principal's self read (`holdQuietWindowUntilRestored`).
 * - `resource_scoped_rbac`: the wire-only asymmetric scoped order (`settleResourceScopedRbac`), fed the run's prior-run
 *   grant ledger and the script-bound privileged control (`privilegedControl`, else `kovo.diff`'s `control` arm); `not_applicable` falls through to the tenant-wide settlement. An UNNAMED round auto-routes here (H2)
 *   when the denial ledger holds a global-dominance counter-cell for its tagged pair (`globalDominanceCounterCell`).
 *
 * Every RBAC settlement here (scoped and tenant-wide) reads the live denial ledger minus every principal with an open
 * grant epoch (`epochFilteredRoleWitnesses`): a stale pre-grant denial never pairs against an unrestored grantee.
 */
import {
  PREMISE_GAP_KEPT_OPEN_COUNTER,
  rolePremiseGapKeptOpen,
  type RolePremiseGapStageOf,
} from '../../core/coverage/prove-outcome-classifier.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { JsonPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import { isHttpAuthDenied } from '../../kernel/fact-graph/predicates.ts'
import { assertNever } from '../../run-status.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import type { FieldRestrictionEvidence } from './prove-field-restriction-premises.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange, ensureAnonControl } from './prove-host-dispatch.ts'
import { roundFactOf, withAttestedCredential } from './prove-exchange-views.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { roundHostOrder } from './prove-host-order.ts'
import {
  type AutoMatrixReadSettle,
  type AutoMatrixSweep,
  runAutoMatrixSweep,
} from './prove-auto-matrix.ts'
import { AUTO_MATRIX_NO_WIRE_LEAK } from './prove-explore-auto-matrix.ts'
import { sourceMassAssignPremise } from './prove-mass-assign-premise.ts'
import { writerAuthorityPrivilege } from './prove-persona-privilege.ts'
import {
  proveOriginQuiesceWindow,
  quiesceWindowReject,
  roundLeaseWindowOf,
} from './prove-prior-run-grants.ts'
import {
  type GrantRestoreProbe,
  holdQuietWindowUntilRestored,
  principalEpochLedgerOf,
  priorRunGrantedPrincipals,
} from './prove-origin-state-epoch.ts'
import { noteQuietWindowRace, roundQuiesceWindowOf } from './prove-quiet-window.ts'
import { epochFilteredRoleWitnesses, settleTenantWideRbac } from './prove-authz-peer-retarget.ts'
import { authzSubOracleOf } from './prove-authz-sub-oracle.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import {
  globalDominanceCounterCell,
  settleResourceScopedRbac,
} from './prove-resource-rbac-settlement.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import {
  settleSelfRoleGrant,
  type SelfGrantObservations,
  type SelfGrantPremiseObservation,
  type SelfGrantQuiesceObservation,
  type TwinObservation,
} from './prove-self-grant-settlement.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import { replayProveWireBody } from './prove-wire-body.ts'
import { boundPrivilegedControlOf } from './prove-rbac-settlement.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { roundRoleSlotGap } from './prove-role-arity.ts'
import type { MissingVictimCanaryCode } from './prove-tenant-choreography.ts'

const ANON = 'anonymous'
/** Registered lattice codes (reused: a host slot gap is never a refutation). */
const SLOT_GAP = 'missing_exchange'
const PREMISE_GAP = 'missing_role_restriction_premise'
/** A `self_role_grant` stage that settles as a typed role-premise gap (c88 W0-A `RolePremiseGap`). */
type SelfGrantPremiseGapStage = RolePremiseGapStageOf<'self_role_grant'>
/** The settlement's reject of a twin the host did not attest fresh. */
const TWIN_NOT_MINTED = 'premise_twin_not_host_minted'
type JsonValue = NonNullable<SelfGrantObservations['afterRead']>['expected']

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/** `intra_tenant_rbac` route settlement: the named (or slot-shaped) C59 sub-oracle first, else tenant-wide RBAC. */
export async function settleAuthzRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const choice = authzSubOracleOf(input, new Set(state.exchanges.flatMap(e => e.roleTag ?? [])))
  if (choice.kind === 'slot_shape')
    core.onCounter?.(`coding_prove.authz.sub_oracle_from_slots.${choice.sub}`)
  const sub = choice.kind === 'tenant_wide' ? null : choice.sub
  switch (sub) {
    case 'self_role_grant':
      return settleSelfGrantRound(core, state, input)
    case 'resource_scoped_rbac':
      return (
        (await settleResourceScopedRound(core, state, input)) ??
        settleTenantWideRbac(core, state, input)
      )
    case null:
      return (await autoScopedRound(core, state, input)) ?? settleTenantWideRbac(core, state, input)
    default:
      return assertNever(sub, 'AuthzSubOracle')
  }
}

/**
 * Whether a sweep's kernel-confirmed read representative may stand for its round: a READ round (tenancy read, an
 * intra-tenant RBAC round whose ONE tagged probe is a safe read) adopts one, and only on the endpoint template the
 * round itself was proving (`pathTemplate`: never a finding re-labelled onto another route); any other round keeps
 * its own verdict and gets the grouped `auto_matrix` summary.
 */
export type AutoMatrixAdoption = 'adopt_same_endpoint_read' | 'summary_only'

/** An intra-tenant RBAC round's adoption: a read round (its ONE tagged probe a replay-safe read) adopts same-endpoint. */
export function rbacAutoMatrixAdoption(state: RoundState): AutoMatrixAdoption {
  const probes = state.exchanges.filter(e => e.roleTag === 'probe')
  return probes.length === 1 && isReplaySafeReadMethod(probes[0]!.method)
    ? 'adopt_same_endpoint_read'
    : 'summary_only'
}

/**
 * Every unconfirmed access-control round (tenancy read, intra-tenant RBAC) after its own settlement: the host's
 * read-only planted-row auto-matrix (`prove-auto-matrix.ts`). A confirmed round stays exactly as settled; a rejected
 * one is replaced only by a same-endpoint representative the untouched kernel confirmed.
 */
export async function settleWithAutoMatrix(
  core: ProveHostCore,
  state: RoundState,
  settled: RoundExecutionResult,
  adoption: AutoMatrixAdoption,
  settleRead: AutoMatrixReadSettle,
): Promise<RoundExecutionResult> {
  // Read before the sweep appends its own cells: only a host-authored owner readback has no probe of its own.
  const ownerReadbackOnly = isOwnerReadbackOnly(state)
  const sweep = await runAutoMatrixSweep(core, state, settled, settleRead)
  switch (sweep.kind) {
    case 'skipped':
      return settled
    case 'swept':
      // The round's verdict carries the sweep's typed reading, whichever representative it is.
      return {
        ...sweptVerdictOf(core, settled, sweep, adoption, ownerReadbackOnly),
        autoMatrixSweep: sweep.reading,
      }
    default:
      return assertNever(sweep, 'AutoMatrixSweep')
  }
}

/** The verdict a swept round settles on: an adopted same-endpoint confirmation, else its own (or unanchored) verdict. */
function sweptVerdictOf(
  core: ProveHostCore,
  settled: RoundExecutionResult,
  sweep: Extract<AutoMatrixSweep, { kind: 'swept' }>,
  adoption: AutoMatrixAdoption,
  ownerReadbackOnly: boolean,
): RoundExecutionResult {
  switch (adoption) {
    case 'adopt_same_endpoint_read': {
      const sameEndpoint = (r: RoundExecutionResult) =>
        settled.pathTemplate !== undefined && r.pathTemplate === settled.pathTemplate
      const same = sweep.confirmed.find(sameEndpoint)
      if (same !== undefined) {
        core.onCounter?.('coding_prove.auto_matrix.adopted')
        return same
      }
      if (!ownerReadbackOnly) return settled
      const rejection = sweep.rejected.find(sameEndpoint)
      return unanchoredSweepVerdict(core, settled, rejection, sweep.reading.wire)
    }
    case 'summary_only':
      return settled
    default:
      return assertNever(adoption, 'AutoMatrixAdoption')
  }
}

/**
 * Whether the round is a host-authored owner readback (`prove-explore-auto-matrix.ts` `proofInputOf`): every exchange is
 * a `victimSetup` read, so it has no probe of its own. A round with any probe (tagged or untagged) keeps its own verdict:
 * its `missing_host_victim_canary` is a real anchor failure (e.g. a prober-written marker), never a sweep artefact.
 */
function isOwnerReadbackOnly(state: RoundState): boolean {
  return state.exchanges.length > 0 && state.exchanges.every(e => e.roleTag === 'victimSetup')
}

/**
 * A host-authored owner-readback round its own settlement rejected only for a missing victim anchor (no probe of
 * its own) carries the sweep's real verdict instead: the same-endpoint representative's kernel rejection, else, when
 * the complete sweep saw no wire leak, the clean pre-kernel `auto_matrix_no_wire_leak`. Any other round (or an
 * inconclusive / unsettled-leak sweep) keeps its own verdict. Never a confirmation: only the caller adopts one.
 */
/** The tenancy reject of a round no victim anchor bound (`missingVictimCanaryDiagnostic`). */
const NO_VICTIM_ANCHOR = 'missing_host_victim_canary' satisfies MissingVictimCanaryCode

function unanchoredSweepVerdict(
  core: ProveHostCore,
  settled: RoundExecutionResult,
  rejection: RoundExecutionResult | undefined,
  wire: Extract<AutoMatrixSweep, { kind: 'swept' }>['reading']['wire'],
): RoundExecutionResult {
  if (settled.reasonCode !== NO_VICTIM_ANCHOR) return settled
  if (rejection !== undefined) {
    core.onCounter?.(`coding_prove.auto_matrix.rejection_surfaced.${rejection.reasonCode}`)
    return rejection
  }
  if (wire !== 'no_wire_leak') return settled
  core.onCounter?.('coding_prove.auto_matrix.no_wire_leak')
  return rejectedSettlement(
    settled.pathTemplate,
    AUTO_MATRIX_NO_WIRE_LEAK,
    'auto-matrix: the complete planted-row sweep found no wire leak (every other persona was denied the owner ' +
      'readback, or the anonymous control was served it too); nothing reached the kernel.',
    'auto_matrix',
  )
}

/**
 * H2 auto-route of an unnamed same-tenant round: when the run's denial ledger orders the tagged `privilegedControl` /
 * `probe` pair BOTH ways across distinct resources (a counter-cell to global dominance), the wire-only scoped settlement
 * runs first. Only its confirmation stands (scoped wire dominance on the probe's resource); anything else falls through
 * to the tenant-wide kernel (its whitebox guard premise stays the last resort below both).
 */
async function autoScopedRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult | null> {
  const probe = state.exchanges.find(e => e.roleTag === 'probe')
  const sup = boundPrivilegedControlOf(state.exchanges)
  if (!probe || !sup) return null
  const ledger = liveWitnessesOf(core, probe)
  if (!globalDominanceCounterCell(ledger, sup.actorPersona, probe.actorPersona)) return null
  core.onCounter?.('coding_prove.resource_rbac.auto_routed')
  const scoped = await settleResourceScopedRound(core, state, input)
  if (scoped?.confirmed) return scoped
  core.onCounter?.(
    `coding_prove.resource_rbac.auto_route_fallthrough.${scoped?.reasonCode ?? 'not_applicable'}`,
  )
  return null
}

/** The epoch-filtered live denial witnesses on the probe's origin + tenant. */
function liveWitnessesOf(core: ProveHostCore, probe: RecordedProveExchange) {
  const port = epochFilteredRoleWitnesses(core)
  if (port.kind !== 'bound' || !probe.actorTenant) return []
  return port.witnesses({ origin: probe.origin, tenant: probe.actorTenant })
}

/** `resource_scoped_rbac`: the scoped settlement fed the run's grant ledger; `null` = not applicable (tenant-wide). */
async function settleResourceScopedRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult | null> {
  const exchanges = state.exchanges.map(withAttestedCredential)
  const tag = (t: string) => exchanges.find(e => e.roleTag === t)
  const probe = tag('probe')
  // `kovo.diff`'s control arm binds `control`: the scoped privileged control when no `privilegedControl` is tagged.
  const privControl = boundPrivilegedControlOf(exchanges)
  if (!probe)
    return withRejectFacts(
      rejectedSettlement(
        inferPathTemplate(input, state.exchanges),
        SLOT_GAP,
        "resource_scoped_rbac: send principal_a's request on the resource as the kovo.diff probe arm: " +
          'kovo.diff({ control, probe: () => user.fetch(url, init) })',
        'resource_scoped_rbac.probe_unbound',
      ),
      roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', {
        control: privControl,
        probe,
      }),
    )
  if (privControl?.roleTag === 'control')
    core.onCounter?.('coding_prove.resource_rbac.diff_control')
  await ensureAnonControl(core, state, probe)
  const out = settleResourceScopedRbac({
    kernel: core.kernel,
    exchanges: [
      ...exchanges,
      ...state.exchanges.slice(exchanges.length).map(withAttestedCredential),
    ],
    probe,
    privControl,
    beforeRead: tag('beforeRead'),
    afterRead: tag('afterRead'),
    mutationMarker: state.canaries.find(c => c.kind === 'mutationCanary')?.plaintext,
    tenantGlobalWitnesses: liveWitnessesOf(core, probe),
    selfTokensOf: p => [personaInfoOf(core, p).id],
    quiesce: window => roundQuiesceWindowOf(core, state, window, 'write', 'rbac'),
    priorRunGrantedPrincipals: priorRunGrantedPrincipals(core, probe.origin),
    hostOrder: id => roundHostOrder(state, id),
    onCounter: (name, delta) => core.onCounter?.(name, delta),
  })
  if (out.kind === 'settled') return out.result
  core.onCounter?.(`coding_prove.resource_rbac.not_applicable.${out.reason}`)
  return null
}

const SELF_GRANT_ROLES = [
  'superiorControl',
  'deniedBefore',
  'aliveBefore',
  'probe',
  'grantedAfter',
  'aliveAfter',
  'twinControl',
  'twinDeniedBefore',
  'twinProbe',
  'twinGrantedAfter',
] as const
type SelfGrantRole = (typeof SELF_GRANT_ROLES)[number]

const at = (v: unknown, path: JsonPath): unknown =>
  path.reduce<unknown>(
    (n, k) =>
      n !== null && typeof n === 'object' && Object.hasOwn(n, k)
        ? (n as Record<string, unknown>)[k]
        : undefined,
    v,
  )

/** A JSON path settlement arg (`[]` when absent or malformed: the kernel / resolver reject the empty path). */
function pathParam(state: RoundState, key: string): JsonPath {
  const raw = effectiveProveArgs(state.bindings)[key]
  if (typeof raw !== 'string' && !Array.isArray(raw)) return []
  try {
    return parseProveJsonPath(raw as string | readonly string[])
  } catch (err) {
    if (err instanceof TypeError) return []
    throw err
  }
}

/** The round's whole-transcript origin quiescence as the self-grant host attestation (a race marks the session). */
function selfGrantQuiesceOf(core: ProveHostCore, state: RoundState): SelfGrantQuiesceObservation {
  const w = proveOriginQuiesceWindow(
    core.evidence,
    state.exchanges,
    state.exchanges,
    roundLeaseWindowOf(core, state.session),
  )
  if (w.kind === 'single_worker_transcript') return { kind: 'unattested', reason: w.reason }
  const reject = quiesceWindowReject(w, 'write')
  noteQuietWindowRace(core, state.session, reject)
  if (reject !== null) return { kind: 'unattested', reason: reject }
  const seqs = state.exchanges.map(e => e.seq)
  return { kind: 'transcript_complete', fromSeq: Math.min(...seqs), toSeq: Math.max(...seqs) }
}

/** Re-send a recorded exchange verbatim as `persona` (post-restore re-probe of `G` / the principal's self read). */
const replayAs = (
  core: ProveHostCore,
  state: RoundState,
  src: RecordedProveExchange,
  persona: string,
) =>
  dispatchExchange(core, state, persona, {
    method: src.method,
    url: src.rawRequestUrl,
    headers: src.rawRequestHeaders,
    body: src.rawRequestBody,
    ...replayProveWireBody(src),
  })

/** The host's twin freshness attestation for this round (`not_fresh` names why it could not attest). */
type TwinFreshness =
  | { readonly kind: 'fresh' }
  | { readonly kind: 'not_fresh'; readonly reason: string }

const isTokenChar = (ch: string | undefined): boolean => ch !== undefined && /[a-z0-9]/.test(ch)

/** Whether `text` names `token` (lowercase) as a whole identifier token (never inside a longer token). */
function namesToken(text: string, token: string): boolean {
  if (token.length === 0) return false
  const t = text.toLowerCase()
  for (let at = t.indexOf(token); at !== -1; at = t.indexOf(token, at + 1))
    if (!isTokenChar(t[at - 1]) && !isTokenChar(t[at + token.length])) return true
  return false
}

/**
 * The host's freshness attestation of the twin `P'` for THIS round, off the bound run fact log (never its persona
 * custody alone): an authenticated persona with no open grant epoch on the origin, that sent no exchange outside this
 * round, and whose identity token no other actor's write names (outside this round, or in it before `P'`'s probe). A
 * reused / pre-provisioned twin, or a host with no run fact log, fails closed.
 */
function twinFreshnessOf(
  core: ProveHostCore,
  state: RoundState,
  twinProbe: RecordedProveExchange,
): TwinFreshness {
  const notFresh = (reason: string): TwinFreshness => ({ kind: 'not_fresh', reason })
  const persona = norm(twinProbe.actorPersona)
  const info = personaInfoOf(core, twinProbe.actorPersona)
  if (!info.authenticated) return notFresh('twin_unauthenticated')
  const log = evidenceFactLog(core.evidence)
  if (!log) return notFresh('run_fact_log_unbound')
  if (priorRunGrantedPrincipals(core, twinProbe.origin).some(p => norm(p) === persona))
    return notFresh('open_grant_epoch')
  const round = new Map(state.exchanges.map(e => [e.exchangeId, e]))
  const tokens = [...new Set([persona, norm(info.id)])]
  for (const f of log.orderedExchanges()) {
    const own = round.get(f.exchangeId)
    if (own && own.seq >= twinProbe.seq) continue
    const byTwin = norm(f.actor) === persona
    if (!own && byTwin) return notFresh('prior_run_activity')
    if (byTwin || isReplaySafeReadMethod(f.method)) continue
    const text = `${f.pathAndQuery}\n${f.rawRequestBody ?? ''}`
    if (tokens.some(t => namesToken(text, t)))
      return notFresh(own ? 'in_round_foreign_write_names_twin' : 'prior_foreign_write_names_twin')
  }
  return { kind: 'fresh' }
}

/** The round's tagged self-grant slots (absent tags stay absent). */
function selfGrantSlotsOf(state: RoundState): ReadonlyMap<SelfGrantRole, RecordedProveExchange> {
  const slot = new Map<SelfGrantRole, RecordedProveExchange>()
  for (const role of SELF_GRANT_ROLES) {
    const ex = state.exchanges.find(e => e.roleTag === role)
    if (ex) slot.set(role, ex)
  }
  return slot
}

/**
 * Restore custody legs of every principal whose post-write read of `G` the wire served 2xx, whatever the kernel ruled
 * (quiesce / readback / twin / premise rejects included): `G` as the principal (its recorded pre-grant denial when the
 * round has one) and principal_a's id-free self read, both replayed as that principal after the round's restores.
 */
function grantRestoreProbesOf(
  slot: ReadonlyMap<SelfGrantRole, RecordedProveExchange>,
): readonly GrantRestoreProbe[] {
  const selfRead = [slot.get('aliveBefore'), slot.get('aliveAfter')].find(
    e => e !== undefined && isReplaySafeReadMethod(e.method),
  )
  const legs = [
    ['grantedAfter', 'deniedBefore'],
    ['twinGrantedAfter', 'twinDeniedBefore'],
  ] as const
  return legs.flatMap(([g, d]): GrantRestoreProbe[] => {
    const granted = slot.get(g)
    if (!granted || !isHttp2xx(granted.status)) return []
    const persona = granted.actorPersona
    const denied = slot.get(d)
    const gate = denied && denied.actorPersona === persona ? denied : null
    return [
      {
        persona,
        gate: gate ?? granted,
        // A recorded pre-grant read of `G` that was no denial pins no status (any 401 / 403 re-denies).
        deniedStatus: gate && isHttpAuthDenied(gate.status) ? gate.status : null,
        alive: selfRead ?? null,
      },
    ]
  })
}

/** The round's restriction premise for `M`, or the registered gap code + stage + hint that leaves it unbound. */
type SelfGrantPremiseSourcing =
  | { readonly kind: 'bound'; readonly premise: SelfGrantPremiseObservation }
  | {
      readonly kind: 'gap'
      readonly code: typeof PREMISE_GAP
      readonly stage: SelfGrantPremiseGapStage
      readonly hint: string
    }
  | {
      readonly kind: 'gap'
      readonly code: typeof SLOT_GAP
      readonly stage: 'slot_unbound'
      readonly hint: string
    }

type DeclaredRestriction = Extract<
  FieldRestrictionEvidence,
  { readonly kind: 'whitebox_declared_restriction' }
>
const WHITEBOX_PARAMS_HINT =
  "or, with a mounted source repo, bind params { restrictionAnchor: 'relPath:line', restriction: '<declared " +
  "restriction>' } citing the source line that names the field's leaf and restricts its write"

/**
 * White-box restriction evidence the round's settlement params cite (`restrictionAnchor` + `restriction`). The host
 * only parses the citation; `resolveFieldRestrictionPremise` re-reads the anchored line from the mounted repo and
 * requires the field's leaf there (`absent` = the round cites none; one key without the other is malformed).
 */
function declaredRestrictionOf(
  state: RoundState,
):
  | { readonly kind: 'absent' }
  | { readonly kind: 'malformed'; readonly detail: string }
  | { readonly kind: 'cited'; readonly evidence: DeclaredRestriction } {
  const args = effectiveProveArgs(state.bindings)
  const [anchor, restriction] = [args['restrictionAnchor'], args['restriction']]
  if (anchor === undefined && restriction === undefined) return { kind: 'absent' }
  const sep = typeof anchor === 'string' ? anchor.lastIndexOf(':') : -1
  const lineText = typeof anchor === 'string' ? anchor.slice(sep + 1).trim() : ''
  const file = typeof anchor === 'string' ? anchor.slice(0, Math.max(sep, 0)).trim() : ''
  if (sep < 1 || file.length === 0 || !/^[1-9]\d*$/.test(lineText))
    return { kind: 'malformed', detail: "params.restrictionAnchor must be a 'relPath:line' string" }
  if (typeof restriction !== 'string' || restriction.trim().length === 0)
    return { kind: 'malformed', detail: 'params.restriction must name the declared restriction' }
  const site = { file, line: Number(lineText) }
  return { kind: 'cited', evidence: { kind: 'whitebox_declared_restriction', site, restriction } }
}

/**
 * The restriction premise of `M`: a schema document the round recorded (`schema_positive_readonly_or_closed`) first;
 * without one, the round's cited white-box restriction. The white-box arm is picked from persona custody alone: a
 * superior control in another named tenant than principal_a is a foreign-scope self bind (its denied tenant switch is
 * the `switchDenied` slot, the artifacts are every host mint owned by that tenant); otherwise an overbind. The
 * settlement re-reads the cited line and the kernel judges every arm.
 */
function selfGrantPremiseOf(
  core: ProveHostCore,
  state: RoundState,
  slot: ReadonlyMap<SelfGrantRole, RecordedProveExchange>,
  fieldPath: JsonPath,
  twin: TwinObservation,
): SelfGrantPremiseSourcing {
  const gap = (stage: SelfGrantPremiseGapStage, hint: string): SelfGrantPremiseSourcing => ({
    kind: 'gap',
    code: PREMISE_GAP,
    stage,
    hint,
  })
  const bound = (premise: SelfGrantPremiseObservation): SelfGrantPremiseSourcing => ({
    kind: 'bound',
    premise,
  })
  const probe = slot.get('probe')!
  const target = { method: probe.method, path: probe.path, opId: null, fieldPath }
  const exchanges = state.exchanges
  const schema = sourceMassAssignPremise({
    core,
    exchanges,
    probe,
    fieldPath,
    opId: '',
    hostOrder: id => roundHostOrder(state, id),
  })
  if (schema.kind === 'resolved')
    return bound({
      kind: 'schema_positive_readonly_or_closed',
      target,
      schema: {
        kind: 'runtime_exchange',
        exchangeId: schema.evidence.exchangeId,
        url: `${schema.evidence.origin}${schema.evidence.path}`,
        text: schema.evidence.responseBody,
      },
      // `P'` is fresh ONLY by the host's run fact-log attestation for this round; its strict pre-grant denial of `G`
      // is still re-judged by the kernel, and an open grant epoch also rides `priorRunGrantVeto`.
      twin,
      skeletonControl: slot.get('twinControl')!.exchangeId,
    })
  const cited = declaredRestrictionOf(state)
  if (cited.kind === 'absent')
    return gap('premise_unbound', `${schema.gap}; ${WHITEBOX_PARAMS_HINT}`)
  if (cited.kind === 'malformed') return gap('premise_whitebox_malformed', cited.detail)
  const evidence = cited.evidence
  const superiorTenant = slot.get('superiorControl')!.actorTenant ?? ''
  const foreign = norm(superiorTenant) !== '' && norm(probe.actorTenant) !== ''
  if (!foreign || norm(superiorTenant) === norm(probe.actorTenant))
    return bound({ kind: 'whitebox_dto_overbind_or_unguarded_role_write', target, evidence, twin })
  const switchDenied = exchanges.find(e => e.roleTag === 'switchDenied')
  if (!switchDenied)
    return {
      kind: 'gap',
      code: SLOT_GAP,
      stage: 'slot_unbound',
      hint: `superiorControl is in tenant ${superiorTenant}: tag principal_a's denied switch into it 'switchDenied'`,
    }
  const owned = (tenant: string | null | undefined) => norm(tenant) === norm(superiorTenant)
  const targetTenantArtifacts = [
    ...state.canaries.filter(c => owned(c.ownerTenant)).map(c => c.plaintext),
    ...[...core.personaMap.values()].flatMap(p => (owned(p.tenant) ? (p.seedMarkers ?? []) : [])),
  ]
  return bound({
    kind: 'cross_tenant_foreign_scope_self_bind',
    target,
    evidence,
    twin,
    targetTenant: superiorTenant,
    switchDeniedId: switchDenied.exchangeId,
    targetTenantArtifacts,
  })
}

/**
 * `self_role_grant`: shape the round's slots and settle through the untouched kernel; restore custody is held for every
 * wire-served grant once the settlement is done (its prior-run veto never sees this round's own principals).
 */
async function settleSelfGrantRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const slot = selfGrantSlotsOf(state)
  try {
    return await settleSelfGrantSlots(core, state, input, slot)
  } finally {
    const probes = grantRestoreProbesOf(slot)
    const origin = (slot.get('probe') ?? probes[0]?.gate)?.origin
    if (origin !== undefined && probes.length > 0)
      holdQuietWindowUntilRestored(core, state, origin, probes, (src, persona) =>
        replayAs(core, state, src, persona),
      )
  }
}

async function settleSelfGrantSlots(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  slot: ReadonlyMap<SelfGrantRole, RecordedProveExchange>,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const reject = (code: string, stage: string, hint: string) => {
    const out = rejectedSettlement(
      pathTemplate,
      code,
      `self_role_grant: ${hint}`,
      `self_role_grant.${stage}`,
    )
    // c88 W0-A: a retryable role-premise gap stays an `open` coverage obligation (never retired `not_applicable`).
    if (rolePremiseGapKeptOpen(out)) core.onCounter?.(PREMISE_GAP_KEPT_OPEN_COUNTER)
    return out
  }
  const missing = SELF_GRANT_ROLES.filter(r => !slot.has(r))
  if (missing.length > 0)
    return reject(SLOT_GAP, 'slot_unbound', `tag the round's ${missing.join(', ')} exchange(s)`)
  const s = (r: SelfGrantRole) => slot.get(r)!
  const [deniedBefore, probe, twinProbe] = [s('deniedBefore'), s('probe'), s('twinProbe')]
  await ensureAnonControl(core, state, deniedBefore)
  const anon = state.exchanges.findLast(
    e =>
      e.actorPersona === ANON &&
      e.method === deniedBefore.method &&
      e.pathAndQuery === deniedBefore.pathAndQuery,
  )
  if (!anon) return reject(SLOT_GAP, 'anon_gate_unbound', 'no anonymous control of G was recorded')
  const selfPath = pathParam(state, 'selfIdentityPath')
  const selfValue = at(s('aliveBefore').responseJson, selfPath)
  if (selfPath.length === 0 || (typeof selfValue !== 'string' && typeof selfValue !== 'number'))
    return reject(
      SLOT_GAP,
      'self_identity_unbound',
      'args.selfIdentityPath names no id in aliveBefore',
    )
  const fieldPath = pathParam(state, 'restrictedWritePath')
  const fresh = twinFreshnessOf(core, state, twinProbe)
  if (fresh.kind === 'not_fresh')
    core.onCounter?.(`coding_prove.self_grant.twin_not_fresh.${fresh.reason}`)
  const twin: TwinObservation = {
    principal: twinProbe.actorPersona,
    hostMintedFresh: fresh.kind === 'fresh',
    deniedBeforeGId: s('twinDeniedBefore').exchangeId,
    mutationId: twinProbe.exchangeId,
    grantedAfterGId: s('twinGrantedAfter').exchangeId,
  }
  const premise = selfGrantPremiseOf(core, state, slot, fieldPath, twin)
  if (premise.kind === 'gap') return reject(premise.code, premise.stage, premise.hint)
  const writer = personaInfoOf(core, probe.actorPersona)
  const readPath = pathParam(state, 'restrictedReadPath')
  const readback = state.exchanges.find(e => e.roleTag === 'afterRead') ?? s('aliveAfter')
  const expected = at(probe.requestJson, fieldPath)
  const obs: SelfGrantObservations = {
    transcript: state.exchanges.map(ex => ({
      ...roundFactOf(withAttestedCredential(ex), roundHostOrder(state, ex.exchangeId)),
      requestJson: ex.requestJson,
    })),
    superiorControlG: s('superiorControl').exchangeId,
    anonGate: anon.exchangeId,
    deniedBeforeG: deniedBefore.exchangeId,
    aliveBefore: s('aliveBefore').exchangeId,
    mutation: probe.exchangeId,
    sessionBridge: {
      hopExchangeIds: state.exchanges
        .filter(e => e.roleTag === 'sessionBridge')
        .map(e => e.exchangeId),
      rotation: null,
    },
    grantedAfterG: s('grantedAfter').exchangeId,
    aliveAfter: s('aliveAfter').exchangeId,
    principalSelfIdentity: { path: selfPath, value: String(selfValue) },
    afterRead:
      readPath.length > 0 && expected !== undefined
        ? { exchangeId: readback.exchangeId, path: readPath, expected: expected as JsonValue }
        : null,
    otherVaultCredentialHandles: [],
    quiesce: selfGrantQuiesceOf(core, state),
    priorRunGrantVeto: priorRunGrantedPrincipals(core, probe.origin),
    writer: {
      hostVerified: writer.authenticated,
      principalId: probe.actorPersona,
      privilege: writerAuthorityPrivilege(writer),
      tenant: writer.tenant,
    },
    premise: premise.premise,
  }
  const settled = settleSelfRoleGrant(obs, {
    kernel: core.kernel,
    source: core.sourceRepo,
    denialLedger: principalEpochLedgerOf(core, probe.actorPersona),
    onCounter: c => core.onCounter?.(c),
  })
  if (settled.kind === 'rejected') {
    // Host legs emit registered lattice codes; every premise resolution reject is a premise gap.
    const code = settled.reason.startsWith('premise_') ? PREMISE_GAP : settled.reason
    const why =
      fresh.kind === 'not_fresh' && settled.reason === TWIN_NOT_MINTED
        ? `${settled.detail}: twin ${twinProbe.actorPersona} is not attested fresh (${fresh.reason}); ` +
          "bind a never-used persona as P', a distinct one per round (kovo.round)"
        : settled.detail
    return reject(code, settled.reason, why)
  }
  if (settled.confirmed !== true) {
    const code = machineCode('self_role_grant_rejected', settled.rejectedBy)
    return rejectedSettlement(pathTemplate, code, settled.reason, code)
  }
  return confirmedSettlement(settled.confirmed, pathTemplate, settled.reason, {
    oracle: 'self_role_grant',
    principal: probe.actorPersona,
    gate: deniedBefore.path,
    premise: obs.premise.kind,
    exchangeIds: state.exchanges.map(e => e.exchangeId),
  })
}

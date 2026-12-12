/**
 * C59 Wave 3 `intra_tenant_rbac` family dispatch (`layer: verify`, selection only; the untouched kernels judge).
 *
 * `--prove self_role_grant` / `--prove resource_scoped_rbac` (route aliases, or the same `--mode`) settle through their
 * own C59 kernels; every other `intra_tenant_rbac` round keeps the tenant-wide settlement. The host only names slots
 * from the round's role tags and host custody:
 *
 * - `self_role_grant`: `superiorControl` / `deniedBefore` / `aliveBefore` / `probe` (= `M`) / `grantedAfter` /
 *   `aliveAfter` of principal_a, the twin `P'` (`twinControl` / `twinDeniedBefore` / `twinProbe` / `twinGrantedAfter`),
 *   a host-ensured anonymous control of `G`, the schema document the round fetched (restriction premise, resolved by
 *   `prove-field-restriction-premises.ts`), the round's run-log quiesce window and the run's prior-run grant ledger.
 *   A confirmed grant holds `EXCLUSIVE_PROVE` through a post-restore re-probe of `G` (`holdQuietWindowUntilRestored`).
 * - `resource_scoped_rbac`: the wire-only asymmetric scoped order (`settleResourceScopedRbac`), fed the run's prior-run
 *   grant ledger and the live denial ledger minus every epoch-open principal; `not_applicable` falls through to the
 *   tenant-wide settlement.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { JsonPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { assertNever } from '../../run-status.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange, ensureAnonControl } from './prove-host-dispatch.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { sourceMassAssignPremise } from './prove-mass-assign-premise.ts'
import { writerAuthorityPrivilege } from './prove-persona-privilege.ts'
import { proveOriginQuiesceWindow, quiesceWindowReject } from './prove-prior-run-grants.ts'
import {
  holdQuietWindowUntilRestored,
  noteQuietWindowRace,
  principalEpochLedgerOf,
  priorRunGrantedPrincipals,
  roundQuiesceWindowOf,
} from './prove-quiet-window.ts'
import { settleProveIntraTenantRbac } from './prove-rbac-settlement.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { settleResourceScopedRbac } from './prove-resource-rbac-settlement.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import {
  settleSelfRoleGrant,
  type SelfGrantObservations,
  type SelfGrantQuiesceObservation,
} from './prove-self-grant-settlement.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import { replayProveWireBody } from './prove-wire-body.ts'

/** The C59 sub-oracles that settle inside the `intra_tenant_rbac` route family. */
type AuthzSubOracle = 'self_role_grant' | 'resource_scoped_rbac'
const SUB_ORACLES: Readonly<Record<AuthzSubOracle, true>> = {
  self_role_grant: true,
  resource_scoped_rbac: true,
}

const ANON = 'anonymous'
/** Registered lattice codes (reused: a host slot gap is never a refutation). */
const SLOT_GAP = 'missing_exchange'
const PREMISE_GAP = 'missing_role_restriction_premise'
type JsonValue = NonNullable<SelfGrantObservations['afterRead']>['expected']

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/** The sub-oracle the round names: the `--prove` alias first, then `--mode` (`null` = tenant-wide RBAC). */
function subOracleOf(input: ProofScriptInput): AuthzSubOracle | null {
  for (const raw of [input.oracle, input.mode]) {
    const k = norm(raw)
    if (Object.hasOwn(SUB_ORACLES, k)) return k as AuthzSubOracle
  }
  return null
}

/** `intra_tenant_rbac` route settlement: the named C59 sub-oracle first, else the tenant-wide RBAC kernel. */
export async function settleAuthzRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const sub = subOracleOf(input)
  switch (sub) {
    case 'self_role_grant':
      return settleSelfGrantRound(core, state, input)
    case 'resource_scoped_rbac':
      return (
        (await settleResourceScopedRound(core, state, input)) ??
        settleTenantWide(core, state, input)
      )
    case null:
      return settleTenantWide(core, state, input)
    default:
      return assertNever(sub, 'AuthzSubOracle')
  }
}

function settleTenantWide(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const deps = {
    kernel: core.kernel,
    personas: [...core.personaMap.values()],
    personaInfoOf: (p: string) => personaInfoOf(core, p),
    credentialFingerprintOf: (p: string) => credentialFingerprintOf(core, p),
    roleWitnesses: core.roleWitnesses,
    ensureAnonControl: (probe: RecordedProveExchange) => ensureAnonControl(core, state, probe),
    guardAnchors: core.guardAnchors,
    scriptGuardAnchor: state.bindings.guardAnchor ?? null,
    kernelSnapshots: core.kernelSnapshots,
    onCounter: (name: string, delta?: number) => core.onCounter?.(name, delta),
    originQuiesce: (window: readonly RecordedProveExchange[], mode: string) =>
      roundQuiesceWindowOf(core, state, window, mode, 'rbac'),
    hostOrder: (id: string) => roundHostOrder(state, id),
  }
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const marker = state.canaries.find(c => c.kind === 'mutationCanary')?.plaintext
  return settleProveIntraTenantRbac(deps, state.exchanges, input, pathTemplate, marker)
}

/**
 * The C59 kernels read credential identity off the request header plane (`credentialHeaderEntries`), but the round
 * records the script's headers: the transport injects the persona credential. Project the broker attestation onto
 * that plane: each broker-attested host-added header carries the hop's attested credential fingerprint (never a
 * secret; equal fingerprints = the same credential). An unattested hop stays credential-free (the kernels fail closed).
 */
function withAttestedCredential(ex: RecordedProveExchange): RecordedProveExchange {
  const names = ex.wireRequest?.hostAddedHeaders ?? []
  const fp = ex.credentialFingerprint
  const missing = names.filter(n => !Object.hasOwn(ex.requestHeaders, n))
  if (!fp || missing.length === 0) return ex
  const stamped = Object.fromEntries(missing.map(n => [n, `kovo-credential:${fp}`]))
  return { ...ex, requestHeaders: { ...ex.requestHeaders, ...stamped } }
}

/** The run's live denial witnesses on the probe's origin + tenant, minus every principal with an open grant epoch. */
function liveWitnessesOf(core: ProveHostCore, probe: RecordedProveExchange) {
  if (core.roleWitnesses.kind !== 'bound' || !probe.actorTenant) return []
  const open = new Set(priorRunGrantedPrincipals(core, probe.origin).map(norm))
  const all = core.roleWitnesses.witnesses({ origin: probe.origin, tenant: probe.actorTenant })
  const kept = all.filter(
    w => !open.has(norm(w.ownerExchange.persona)) && !open.has(norm(w.memberExchange.persona)),
  )
  if (kept.length < all.length)
    core.onCounter?.(
      'coding_prove.resource_rbac.epoch_open_witness_dropped',
      all.length - kept.length,
    )
  return kept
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
  if (!probe)
    return rejectedSettlement(
      inferPathTemplate(input, state.exchanges),
      SLOT_GAP,
      "resource_scoped_rbac: tag principal_a's request on the resource role:'probe'",
      'resource_scoped_rbac.probe_unbound',
    )
  await ensureAnonControl(core, state, probe)
  const out = settleResourceScopedRbac({
    exchanges: [
      ...exchanges,
      ...state.exchanges.slice(exchanges.length).map(withAttestedCredential),
    ],
    probe,
    privControl: tag('privilegedControl'),
    beforeRead: tag('beforeRead'),
    afterRead: tag('afterRead'),
    mutationMarker: state.canaries.find(c => c.kind === 'mutationCanary')?.plaintext,
    tenantGlobalWitnesses: liveWitnessesOf(core, probe),
    selfTokensOf: p => [personaInfoOf(core, p).id],
    quiesce: window => roundQuiesceWindowOf(core, state, window, 'write', 'rbac'),
    priorRunGrants: { kind: 'fed', principals: priorRunGrantedPrincipals(core, probe.origin) },
    hostOrder: id => roundHostOrder(state, id),
    onCounter: (name, delta) => core.onCounter?.(name, delta),
  })
  if (out.kind === 'settled') return out.result
  core.onCounter?.(`coding_prove.resource_rbac.not_applicable.${out.reason}`)
  return null
}

/** Kernel fact view of a round exchange (raw recorded wire, host persona / tenant / role stamps, host order). */
function toFact(state: RoundState, ex: RecordedProveExchange): RawFactExchangeInput {
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    actorPersona: ex.actorPersona === ANON ? null : ex.actorPersona,
    tenant: ex.actorPersona === ANON ? null : ex.actorTenant,
    role: ex.actorRole,
    status: ex.status,
    requestHeaders: ex.requestHeaders,
    attestedAuthHeaders: ex.wireRequest?.hostAddedHeaders ?? null,
    requestBody: ex.requestBody ?? null,
    requestJson: ex.requestJson,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
    responseJson: ex.responseJson,
    ...roundHostOrder(state, ex.exchangeId),
  }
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
  const w = proveOriginQuiesceWindow(core.evidence, state.exchanges, state.exchanges)
  if (w.kind === 'single_worker_transcript') return { kind: 'unattested', reason: w.reason }
  const reject = quiesceWindowReject(w, 'write')
  noteQuietWindowRace(core, state.session, reject)
  if (reject !== null) return { kind: 'unattested', reason: reject }
  const seqs = state.exchanges.map(e => e.seq)
  return { kind: 'transcript_complete', fromSeq: Math.min(...seqs), toSeq: Math.max(...seqs) }
}

/** Re-send a recorded exchange verbatim as its own persona (post-restore re-probe of `G`). */
const replayVerbatim = (core: ProveHostCore, state: RoundState, src: RecordedProveExchange) =>
  dispatchExchange(core, state, src.actorPersona, {
    method: src.method,
    url: src.rawRequestUrl,
    headers: src.rawRequestHeaders,
    body: src.rawRequestBody,
    ...replayProveWireBody(src),
  })

/** `self_role_grant`: shape the round's slots, settle through the untouched kernel, then hold restore custody. */
async function settleSelfGrantRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const reject = (code: string, stage: string, hint: string) =>
    rejectedSettlement(pathTemplate, code, `self_role_grant: ${hint}`, `self_role_grant.${stage}`)
  const slot = new Map<SelfGrantRole, RecordedProveExchange>()
  for (const role of SELF_GRANT_ROLES) {
    const ex = state.exchanges.find(e => e.roleTag === role)
    if (ex) slot.set(role, ex)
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
  const schema = sourceMassAssignPremise({
    core,
    exchanges: state.exchanges,
    probe,
    fieldPath,
    opId: '',
  })
  if (schema.kind === 'unresolved') return reject(PREMISE_GAP, 'premise_unbound', schema.gap)
  const twin = personaInfoOf(core, twinProbe.actorPersona)
  const writer = personaInfoOf(core, probe.actorPersona)
  const readPath = pathParam(state, 'restrictedReadPath')
  const readback = state.exchanges.find(e => e.roleTag === 'afterRead') ?? s('aliveAfter')
  const expected = at(probe.requestJson, fieldPath)
  const obs: SelfGrantObservations = {
    transcript: state.exchanges.map(ex => toFact(state, withAttestedCredential(ex))),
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
    premise: {
      kind: 'schema_positive_readonly_or_closed',
      target: { method: probe.method, path: probe.path, opId: null, fieldPath },
      schema: {
        kind: 'runtime_exchange',
        exchangeId: schema.evidence.exchangeId,
        url: `${schema.evidence.origin}${schema.evidence.path}`,
        text: schema.evidence.responseBody,
      },
      // `P'` is a host-custodied authenticated persona; its open grant epoch (if any) rides `priorRunGrantVeto`, which
      // the kernel applies to the twin too, and its strict pre-grant denial of `G` is re-judged by the kernel.
      twin: {
        principal: twinProbe.actorPersona,
        hostMintedFresh: twin.authenticated,
        deniedBeforeGId: s('twinDeniedBefore').exchangeId,
        mutationId: twinProbe.exchangeId,
        grantedAfterGId: s('twinGrantedAfter').exchangeId,
      },
      skeletonControl: s('twinControl').exchangeId,
    },
  }
  const settled = settleSelfRoleGrant(obs, {
    source: core.sourceRepo,
    denialLedger: principalEpochLedgerOf(core, probe.actorPersona),
    onCounter: c => core.onCounter?.(c),
  })
  if (settled.kind === 'rejected') {
    // Host legs emit registered lattice codes; every premise resolution reject is a premise gap.
    const code = settled.reason.startsWith('premise_') ? PREMISE_GAP : settled.reason
    return reject(code, settled.reason, settled.detail)
  }
  if (settled.confirmed !== true) {
    const code = machineCode('self_role_grant_rejected', settled.rejectedBy)
    return rejectedSettlement(pathTemplate, code, settled.reason, code)
  }
  // Restore custody: `EXCLUSIVE_PROVE` stays held until `G` re-denies both principals after the script's restores.
  holdQuietWindowUntilRestored(
    core,
    state,
    probe.origin,
    [deniedBefore, s('twinDeniedBefore')],
    src => replayVerbatim(core, state, src),
  )
  return confirmedSettlement(settled.confirmed, pathTemplate, settled.reason, {
    oracle: 'self_role_grant',
    principal: probe.actorPersona,
    gate: deniedBefore.path,
    premise: obs.premise.kind,
    exchangeIds: state.exchanges.map(e => e.exchangeId),
  })
}

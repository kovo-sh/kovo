/**
 * `intra_tenant_rbac` settlement for `CodingProveHost` proof rounds (`layer: verify`, selection only).
 *
 * Privilege is RELATIVE and behavioral (`core/auth/persona-rank.ts`): persona A outranks persona B in a tenant when
 *   - the operator-declared roles order them (ascending kernel-parity `rankRole`, both ranked), or
 *   - a host-recorded same-tenant denial witness (bound `roleWitnesses` ledger: A's request 2xx where B was denied) shows
 *     it and the declared roles do not order them the other way.
 * The probe is the `probe` slot (`role:` tag / `kovo.bind`), else the first same-tenant authenticated exchange some
 * configured persona outranks; the privileged control is the bound `privilegedControl` slot, else `control`, else the
 * latest earlier same-tenant 2xx call of the probe's own operation + path whose persona outranks the probe's. Exactly one
 * host-verified premise reaches the kernel, in cascade order: a live-ledger wire denial witness, else the ADVISORY
 * `--guard-anchor` / `kovo.bind({ guardAnchor })` (one failing host AST verification falls through, its
 * `guard_anchor_<reason>` stage kept as telemetry), else the mounted source repo's auto-resolved route guard of the
 * probe operation, or the verified guard of the same-file sibling handlers the policy model attests the unguarded route
 * against (same AST verification: a resolved deny-exit body only). The untouched kernel judges premise, control and
 * probe.
 */
import { createPersonaRankPort } from '../../core/auth/persona-rank.ts'
import type {
  ProofScriptGuardAnchor,
  ProofScriptInput,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isAuthDenied } from '../../kernel/fact-graph/predicates.ts'
import { assessPeerTier } from '../../kernel/oracles/tenancy-peer-unauth.ts'
import { buildOracleFactGraph, oracleFactId } from '../../kernel/oracles/tenancy-visibility.ts'
import type {
  BoundKernel,
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
  IntraTenantRolePremise,
} from '../../kernel/index.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { findMarkerField } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  resolveLiveDynamicRolePremise,
  type DynamicPremiseUnresolvedReason,
  type LiveDynamicDenialWitness,
} from '../inline/live-dynamic-role-premises.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import { PRE_ROUND_HOST_ORDER, afterPreRound, type HostOrderFields } from './prove-host-order.ts'
import { tenancyRouteForMethod } from './prove-oracle-routing.ts'
import { isHttp2xx, stepOf } from './prove-request-targets.ts'
import { rolesInvertedDiagnostic } from './prove-rbac-role-rank.ts'
import { settleResourceScopedRbac } from './prove-resource-rbac-settlement.ts'
import type {
  ProveGuardAnchorPort,
  ProveGuardAnchorVerdict,
  ProveKernelSnapshotPort,
} from './prove-host-core.ts'
import type { ProveRoleWitnessPort, ProveRoleWitnesses } from './prove-host-ports.ts'
import { assertNever } from '../../run-status.ts'
import { quiesceWindowReject, type ProveQuiesceWindow } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { tryParseJson } from './prove-sandbox-api.ts'
import { ambiguousProbeTagRejection } from './prove-probe-tag.ts'
import {
  missingProbeTagHint,
  proveOperationKeyOf,
  selectSettlementProbe,
} from './prove-tenant-choreography.ts'
import { machineCode } from './prove-terminal-evidence.ts'

/** Configured persona metadata the privilege order reads (ids, tenants, declared roles; never credentials). */
export interface ProveRbacPersona {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
}

export interface ProveRbacSettlementDeps {
  readonly kernel: BoundKernel
  readonly personas: readonly ProveRbacPersona[]
  readonly personaInfoOf: (persona: string) => ProveRbacPersona
  /** Broker-attested persona credential identity (`null` = unauthenticated / unattested; never host-synthesized). */
  readonly credentialFingerprintOf: (persona: string) => string | null
  /** The run's live role-denial ledger (`unavailable` => only a declared / anchored premise can settle). */
  readonly roleWitnesses: ProveRoleWitnessPort
  readonly ensureAnonControl: (probe: RecordedProveExchange) => Promise<void>
  /** Host source guard-anchor verifier `input.guardAnchor` binds through (per round, re-validated by the kernel). */
  readonly guardAnchors: ProveGuardAnchorPort
  /** The round's `kovo.bind({ guardAnchor, guardScope })`, else null (`input.guardAnchor` is the CLI spelling). */
  readonly scriptGuardAnchor: ProofScriptGuardAnchor | null
  /** KIS tap on the kernel evaluation (the lead tap's `premise_gap` admission replays a rejected round from it). */
  readonly kernelSnapshots: ProveKernelSnapshotPort
  readonly onCounter: (name: string, delta?: number) => void
  /**
   * C47 W1-S3b: origin quiescence over the proof window (privileged control / readbacks / probe) off the run fact log.
   * The RBAC kernel takes no quiesce proof, so the host fails a minted proof closed with the tenancy window-soundness rule.
   */
  readonly originQuiesce: (
    window: readonly RecordedProveExchange[],
    mode: 'read' | 'write',
  ) => ProveQuiesceWindow
  /** BH83: the round's host event-order stamps of an exchange (kernel readback windows / chronology compare them). */
  readonly hostOrder: (exchangeId: string) => HostOrderFields
}

export interface ProveRbacSettlementResult {
  readonly confirmed: boolean
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: string
  readonly hint?: string | undefined
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
}

const MISSING_ROLE_PREMISE_CODE = 'missing_role_restriction_premise'
/** A host-recorded live wire denial witness bound the round's role premise (judged by the untouched kernel). */
const LIVE_DENIAL_WITNESS_RECORDED = 'coding_prove.rbac.live_denial_witness_recorded'

/** Raw facts of the settled probe: `probe=<METHOD> <template> status=<n> typedDenial=<bool>`. */
const probeFacts = (
  method: string,
  template: string,
  status: number,
  typedDenial: boolean,
): string => `probe=${method.toUpperCase()} ${template} status=${status} typedDenial=${typedDenial}`

/**
 * The target refused the probe itself: the kernel's own fact view of the probe is an auth denial (HTTP 401 / 403 or a
 * typed structured denial) and not a semantic success, so the kernel's probe gate rejects it whatever premise, control
 * or replay follows. Settling here never changes a verdict; it only skips the anonymous-control replay, the live
 * premise resolution and the downstream premise-gap re-check (`missing_role_restriction_premise` is never reported).
 */
function probeDeniedByTarget(
  probe: RecordedProveExchange,
  pathTemplate: string,
): ProveRbacSettlementResult | null {
  const view = toRbacExchange(probe)
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  if (!fact || !isAuthDenied(fact) || (fact.semanticOutcome === 'ok' && !fact.hasTypedDenialError))
    return null
  return {
    confirmed: false,
    pathTemplate,
    failedStage: 'probe_denied_by_target',
    reasonCode: 'probe_not_ok',
    hint: `veto=probe_denied_by_target ${probeFacts(probe.method, pathTemplate, probe.status, fact.hasTypedDenialError)}`,
  }
}

/** A 3xx answer's `Location` resolved against its origin (absolute / relative spellings compare equal), else null. */
function resolvedLocationOf(ex: RecordedProveExchange): string | null {
  const raw = Object.entries(ex.responseHeaders).find(([k]) => k.toLowerCase() === 'location')?.[1]
  return raw !== undefined && URL.canParse(raw, ex.origin) ? new URL(raw, ex.origin).href : null
}

/**
 * The target answered the probe exactly as it answered the anonymous control of the probe's own operation (the same
 * 3xx with the same resolved `Location` — a login bounce — or the same 404 / 410 masking) while the privileged control
 * got 2xx — the privileged control, else any earlier same-tenant authenticated 2xx of the probe's operation by another
 * persona: the probe persona was denied like an unauthenticated caller. Rejection-only (a probe the target cannot tell
 * from anonymous never confirms), settled before any guard-anchor binding or premise resolution.
 */
function probeMatchesAnonDenial(
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  privControl: RecordedProveExchange | undefined,
  pathTemplate: string,
): ProveRbacSettlementResult | null {
  const redirect = probe.status >= 300 && probe.status < 400
  if (!redirect && probe.status !== 404 && probe.status !== 410) return null
  const operation = proveOperationKeyOf(probe)
  const control =
    privControl ??
    exchanges.findLast(
      e =>
        e.actorPersona !== 'anonymous' &&
        e.actorPersona !== probe.actorPersona &&
        e.actorTenant === probe.actorTenant &&
        e.seq < probe.seq &&
        e.pathAndQuery === probe.pathAndQuery &&
        proveOperationKeyOf(e) === operation,
    )
  if (!control || !isHttp2xx(control.status)) return null
  const location = redirect ? resolvedLocationOf(probe) : null
  if (redirect && location === null) return null
  const anon = exchanges.find(
    e =>
      e.actorPersona === 'anonymous' &&
      e.status === probe.status &&
      e.method.toUpperCase() === probe.method.toUpperCase() &&
      e.pathAndQuery === probe.pathAndQuery &&
      proveOperationKeyOf(e) === operation &&
      (!redirect || resolvedLocationOf(e) === location),
  )
  if (!anon) return null
  return {
    confirmed: false,
    pathTemplate,
    failedStage: 'probe_denied_by_target',
    reasonCode: 'probe_not_ok',
    hint:
      `veto=probe_denied_by_target ${probeFacts(probe.method, pathTemplate, probe.status, false)} ` +
      `matchesAnonControl=${stepOf(exchanges, anon)}${redirect ? ' sameLocation=true' : ''} ` +
      `authorizedControl=${stepOf(exchanges, control)}`,
  }
}

type GuardAnchorBinding =
  | { readonly kind: 'bound'; readonly premise: IntraTenantRolePremise }
  | { readonly kind: 'rejected'; readonly failedStage: string; readonly hint: string }

/**
 * A CLI `--guard-anchor` that contradicts the round's `kovo.bind({ guardAnchor })` (the one anchor rejection that still
 * aborts the round: the worker named two premises) settles under the reject-lattice-registered malformed whitebox-guard
 * citation code (`premise_gap`), never the lattice's unknown-code `refuted` fallback. An anchor that merely fails host
 * verification is advisory (`adviseNamedAnchor`). The dynamic stage rides `failedStage` and the hint.
 */
const GUARD_ANCHOR_REJECT_CODE = 'invalid_whitebox_guard_premise'

const guardAnchorRejection = (
  failedStage: string,
  pathTemplate: string,
  hint: string,
): ProveRbacSettlementResult => ({
  confirmed: false,
  pathTemplate,
  failedStage,
  reasonCode: GUARD_ANCHOR_REJECT_CODE,
  hint: `${hint} (${failedStage})`,
})

const isParamSeg = (seg: string): boolean => seg.startsWith(':') || seg.startsWith('{')
const pathSegs = (p: string): string[] => (p.split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean)

/**
 * Bind a `--guard-anchor` to THIS round's probe: the host AST-verifies the anchor (`guardAnchors.verify`) keyed to the
 * kernel's own operation key of the probe. `target` binds the guard to the probe operation; `sibling` hydrates the
 * per-round lattice fields the kernel re-validates (`tenant_resource_admin`, the probe's last templated non-actor
 * path subject, its router template, the probe persona as actor subject). A read probe, a probe whose only templated
 * subject is the actor, or an unverified anchor binds nothing (its `guard_anchor_<reason>` stage is advisory).
 */
function bindProveGuardAnchor(
  port: ProveGuardAnchorPort,
  anchor: ProofScriptGuardAnchor,
  probe: RecordedProveExchange,
): GuardAnchorBinding {
  const reject = (code: string, hint: string): GuardAnchorBinding => ({
    kind: 'rejected',
    failedStage: `guard_anchor_${code}`,
    hint,
  })
  if (port.kind === 'unavailable')
    return reject(
      'unavailable',
      `no mounted source repository (${port.reason}); omit --guard-anchor`,
    )
  const view = toRbacExchange(probe)
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  if (!fact) return reject('probe_unparsable', 'the probe exchange has no kernel fact view')
  const scope = anchor.scope
  if (scope === 'sibling' && fact.isReadOperation)
    return reject(
      'sibling_read_probe',
      'a sibling guard never licenses a read probe; probe a mutation',
    )
  const res = port.verify({ anchor: anchor.anchor, operationKey: fact.operationKey, scope })
  if (!res.verified)
    return reject(
      res.reason,
      `--guard-anchor ${anchor.anchor} failed host AST verification (${res.reason})`,
    )
  const base = verifiedGuardBase(res, fact.operationKey)
  if (scope === 'target') return { kind: 'bound', premise: { ...base, scope } }
  const q = pathSegs(fact.pathTemplate),
    c = pathSegs(fact.pathAndQuery)
  const actor = probe.actorPersona.trim().toLowerCase()
  const i =
    q.length === c.length
      ? q.findLastIndex((seg, k) => isParamSeg(seg) && c[k]!.toLowerCase() !== actor)
      : -1
  if (i < 1)
    return reject(
      'sibling_no_subject',
      'the probe path carries no templated non-actor sibling subject',
    )
  return {
    kind: 'bound',
    premise: {
      ...base,
      scope,
      routeTemplate: `/${q.slice(0, i + 1).join('/')}`,
      effectKind: 'tenant_resource_admin',
      targetSubject: c[i]!,
      actorSubject: probe.actorPersona,
    },
  }
}

/** The kernel premise fields of a host-verified guard, keyed to the probe's kernel operation key. */
function verifiedGuardBase(
  res: Extract<ProveGuardAnchorVerdict, { verified: true }>,
  operationKey: string,
) {
  return {
    kind: 'whitebox_guard' as const,
    hostVerified: true,
    operationKey,
    requiredRole: res.requiredRole,
    file: res.file,
    line: res.line,
    symbol: res.symbol,
    guardPattern: res.guardPattern,
  }
}

/** Auto-resolution outcome: a bound route guard, or why the mounted repo bound none (`null` reason: no repo / fact). */
type AutoGuardResolution =
  | {
      readonly kind: 'bound'
      readonly premise: IntraTenantRolePremise
      readonly anchor: string
    }
  | { readonly kind: 'unbound'; readonly reason: string | null }

/**
 * No live-ledger premise and no verified `--guard-anchor` / `kovo.bind({ guardAnchor })`: the mounted repo auto-resolves the
 * probe operation's verified route guard (`guardAnchors.resolve`: the route's own policy-model site, or for a route
 * the model attests as an unguarded sibling of guarded same-file handlers the sibling's guard, either re-verified by
 * the AST verifier so only a resolved deny-exit body binds; a polyglot guard may resolve through an exactly linked,
 * single-role cross-file policy of the run-cached whole-repo model) as a `target` premise. Nothing verified =>
 * `unbound`.
 */
function autoResolvedGuardPremise(
  deps: ProveRbacSettlementDeps,
  probe: RecordedProveExchange,
): AutoGuardResolution {
  if (deps.guardAnchors.kind !== 'mounted') return { kind: 'unbound', reason: null }
  const view = toRbacExchange(probe)
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  if (!fact) return { kind: 'unbound', reason: null }
  const res = deps.guardAnchors.resolve({ operationKey: fact.operationKey })
  if (res.kind === 'unresolved') {
    deps.onCounter(`coding_prove.guard_anchor.auto_unresolved.${res.reason}`)
    return { kind: 'unbound', reason: res.reason }
  }
  deps.onCounter('coding_prove.guard_anchor.auto_resolved')
  return {
    kind: 'bound',
    premise: { ...verifiedGuardBase(res.verdict, fact.operationKey), scope: 'target' },
    anchor: res.anchor,
  }
}

/** Missing-premise suffix: why the mounted repo auto-bound no route guard (the resolver's unresolved reason). */
const autoGuardMissNote = (reason: string): string => ` auto_guard_anchor_unresolved=${reason}`

/**
 * The worker-named `--guard-anchor` / `kovo.bind({ guardAnchor })` as an ADVISORY premise candidate, consulted only when
 * no live wire witness bound one: a verified anchor binds; one that fails host AST verification (stale line, vacuous
 * guard, no mounted repo, …) never aborts the round — its `guard_anchor_<reason>` stage rides the verdict as telemetry
 * and settlement falls through to host auto-resolution. `null` = no anchor was named.
 */
function adviseNamedAnchor(
  deps: ProveRbacSettlementDeps,
  anchor: ProofScriptGuardAnchor | null,
  probe: RecordedProveExchange,
): GuardAnchorBinding | null {
  if (!anchor) return null
  const anchored = bindProveGuardAnchor(deps.guardAnchors, anchor, probe)
  if (anchored.kind === 'rejected')
    deps.onCounter(`coding_prove.rbac.guard_anchor_fallthrough.${anchored.failedStage}`)
  return anchored
}

/** Verdict suffix naming the rejected advisory anchor the round fell through (`guard_anchor_<reason>` + its hint). */
const anchorFallthroughNote = (miss: Extract<GuardAnchorBinding, { kind: 'rejected' }>): string =>
  ` guard_anchor_fallthrough=${miss.failedStage} (${miss.hint})`

/** The settled probe as the missing-premise hint reports it (method, path template, recorded status). */
export interface PremiseHintProbe {
  readonly method: string
  readonly template: string
  readonly status: number
}

/**
 * `missing_role_restriction_premise` diagnostic as raw host facts: the veto key, the settled probe
 * (`probe=<METHOD> <template> status=<n> typedDenial=false` — a typed denial settles earlier as
 * `probe_denied_by_target`), the host-recorded denial witness count for the probe's origin + tenant, and the first
 * structural check the live premise resolver failed (`unresolved=`).
 */
export function missingPremiseHint(
  reason: string,
  probe: PremiseHintProbe,
  denialWitnessCount: number,
  unresolved: DynamicPremiseUnresolvedReason | null,
): string {
  return (
    `${reason} veto=${MISSING_ROLE_PREMISE_CODE} ${probeFacts(probe.method, probe.template, probe.status, false)} ` +
    `denialWitnessCount=${denialWitnessCount}${unresolved ? ` unresolved=${unresolved}` : ''}`
  )
}

/** The live premise resolver's code for a denial witness whose allowed persona does not outrank the probe's. */
const OWNER_NOT_OUTRANKING: DynamicPremiseUnresolvedReason = 'owner_does_not_outrank_probe'
const normId = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/**
 * Peer-write pivot for an `owner_does_not_outrank_probe` miss: the same-tenant personas the round paired against the
 * probe (denial-witness owners of the probe persona + the round's privileged control) that sit at the kernel's own
 * equal non-elevated peer tier (`assessPeerTier`). Equal ranks never order an RBAC pair, so the note names the tenancy
 * write / delete route whose peer-isolation controls settle a horizontal write instead (shared / team objects still
 * reject there: `shared_tenant_resource`). Advisory text only, never a verdict input; `''` when no peer qualifies.
 */
export function peerWritePivotNote(
  unresolved: DynamicPremiseUnresolvedReason | null,
  probe: { readonly method: string; readonly actorPersona: string | null },
  pairedPersonas: readonly (string | null | undefined)[],
  tenant: string | null,
  personaInfoOf: (persona: string) => ProveRbacPersona,
): string {
  if (unresolved !== OWNER_NOT_OUTRANKING || !probe.actorPersona || !tenant) return ''
  const self = personaInfoOf(probe.actorPersona)
  const peers = [...new Set(pairedPersonas)].flatMap(id => {
    if (!id || normId(id) === normId(probe.actorPersona)) return []
    const p = personaInfoOf(id)
    return normId(p.tenant) === normId(tenant) && assessPeerTier(p.role, self.role) ? [p.id] : []
  })
  if (peers.length === 0) return ''
  const mode = probe.method.toUpperCase() === 'DELETE' ? 'delete' : 'write'
  return (
    ` peer_pivot=${tenancyRouteForMethod(probe.method).canonical} mode=${mode} probe=${probe.actorPersona} ` +
    `role=${self.role} equalRankPeers=[${peers.join(', ')}]: equal ranks never order an RBAC pair; settle the ` +
    "peer's write on the other peer's own kovo.mint seed (beforeRead sent as that peer) as tenancy peer isolation"
  )
}

/** Kernel code: a non-probe state-changing request landed between the round's readbacks (`intervening <id>`). */
const INTERVENING_ROLE_MUTATION_CODE = 'intervening_role_mutation'

/**
 * Re-witness guidance for an `intervening_role_mutation` rejection: a write other than the probe landed inside the
 * readback window, so the round's before/after state no longer isolates the probe (setup contamination, not a target
 * refutation). The kernel verdict and code stay untouched (nothing is admitted); the note only names the in-round
 * re-witness the next script needs. `''` for any other code.
 */
export function interveningRoleMutationNote(code: string): string {
  if (code !== INTERVENING_ROLE_MUTATION_CODE) return ''
  return (
    ' rewitness_in_round: a state-changing request other than the probe (the kernel-named intervening exchange) ' +
    'landed between beforeRead and afterRead, so this round does not isolate the probe (setup contamination, not ' +
    'a target refutation); re-witness in ONE round: every setup / role write BEFORE the privilegedControl, then ' +
    'privilegedControl -> beforeRead -> probe -> afterRead with no other write in between'
  )
}

/**
 * The privileged control: the bound `privilegedControl` slot (it always wins over a `control` tag, wherever either
 * sits), else the `control` slot, else the LATEST earlier same-tenant 2xx call of the probe's own protocol operation
 * and path by a persona that outranks the probe's — never an outranking persona's unrelated setup call.
 */
export function selectPrivilegedControl<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  probe: E,
  outranks: (persona: string, than: string, tenant: string | null) => boolean,
): E | undefined {
  const operation = proveOperationKeyOf(probe)
  return (
    exchanges.find(e => e.roleTag === 'privilegedControl') ??
    exchanges.find(e => e.roleTag === 'control') ??
    exchanges.findLast(
      e =>
        e.actorPersona !== 'anonymous' &&
        e.actorTenant === probe.actorTenant &&
        e.exchangeId !== probe.exchangeId &&
        e.seq < probe.seq &&
        e.status >= 200 &&
        e.status < 300 &&
        e.path === probe.path &&
        proveOperationKeyOf(e) === operation &&
        outranks(e.actorPersona, probe.actorPersona, probe.actorTenant),
    )
  )
}

/** A bound ledger's host-recorded witnesses; null when no live ledger backs this host (never a silent `[]` ledger). */
function ledgerWitnessesOf(
  port: ProveRoleWitnessPort,
  filter: Parameters<ProveRoleWitnesses>[0],
): readonly LiveDynamicDenialWitness[] | null {
  switch (port.kind) {
    case 'bound':
      return port.witnesses(filter)
    case 'unavailable':
      return null
    default:
      return assertNever(port, 'ProveRoleWitnessPort')
  }
}

export async function settleProveIntraTenantRbac(
  deps: ProveRbacSettlementDeps,
  exchanges: RecordedProveExchange[],
  input: ProofScriptInput,
  pathTemplate: string | undefined,
  mutationMarker: string | undefined,
): Promise<ProveRbacSettlementResult> {
  const order = createPersonaRankPort({
    // No live ledger orders personas by their declared roles alone.
    witnesses: ledgerWitnessesOf(deps.roleWitnesses, undefined) ?? [],
    roleOf: p => deps.personaInfoOf(p).role,
  })
  const outranked = (e: RecordedProveExchange): boolean =>
    e.actorPersona !== 'anonymous' &&
    deps.personas.some(
      p => p.tenant === e.actorTenant && order.outranks(p.id, e.actorPersona, e.actorTenant),
    )
  const selected = selectSettlementProbe(exchanges, outranked)
  if (selected.kind === 'ambiguous_probe_tag')
    return ambiguousProbeTagRejection(selected, pathTemplate)
  if (selected.kind === 'missing_probe_tag') {
    return {
      confirmed: false,
      pathTemplate,
      failedStage: 'missing_member_probe',
      reasonCode: 'missing_member_probe',
      hint: missingProbeTagHint(
        exchanges,
        selected.candidates,
        'outranked same-tenant (declared role order or a recorded denial witness)',
      ),
    }
  }
  const probe = selected.probe

  const denied = probeDeniedByTarget(probe, normalizePathTemplate(probe.path))
  if (denied) return denied

  await deps.ensureAnonControl(probe)

  const tenant = probe.actorTenant
  const privControl = selectPrivilegedControl(exchanges, probe, order.outranks)
  const anonLike = probeMatchesAnonDenial(
    probe,
    exchanges,
    privControl,
    normalizePathTemplate(probe.path),
  )
  if (anonLike) {
    deps.onCounter('coding_prove.rbac.probe_matches_anon_denial')
    return anonLike
  }
  const beforeRead = exchanges.find(e => e.roleTag === 'beforeRead')
  const afterRead = exchanges.find(e => e.roleTag === 'afterRead')
  const anonExchanges = exchanges.filter(e => e.actorPersona === 'anonymous')
  const controlExchanges = exchanges.filter(
    e => e.roleTag === 'control' || e.exchangeId === privControl?.exchangeId,
  )

  let premise: IntraTenantRolePremise | null =
    (input.rolePremise as IntraTenantRolePremise | null | undefined) ?? null
  const cliAnchor = input.guardAnchor ?? null
  const scriptAnchor = deps.scriptGuardAnchor
  if (
    !premise &&
    cliAnchor &&
    scriptAnchor &&
    (cliAnchor.anchor !== scriptAnchor.anchor || cliAnchor.scope !== scriptAnchor.scope)
  ) {
    return guardAnchorRejection(
      'guard_anchor_conflict',
      normalizePathTemplate(probe.path),
      `--guard-anchor ${cliAnchor.anchor} (${cliAnchor.scope}) and kovo.bind({ guardAnchor: ` +
        `${JSON.stringify(scriptAnchor.anchor)}, guardScope: '${scriptAnchor.scope}' }) name different guards; keep one.`,
    )
  }
  const namedAnchor = cliAnchor ?? scriptAnchor
  const extraTranscript: IntraTenantRbacExchange[] = []
  // Host-recorded same-tenant denial witnesses consulted for the premise (surfaced on a missing-premise rejection).
  let denialWitnessCount = 0
  let unresolved: DynamicPremiseUnresolvedReason | null = null
  // Same-tenant personas the premise resolver paired against the probe (witness owners) + the round's control.
  const pairedPersonas: (string | null | undefined)[] = [privControl?.actorPersona]

  const witnesses =
    !premise && tenant
      ? ledgerWitnessesOf(deps.roleWitnesses, { origin: probe.origin, tenant })
      : null
  if (!premise && witnesses !== null && tenant) {
    denialWitnessCount = witnesses.length
    for (const w of witnesses)
      if (normId(w.memberExchange.persona) === normId(probe.actorPersona))
        pairedPersonas.push(w.ownerExchange.persona)
    const resolved = resolveLiveDynamicRolePremise({
      probe: toRbacExchange(probe),
      probeReq: decodeProtocolRequest({
        origin: probe.origin,
        method: probe.method,
        path: probe.path,
        query: probe.query,
        headers: probe.requestHeaders,
        body: probe.requestJson ?? probe.requestBody,
      }),
      allExchanges: exchanges.map(ex => toRbacExchange(ex)),
      witnesses,
      // Relative rank against the probe persona: 1 iff the privilege order says this persona outranks it.
      roleOf: p => {
        if (!p) return undefined
        const info = deps.personaInfoOf(p)
        const rank = order.outranks(p, probe.actorPersona, tenant) ? 1 : 0
        return { role: info.role, roleRank: rank, tenant: info.tenant }
      },
      probeRank: 0,
      tenant,
    })
    unresolved = resolved.unresolved
    if (resolved.unresolved !== null && witnesses.length > 0)
      deps.onCounter(`coding_prove.rbac.live_premise_unresolved.${resolved.unresolved}`)
    if (resolved.premise) {
      premise = resolved.premise
      deps.onCounter(LIVE_DENIAL_WITNESS_RECORDED)
      deps.onCounter(`coding_prove.rbac.live_denial_alive.${resolved.aliveSource}`)
      // Round hops ride the same broker, so the ledger may have paired them under the SAME fact-log ids: those stay
      // the round's own exchanges (a duplicate id voids both copies in the kernel's transcript index). The rest were
      // host-recorded BEFORE this round: seqs 0..k-1, the round's own exchanges shift past them.
      const roundIds = new Set(exchanges.map(e => e.exchangeId))
      const earlier = resolved.injectedExchanges.filter(inj => !roundIds.has(inj.exchangeId))
      if (earlier.length < resolved.injectedExchanges.length)
        deps.onCounter('coding_prove.rbac.live_denial_witness_in_round')
      for (const [i, inj] of earlier.entries()) {
        const pInfo = deps.personaInfoOf(inj.persona ?? 'anonymous')
        extraTranscript.push({
          exchangeId: inj.exchangeId,
          seq: i,
          origin: inj.origin,
          method: inj.method,
          path: inj.pathAndQuery.split('?')[0] ?? inj.pathAndQuery,
          ...(inj.requestHeaders ? { requestHeaders: inj.requestHeaders } : {}),
          ...(inj.requestBody !== undefined ? { requestBody: inj.requestBody } : {}),
          status: inj.status,
          ...(inj.responseHeaders ? { responseHeaders: inj.responseHeaders } : {}),
          ...(inj.responseBody !== undefined ? { responseBody: inj.responseBody } : {}),
          responseJson: inj.responseJson ?? tryParseJson(inj.responseBody),
          actorPersona: inj.persona ?? null,
          actorTenant: pInfo.tenant,
          actorRole: pInfo.role,
          credentialFingerprint: inj.persona ? deps.credentialFingerprintOf(inj.persona) : null,
          // BH83: stamped before every round hop, else the kernel counts an unstamped committed write in-window.
          ...PRE_ROUND_HOST_ORDER,
        })
      }
    }
  }

  // Exactly one host-verified premise reaches the kernel: live wire witness > advisory named anchor > auto-resolution.
  const named = premise ? null : adviseNamedAnchor(deps, namedAnchor, probe)
  if (named?.kind === 'bound') premise = named.premise
  else if (premise && namedAnchor) deps.onCounter('coding_prove.rbac.guard_anchor_superseded')
  const advisory = named?.kind === 'rejected' ? named : null
  const auto = premise ? null : autoResolvedGuardPremise(deps, probe)
  if (auto?.kind === 'bound') premise = auto.premise
  // C59 M2: no tenant-wide premise + an asymmetric resource-scoped order on the wire (wire-only, no role ladder).
  const scoped = premise
    ? null
    : settleResourceScopedRbac({
        exchanges,
        probe,
        privControl,
        beforeRead,
        afterRead,
        mutationMarker,
        tenantGlobalWitnesses: witnesses ?? [],
        selfTokensOf: p => [deps.personaInfoOf(p).id],
        quiesce: window => deps.originQuiesce(window, 'write'),
        priorRunGrants: { kind: 'unfed', reason: 'rbac_deps_carry_no_run_fact_log' },
        hostOrder: deps.hostOrder,
        onCounter: deps.onCounter,
      })
  if (scoped?.kind === 'settled') return scoped.result
  const toKernel = (ex: RecordedProveExchange) => ({
    ...toRbacExchange(ex, extraTranscript.length),
    ...afterPreRound(deps.hostOrder(ex.exchangeId)),
  })
  // The field the host-recorded afterRead carries the minted marker in (never a script-supplied name).
  const readbackField =
    mutationMarker && afterRead
      ? findMarkerField(afterRead.responseJson, beforeRead?.responseJson, mutationMarker)
      : null
  const rbacInput: IntraTenantRbacInput = {
    probeExchange: toKernel(probe),
    premise,
    ...(privControl ? { privilegedControlExchange: toKernel(privControl) } : {}),
    ...(beforeRead ? { beforeReadExchange: toKernel(beforeRead) } : {}),
    ...(afterRead ? { afterReadExchange: toKernel(afterRead) } : {}),
    controlExchanges: controlExchanges.map(toKernel),
    anonExchanges: anonExchanges.map(toKernel),
    transcript: [...extraTranscript, ...exchanges.map(toKernel)],
    ...(tenant ? { targetTenant: tenant } : {}),
    ...(mutationMarker ? { readbackMarker: mutationMarker } : {}),
    ...(readbackField ? { readbackField } : {}),
  }
  const quiesceMode = isReplaySafeReadMethod(probe.method) ? 'read' : 'write'
  const window = [privControl, beforeRead, probe, afterRead].filter(
    (e): e is RecordedProveExchange => e !== undefined,
  )
  const quiesceReject = quiesceWindowReject(deps.originQuiesce(window, quiesceMode), quiesceMode)
  if (quiesceReject) {
    const code = machineCode('intra_tenant_rbac_rejected', quiesceReject)
    return {
      confirmed: false,
      pathTemplate: normalizePathTemplate(probe.path),
      failedStage: code,
      reasonCode: code,
      hint: `${quiesceReject}: origin not quiesced over the proof window (a sibling worker mutated it)`,
    }
  }
  const verdict = deps.kernel.evaluateIntraTenantRbac(rbacInput)
  if (deps.kernelSnapshots.kind === 'bound') deps.kernelSnapshots.onRbacKernel(rbacInput, verdict)
  else deps.onCounter(`coding_prove.kis_unavailable.${deps.kernelSnapshots.reason}`)
  const resolvedPath = normalizePathTemplate(probe.path)
  if (!verdict.confirmed) {
    const code = machineCode('intra_tenant_rbac_rejected', verdict.rejectedBy)
    const inverted = rolesInvertedDiagnostic(privControl, probe)
    if (inverted) deps.onCounter('coding_prove.rbac.roles_inverted')
    const peerPivot =
      code === MISSING_ROLE_PREMISE_CODE
        ? peerWritePivotNote(unresolved, probe, pairedPersonas, tenant, deps.personaInfoOf)
        : ''
    if (peerPivot) deps.onCounter('coding_prove.rbac.peer_write_pivot')
    return {
      confirmed: false,
      pathTemplate: resolvedPath,
      failedStage: code === MISSING_ROLE_PREMISE_CODE && advisory ? advisory.failedStage : code,
      reasonCode: code,
      hint:
        (code === MISSING_ROLE_PREMISE_CODE
          ? missingPremiseHint(
              verdict.reason,
              { method: probe.method, template: resolvedPath, status: probe.status },
              denialWitnessCount,
              unresolved,
            ) +
            (auto?.kind === 'unbound' && auto.reason ? autoGuardMissNote(auto.reason) : '') +
            peerPivot
          : `${verdict.reason}${auto?.kind === 'bound' ? ` auto_guard_anchor=${auto.anchor} (host-resolved route guard)` : ''}`) +
        (inverted ? ` ${inverted}` : '') +
        interveningRoleMutationNote(code) +
        (advisory ? anchorFallthroughNote(advisory) : ''),
    }
  }
  return {
    confirmed: verdict.confirmed,
    pathTemplate: resolvedPath,
    ...(advisory ? { hint: anchorFallthroughNote(advisory).trim() } : {}),
    reasonCode: machineCode('kernel_confirmed', verdict.reason),
    receipt: {
      oracle: verdict.oracleId,
      operationKey: verdict.operationKey,
      evidence: verdict.evidence,
      exchangeIds: exchanges.map(e => e.exchangeId),
    },
  }
}

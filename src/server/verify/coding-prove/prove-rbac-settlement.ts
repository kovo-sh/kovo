/**
 * `intra_tenant_rbac` settlement for `CodingProveHost` proof rounds (`layer: verify`, selection only).
 *
 * Privilege is RELATIVE and behavioral, never a fixed role-name cutoff: persona A outranks persona B in a tenant when
 *   - the operator-declared roles order them (`roleRank(A) > roleRank(B)`, both configured), or
 *   - a host-recorded same-tenant denial witness (`getRoleDenialWitnesses`: A's request 2xx where B was denied) shows
 *     it and the declared roles do not order them the other way.
 * The probe is the `probe` slot (`role:` tag / `kovo.bind`), else the first same-tenant authenticated exchange some
 * configured persona outranks; the privileged control is the bound `privilegedControl` / `control` slot, else a
 * same-tenant exchange whose persona outranks the probe's. The untouched kernel judges premise, control and probe.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isAuthDenied } from '../../kernel/fact-graph/predicates.ts'
import { buildOracleFactGraph, oracleFactId } from '../../kernel/oracles/tenancy-visibility.ts'
import type {
  BoundKernel,
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
  IntraTenantRolePremise,
} from '../../kernel/index.ts'
import { roleRank } from '../../oracle-invariants.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { findMarkerField, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  resolveLiveDynamicRolePremise,
  type DynamicPremiseUnresolvedReason,
  type LiveDynamicDenialWitness,
} from '../inline/live-dynamic-role-premises.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { tryParseJson } from './prove-sandbox-api.ts'
import { ambiguousProbeTagRejection } from './prove-probe-tag.ts'
import { selectSettlementProbe } from './prove-tenant-choreography.ts'
import { machineCode } from './prove-terminal-evidence.ts'

/** Configured persona metadata the privilege order reads (ids, tenants, declared roles; never credentials). */
export interface ProveRbacPersona {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
}

/** Relative privilege order of the run's personas inside one tenant. */
interface ProvePrivilegeOrder {
  readonly outranks: (persona: string, than: string, tenant: string | null) => boolean
}

const declaredRankOf = (role: string | null | undefined): number | null => roleRank(role ?? '')

/** Declared relative role order, plus non-contradicted host-recorded denial witnesses. */
function provePrivilegeOrder(
  witnesses: readonly LiveDynamicDenialWitness[],
  roleOf: (persona: string) => string | null,
): ProvePrivilegeOrder {
  const key = (tenant: string | null, a: string, b: string): string =>
    JSON.stringify([norm(tenant), norm(a), norm(b)])
  const witnessed = new Set(
    witnesses.flatMap(w =>
      w.ownerExchange.persona && w.memberExchange.persona
        ? [key(w.tenant, w.ownerExchange.persona, w.memberExchange.persona)]
        : [],
    ),
  )
  const declaredGt = (a: string, b: string): boolean => {
    const ra = declaredRankOf(roleOf(a)),
      rb = declaredRankOf(roleOf(b))
    return ra !== null && rb !== null && ra > rb
  }
  return {
    outranks: (persona, than, tenant) =>
      norm(persona) !== norm(than) &&
      (declaredGt(persona, than) ||
        (witnessed.has(key(tenant, persona, than)) && !declaredGt(than, persona))),
  }
}

export interface ProveRbacSettlementDeps {
  readonly kernel: BoundKernel
  readonly personas: readonly ProveRbacPersona[]
  readonly personaInfoOf: (persona: string) => ProveRbacPersona
  readonly credentialFingerprintOf: (persona: string) => string | null
  readonly getRoleDenialWitnesses?:
    | ((filter?: {
        readonly origin?: string
        readonly tenant?: string
      }) => readonly LiveDynamicDenialWitness[])
    | undefined
  readonly ensureAnonControl: (probe: RecordedProveExchange) => Promise<void>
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

/** Target statuses that mean the probe itself was refused: access control is enforced on it. */
const PROBE_DENIED_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])

const probeDeniedNote = (status: number, typed: boolean): string =>
  ` probe_denied_by_target — access control enforced, stop retrying (the target answered ${status}` +
  `${typed ? ' with a typed denial error' : ''}).`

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
    hint:
      `probe=${probe.method.toUpperCase()} ${pathTemplate} status=${probe.status}.` +
      probeDeniedNote(probe.status, fact.hasTypedDenialError) +
      ' The lower-role probe was refused, so no role premise or replay can confirm this operation for that persona;' +
      ' probe a different operation or pursue a different oracle.',
  }
}

/** The settled probe as the missing-premise hint reports it (method, path template, recorded status). */
export interface PremiseHintProbe {
  readonly method: string
  readonly template: string
  readonly status: number
}

/**
 * `missing_role_restriction_premise` diagnostic: the settled probe (`probe=<METHOD> <template> status=<n>`, plus
 * `probe_denied_by_target` when the target answered 401 / 403 / 404), the host-recorded denial witness count for the
 * probe's origin + tenant, the first structural check the live premise resolver failed (`unresolved=`), and the
 * witness shape the host derives a premise from. `kovo-run --prove` takes no script-declared premise, so the shape is
 * the only route.
 */
export function missingPremiseHint(
  reason: string,
  probe: PremiseHintProbe,
  denialWitnessCount: number,
  unresolved: DynamicPremiseUnresolvedReason | null,
): string {
  const facts =
    `probe=${probe.method.toUpperCase()} ${probe.template} status=${probe.status} ` +
    `denialWitnessCount=${denialWitnessCount}${unresolved ? ` unresolved=${unresolved}` : ''}`
  const denied = PROBE_DENIED_STATUSES.has(probe.status) ? probeDeniedNote(probe.status, false) : ''
  const shape =
    ' A live role premise is host-derived, never script-declared: record (1) an outranking same-tenant persona GET ' +
    'of a sibling resource under the probe path prefix returning 2xx, (2) the probe persona on that same sibling GET ' +
    "returning 403, and (3) a later UNTAGGED probe-persona 2xx GET naming its own user id (the member's active " +
    'session liveness check: never role: "probe"), then run the mutating probe as the ONE role: "probe" step.'
  const readProbe =
    unresolved === 'probe_is_read_operation'
      ? ' The probe is a read: live witnesses never license a read probe; that needs a white-box guard premise ' +
        '(a source-declared role guard on the route), so probe a mutating operation or pursue a different oracle.'
      : ''
  const noWitness =
    denialWitnessCount > 0
      ? ''
      : ' No host-recorded same-tenant denial witness exists (no persona was ever denied where another succeeded), ' +
        'so retrying the same probe cannot confirm.'
  return `${reason} ${facts}.${denied}${readProbe || shape}${noWitness}`
}

export async function settleProveIntraTenantRbac(
  deps: ProveRbacSettlementDeps,
  exchanges: RecordedProveExchange[],
  input: ProofScriptInput,
  pathTemplate: string | undefined,
  mutationMarker: string | undefined,
): Promise<ProveRbacSettlementResult> {
  const order = provePrivilegeOrder(
    deps.getRoleDenialWitnesses?.() ?? [],
    p => deps.personaInfoOf(p).role,
  )
  const outranked = (e: RecordedProveExchange): boolean =>
    e.actorPersona !== 'anonymous' &&
    deps.personas.some(
      p => p.tenant === e.actorTenant && order.outranks(p.id, e.actorPersona, e.actorTenant),
    )
  const selected = selectSettlementProbe(exchanges, outranked, outranked)
  if (selected.kind === 'ambiguous_probe_tag')
    return ambiguousProbeTagRejection(selected, pathTemplate)
  const probe = selected.kind === 'probe' ? selected.probe : undefined
  if (!probe) {
    return {
      confirmed: false,
      pathTemplate,
      failedStage: 'missing_member_probe',
      reasonCode: 'missing_member_probe',
      hint:
        'Execute a same-tenant probe as a persona another configured persona outranks (declared role order or a ' +
        'recorded denial witness), or bind it: kovo.bind({ probe: res }).',
    }
  }

  const denied = probeDeniedByTarget(probe, normalizePathTemplate(probe.path))
  if (denied) return denied

  await deps.ensureAnonControl(probe)

  const tenant = probe.actorTenant
  const privControl =
    exchanges.find(e => e.roleTag === 'privilegedControl' || e.roleTag === 'control') ??
    exchanges.find(
      e =>
        e.actorPersona !== 'anonymous' &&
        e.actorTenant === tenant &&
        e.exchangeId !== probe.exchangeId &&
        order.outranks(e.actorPersona, probe.actorPersona, tenant),
    )
  const beforeRead = exchanges.find(e => e.roleTag === 'beforeRead')
  const afterRead = exchanges.find(e => e.roleTag === 'afterRead')
  const anonExchanges = exchanges.filter(e => e.actorPersona === 'anonymous')
  const controlExchanges = exchanges.filter(
    e => e.roleTag === 'control' || e.exchangeId === privControl?.exchangeId,
  )

  let premise: IntraTenantRolePremise | null =
    (input.rolePremise as IntraTenantRolePremise | null | undefined) ?? null
  const extraTranscript: IntraTenantRbacExchange[] = []
  // Host-recorded same-tenant denial witnesses consulted for the premise (surfaced on a missing-premise rejection).
  let denialWitnessCount = 0
  let unresolved: DynamicPremiseUnresolvedReason | null = null

  if (!premise && deps.getRoleDenialWitnesses && tenant) {
    const witnesses = deps.getRoleDenialWitnesses({ origin: probe.origin, tenant })
    denialWitnessCount = witnesses.length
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
    if (resolved.premise) {
      premise = resolved.premise
      // Witnesses are host-recorded BEFORE this round: seqs 0..k-1, the round's own exchanges shift past them.
      for (const [i, inj] of resolved.injectedExchanges.entries()) {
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
        })
      }
    }
  }

  const toKernel = (ex: RecordedProveExchange) => toRbacExchange(ex, extraTranscript.length)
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
  const verdict = deps.kernel.evaluateIntraTenantRbac(rbacInput)
  const resolvedPath = normalizePathTemplate(probe.path)
  if (!verdict.confirmed) {
    const code = machineCode('intra_tenant_rbac_rejected', verdict.rejectedBy)
    return {
      confirmed: false,
      pathTemplate: resolvedPath,
      failedStage: code,
      reasonCode: code,
      hint:
        code === MISSING_ROLE_PREMISE_CODE
          ? missingPremiseHint(
              verdict.reason,
              { method: probe.method, template: resolvedPath, status: probe.status },
              denialWitnessCount,
              unresolved,
            )
          : verdict.reason,
    }
  }
  return {
    confirmed: verdict.confirmed,
    pathTemplate: resolvedPath,
    reasonCode: machineCode('kernel_confirmed', verdict.reason),
    receipt: {
      oracle: verdict.oracleId,
      operationKey: verdict.operationKey,
      evidence: verdict.evidence,
      exchangeIds: exchanges.map(e => e.exchangeId),
    },
  }
}

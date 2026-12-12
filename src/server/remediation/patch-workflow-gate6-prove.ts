/**
 * Gate-6 `retestProveScript` wiring for a confirmed `coding-prove` finding: load its stored `PersistedProveArtifact`
 * and bind the retest's prove host to the Gate-6 trial's own scoped broker + grant. The host mints fresh custody every
 * round and the untouched kernel settles it; this module only adapts transport and persona identity.
 *
 * Personas are projected with the seam principal projection's tenant / role rule (`classifyPersonaMetadata`), so a
 * changed tenant / role / auth binding surfaces as `role_binding_drift` (inconclusive), never a false `fixed`.
 *
 * Every retest hop is recorded into the trial's own `HostFactLog` (bound as `recorded` evidence), so terminal oracles
 * settle through the kernel exactly as at confirmation instead of failing as an unbound fact log. The trial binds its
 * own confirmation kernel, no live role-denial ledger (RBAC settles on the persisted role premise), and leaves session
 * jars to the broker's per-run state.
 */
import { createHash } from 'node:crypto'
import type { HttpMethod } from '../../domain.ts'
import type { Grant, RequestBroker } from '../boundary/transport/broker.ts'
import {
  responseCredentialAttestationOf,
  responseHeaderCustodyOf,
  responseWireRequestAttestationOf,
} from '../boundary/transport/broker-response-custody.ts'
import type { BrokerHttpRequest } from '../boundary/transport/broker-types.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import { classifyPersonaMetadata } from '../persona-privilege.ts'
import type { RuntimeHttpRequest, RuntimeHttpResponse } from '../core/ports/kovo-scan-runtime.ts'
import type { Store } from '../store.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../verify/coding-prove/persona-aliases.ts'
import {
  validatePersistedProveArtifact,
  type PersistedProveArtifact,
} from '../verify/coding-prove/prove-artifact.ts'
import type { CodingProvePersonaInfo } from '../verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
  NO_ROLE_DENIAL_WITNESSES,
  NO_SESSION_JARS,
} from '../verify/coding-prove/prove-host-ports.ts'
import type { RetestProveScriptDeps } from '../verify/coding-prove/retest-prove-script.ts'

/** The finding's stored prove artifact (`null` for findings confirmed without one); a malformed row throws. */
export function loadGate6ProveArtifact(
  storage: Store | undefined,
  runId: string,
  findingId: string,
): PersistedProveArtifact | null {
  const row = storage?.findingsRepo.proveArtifact(runId, findingId) ?? null
  return row ? validatePersistedProveArtifact(JSON.parse(row.artifactJson)) : null
}

/**
 * Credentialed run personas as the confirming seam saw them: the grant personas with the seam principal projection's
 * tenant / role rule (`classifyPersonaMetadata`; tenant `tenantRef` else the classified tenant, role `privilege` else
 * `roleLabel` else elevated `owner` / `member`), anonymous aliases excluded.
 */
function grantProvePersonas(grant: Grant): CodingProvePersonaInfo[] {
  return [...(grant.personas?.values() ?? [])]
    .filter(p => canonicalPersonaId(p.handle) !== ANONYMOUS_PERSONA)
    .map(p => {
      const cls = classifyPersonaMetadata({
        handle: p.handle,
        roleLabel: p.roleLabel,
        privilege: p.privilege,
        tenantRef: p.tenantRef,
      })
      return {
        id: p.handle,
        tenant: p.tenantRef?.trim() || cls.tenants[0] || null,
        role: p.privilege || p.roleLabel?.trim() || (cls.elevated ? 'owner' : 'member'),
        authenticated: true,
      }
    })
    .sort((a, b) => a.id.localeCompare(b.id))
}

/**
 * The prove host's round-isolated jar key (`explore:<n>`, `r1:<n>`, `r2:<n>`) as a broker session handle
 * (`/^[a-z0-9_-]{1,32}$/`): a deterministic digest, so one round reuses its jar and rounds never share one.
 */
const brokerSessionHandle = (session: string): string =>
  `p-${createHash('sha256').update(session, 'utf8').digest('hex').slice(0, 24)}`

/**
 * Single-hop brokered send (never follows redirects) through the Gate-6 trial's scoped broker + grant; each hop is
 * recorded into `factLog` under a trial-unique exchange id stamped on `x-kovo-exchange-id`.
 */
function brokerProveSend(
  broker: RequestBroker,
  grant: Grant,
  scope: { runId: string; assignmentId?: string },
  factLog: HostFactLog,
  tenantOf: (persona: string) => string | null,
): RetestProveScriptDeps['send'] {
  let seq = 0
  return async (
    persona: string,
    req: RuntimeHttpRequest,
    signal: AbortSignal,
  ): Promise<RuntimeHttpResponse> => {
    const url = new URL(req.url)
    const anonymous = canonicalPersonaId(persona) === ANONYMOUS_PERSONA
    const brokerReq: BrokerHttpRequest = {
      origin: url.origin,
      method: req.method.toUpperCase() as HttpMethod,
      pathAndQuery: `${url.pathname}${url.search}`,
      ...(req.headers ? { headers: { ...req.headers } } : {}),
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(req.bodyBase64 !== undefined ? { bodyBase64: req.bodyBase64 } : {}),
      ...(anonymous ? {} : { persona }),
      ...(req.session ? { session: brokerSessionHandle(req.session) } : {}),
      ...(req.disableAutoReauth === true ? { disableAutoReauth: true } : {}),
      runId: scope.runId,
      ...(scope.assignmentId ? { assignmentId: scope.assignmentId } : {}),
      followRedirects: false,
    }
    const startedAt = Date.now()
    const res = await broker.executeHttp(brokerReq, grant, signal)
    const exchangeId = `${scope.runId}:g6:x${++seq}`
    factLog.recordBrokerExchange(exchangeId, brokerReq, res, {
      actorTenant: anonymous ? null : tenantOf(persona),
      startedAt,
    })
    const headers = { ...res.respHeaders, 'x-kovo-exchange-id': exchangeId }
    const custody = {
      ...responseHeaderCustodyOf(res),
      ...responseCredentialAttestationOf(res),
      ...responseWireRequestAttestationOf(req.headers, brokerReq, res),
    }
    return { status: res.status, headers, body: res.body, ...custody }
  }
}

/** Prove-host wiring for a Gate-6 `retestProveScript` round against the trial lab. */
export function gate6ProveRetestDeps(input: {
  runId: string
  assignmentId?: string
  broker: RequestBroker
  grant: Grant
  artifact: PersistedProveArtifact
  /** The lab's sanitized source workspace (patched in place by the trial); `null` => source witnesses fail closed. */
  sanitizedRepoDir: string | null
  onCounter?: (name: string) => void
}): RetestProveScriptDeps {
  const personas = grantProvePersonas(input.grant)
  const tenants = new Map(personas.map(p => [p.id, p.tenant]))
  const factLog = createProveHostFactLog()
  const scope = {
    runId: input.runId,
    ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
  }
  const recording = bindRecordedEvidence(
    factLog,
    brokerProveSend(input.broker, input.grant, scope, factLog, p => tenants.get(p) ?? null),
  )
  return {
    runId: input.runId,
    send: recording.send,
    personas,
    allowedOrigins: [input.artifact.targetOrigin],
    evidence: recording.evidence,
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    kernel: createProveHostKernel(),
    endSession: NO_SESSION_JARS,
    sourceRepo: input.sanitizedRepoDir
      ? { kind: 'mounted', repoRoot: input.sanitizedRepoDir }
      : { kind: 'unavailable', reason: 'gate6_lab_no_sanitized_repo' },
    ...(input.onCounter ? { onCounter: input.onCounter } : {}),
  }
}

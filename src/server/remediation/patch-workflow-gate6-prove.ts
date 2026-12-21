/**
 * Gate-6 `retestProveScript` wiring for a confirmed `coding-prove` finding: load its stored `PersistedProveArtifact`
 * and bind the retest's prove host to the Gate-6 trial's own scoped broker + grant. The host mints fresh custody every
 * round and the untouched kernel settles it; this module only adapts transport and persona identity.
 *
 * Personas come from the ONE retest projection (`provePersonasOfGrant`: the seam's tenant / role rule plus the grant's
 * host-attested seed markers), so a changed tenant / role / auth binding surfaces as `role_binding_drift`
 * (inconclusive), never a false `fixed`, and a grant-seed-bound finding re-settles exactly as at confirmation.
 *
 * Every retest hop is recorded into the trial's own `HostFactLog` (bound as `recorded` evidence), so terminal oracles
 * settle through the kernel exactly as at confirmation instead of failing as an unbound fact log. The trial binds its
 * own confirmation kernel, no live role-denial ledger (RBAC settles on the persisted role premise), and leaves session
 * jars to the broker's per-run state.
 */
import type { HttpMethod } from '../../domain.ts'
import type { Grant, RequestBroker } from '../boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../boundary/transport/broker-types.ts'
import {
  hostCookieSlotSwapBrokerFields,
  roundSessionBrokerHandle,
} from '../broker-session-isolation.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { RuntimeHttpRequest, RuntimeHttpResponse } from '../core/ports/kovo-scan-runtime.ts'
import type { Store } from '../store.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../verify/coding-prove/persona-aliases.ts'
import {
  validatePersistedProveArtifact,
  type PersistedProveArtifact,
} from '../verify/coding-prove/prove-artifact.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
  NO_ROLE_DENIAL_WITNESSES,
  NO_SESSION_JARS,
} from '../verify/coding-prove/prove-host-ports.ts'
import {
  brokerRetestWebsocketPort,
  type RetestProveScriptDeps,
} from '../verify/coding-prove/retest-prove-script.ts'
import { armRawCapture, recordBrokerProveHop } from '../verify/replay/broker-prove-hop.ts'
import { provePersonasOfGrant } from '../verify/replay/replay-prove-retest.ts'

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
 * Single-hop brokered send (never follows redirects) through the Gate-6 trial's scoped broker + grant; each hop is
 * recorded into `factLog` under a trial-unique exchange id stamped on `x-kovo-exchange-id`, a broker-cut body
 * truncation-marked on both planes (`recordBrokerProveHop`).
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
      ...(req.session ? { session: roundSessionBrokerHandle(req.session) } : {}),
      ...(req.disableAutoReauth === true ? { disableAutoReauth: true } : {}),
      ...(req.rawRateLimitProbe === true ? { rawRateLimitProbe: true } : {}),
      ...hostCookieSlotSwapBrokerFields(req.hostCookieSlotSwap),
      runId: scope.runId,
      ...(scope.assignmentId ? { assignmentId: scope.assignmentId } : {}),
      followRedirects: false,
    }
    const startedAt = Date.now()
    const armed = armRawCapture(brokerReq)
    const res = await broker.executeHttp(armed.request, grant, signal)
    return recordBrokerProveHop({
      factLog,
      exchangeId: `${scope.runId}:g6:x${++seq}`,
      scriptRequest: req,
      brokerRequest: brokerReq,
      response: res,
      raw: armed.capture(),
      grant,
      actorTenant: anonymous ? null : tenantOf(persona),
      startedAt,
    })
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
  const personas = provePersonasOfGrant(input.grant)
  const tenants = new Map(personas.map(p => [p.id, p.tenant]))
  const factLog = createProveHostFactLog()
  const scope = {
    runId: input.runId,
    ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
  }
  const tenantOf = (p: string) => tenants.get(p) ?? null
  const recording = bindRecordedEvidence(
    factLog,
    brokerProveSend(input.broker, input.grant, scope, factLog, tenantOf),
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
    sendWebsocket: recording.websocket(
      brokerRetestWebsocketPort({ broker: input.broker, grant: input.grant, factLog, tenantOf }),
    ),
    // The unpatched control round itself; the patched round binds its reproduction (`runProveScriptGate6Trial`).
    positiveControl: { kind: 'none', reason: 'gate6_unpatched_control_round' },
    ...(input.onCounter ? { onCounter: input.onCounter } : {}),
  }
}

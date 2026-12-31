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
 * own confirmation kernel, no live role-denial ledger (RBAC settles on the persisted role premise), and releases
 * each round's jars and egress judge at round end.
 */
import type { HttpMethod } from '../../domain.ts'
import type { Grant, RequestBroker } from '../boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../boundary/transport/broker-types.ts'
import { hostCookieCustodyBrokerFields } from '../boundary/transport/broker-host-cookie-custody.ts'
import { brokerBodyFields } from '../boundary/transport/broker-wire-body.ts'
import { brokerRoundIdOf, roundSessionBrokerHandle } from '../broker-session-isolation.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { RuntimeHttpRequest, RuntimeHttpResponse } from '../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../shared/run-status.ts'
import type { Store } from '../store.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../verify/coding-prove/persona-aliases.ts'
import {
  checkPersistedProveArtifactVersion,
  type ArtifactVersionCheck,
  type PersistedProveArtifact,
} from '../verify/coding-prove/prove-artifact.ts'
import {
  bindRecordedEvidence,
  createProveHostKernel,
  NO_ROLE_DENIAL_WITNESSES,
} from '../verify/coding-prove/prove-host-ports.ts'
import {
  brokerRetestSessionEnd,
  brokerRetestWebsocketPort,
  type RetestProveScriptDeps,
} from '../verify/coding-prove/retest-prove-script.ts'
import { RETEST_WIRE_BODY_RECORDED, sendBrokerProveHop } from '../verify/replay/broker-prove-hop.ts'
import { provePersonasOfGrant, retestFactLogOf } from '../verify/replay/replay-prove-retest.ts'

/** A finding's stored prove artifact: `absent` when it was confirmed without one, else current or retired. */
export type Gate6StoredProveArtifact =
  | { readonly kind: 'absent' }
  | Exclude<ArtifactVersionCheck, { readonly kind: 'invalid' }>

/** Load the finding's stored prove artifact; a malformed row throws (a retired one is a value, never an error). */
export function loadGate6ProveArtifact(
  storage: Store | undefined,
  runId: string,
  findingId: string,
): Gate6StoredProveArtifact {
  const row = storage?.findingsRepo.proveArtifact(runId, findingId) ?? null
  if (!row) return { kind: 'absent' }
  const checked = checkPersistedProveArtifactVersion(JSON.parse(row.artifactJson))
  switch (checked.kind) {
    case 'current':
    case 'retired_v1':
      return checked
    case 'invalid':
      throw new Error(checked.message)
    default:
      return assertNever(checked, 'ArtifactVersionCheck')
  }
}

/**
 * Single-hop brokered send (never follows redirects) through the Gate-6 trial's scoped broker + grant; each hop is
 * recorded into `factLog` under a trial-unique exchange id stamped on `x-kovo-exchange-id`, a broker-cut body
 * truncation-marked on both planes; each send opens a run-ledger dispatch (`sendBrokerProveHop`).
 */
function brokerProveSend(
  broker: RequestBroker,
  grant: Grant,
  scope: { runId: string; assignmentId?: string },
  factLog: HostFactLog,
  tenantOf: (persona: string) => string | null,
  onCounter: ((name: string) => void) | undefined,
): RetestProveScriptDeps['send'] {
  let seq = 0
  const send = async (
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
      ...brokerBodyFields(req),
      ...(anonymous ? {} : { persona }),
      ...(req.session ? { session: roundSessionBrokerHandle(req.session) } : {}),
      ...(req.roundMints !== undefined ? { roundMints: req.roundMints } : {}),
      ...(req.hostVaultSecrets ? { hostVaultSecrets: req.hostVaultSecrets } : {}),
      ...(req.disableAutoReauth === true ? { disableAutoReauth: true } : {}),
      ...(req.rawRateLimitProbe === true ? { rawRateLimitProbe: true } : {}),
      ...(req.discardResponseCookies === true ? { discardResponseCookies: true } : {}),
      ...hostCookieCustodyBrokerFields(req.hostCookieCustody),
      runId: scope.runId,
      ...(scope.assignmentId ? { assignmentId: scope.assignmentId } : {}),
      followRedirects: false,
      hopCustody: 'host_choreography',
      egress: { plane: 'retest_replay', roundId: brokerRoundIdOf(req.round) },
    }
    return sendBrokerProveHop({
      factLog,
      brokerRequest: brokerReq,
      scriptRequest: req,
      grant,
      actorTenant: anonymous ? null : tenantOf(persona),
      execute: armed => broker.executeHttp(armed, grant, signal),
      exchangeIdOf: () => `${scope.runId}:g6:x${++seq}`,
      onRecordedUnadmitted: () => onCounter?.(GATE6_DISPATCH_UNADMITTED_COUNTER),
      onWireBodyRecorded: () => onCounter?.(RETEST_WIRE_BODY_RECORDED),
    })
  }
  return send
}

/** A Gate-6 retest fact closed a dispatch the origin quiesce barrier never admitted (send-time mark kept). */
const GATE6_DISPATCH_UNADMITTED_COUNTER = 'gate6.prove.dispatch_recorded_unadmitted'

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
  const factLog = retestFactLogOf(input.grant)
  const scope = {
    runId: input.runId,
    ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
  }
  const tenantOf = (p: string) => tenants.get(p) ?? null
  const recording = bindRecordedEvidence(
    factLog,
    brokerProveSend(input.broker, input.grant, scope, factLog, tenantOf, input.onCounter),
  )
  return {
    runId: input.runId,
    send: recording.send,
    personas,
    allowedOrigins: [input.artifact.targetOrigin],
    evidence: recording.evidence,
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    kernel: createProveHostKernel(),
    endSession: brokerRetestSessionEnd(input.broker, input.runId),
    sourceRepo: input.sanitizedRepoDir
      ? { kind: 'mounted', repoRoot: input.sanitizedRepoDir }
      : { kind: 'unavailable', reason: 'gate6_lab_no_sanitized_repo' },
    sendWebsocket: recording.websocket(
      brokerRetestWebsocketPort({
        ...{ runId: input.runId, broker: input.broker, grant: input.grant },
        ...{ factLog, tenantOf, assignmentId: scope.assignmentId ?? null },
      }),
    ),
    // The unpatched control round itself; the patched round binds its reproduction (`runProveScriptGate6Trial`).
    positiveControl: { kind: 'none', reason: 'gate6_unpatched_control_round' },
    ...(input.onCounter ? { onCounter: input.onCounter } : {}),
  }
}

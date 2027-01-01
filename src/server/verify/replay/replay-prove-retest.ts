/**
 * Verify-Fix / Gate-6 retest of a confirmed `coding-prove` finding over the replay-verifier params: load the
 * finding's `PersistedProveArtifact`, re-execute it through `retestProveScript` (fresh host mints, untouched
 * kernel) with a single-hop broker send bound to the retest grant, and project the settled verdict onto the replay
 * result shape. `null` means the record has no prove artifact (every pre-C42 record); the caller settles it
 * `inconclusive`, never `fixed`.
 *
 * A `fixed` refutation additionally needs a passing control leg (the target answered at least one replayed hop on the
 * artifact origin `2xx`, a live negative control): a transcript the target never served (dead lab, every hop a 5xx, an
 * expired session's `401`s, a rate limiter's `429`s) is indistinguishable from an outage and settles `inconclusive`.
 * Same-persona liveness (every credentialed persona answered `2xx` of its own) is `retestProveScript`'s gate.
 */
import { createHash } from 'node:crypto'
import { declaredParentTenantOf, httpMethods, type HttpMethod } from '../../../domain.ts'
import { replayAssertionOutcomeSchema } from '../../../replay-spec.ts'
import { deriveVaultProberIdentities } from '../../boundary/auth/vault-auth-custody-facts.ts'
import type { BrokerExchangeResult, Grant } from '../../boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../../boundary/transport/broker-types.ts'
import { hostCookieCustodyBrokerFields } from '../../boundary/transport/broker-host-cookie-custody.ts'
import { brokerBodyFields } from '../../boundary/transport/broker-wire-body.ts'
import { brokerRoundIdOf, roundSessionBrokerHandle } from '../../broker-session-isolation.ts'
import { resolveWhiteBoxRepoRoot } from '../../core/fs/white-box-repo-root.ts'
import type { RuntimeHttpRequest, RuntimeHttpResponse } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { declaredGridRoleOf } from '../../core/auth/declared-grid-role.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../coding-prove/persona-aliases.ts'
import {
  checkPersistedProveArtifactVersion,
  type PersistedProveArtifact,
} from '../coding-prove/prove-artifact.ts'
import { DISPATCH_RECORDED_UNADMITTED_EVENT } from '../coding-prove/prove-origin-dispatch-ledger.ts'
import type { CodingProvePersonaInfo } from '../coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
  NO_ROLE_DENIAL_WITNESSES,
} from '../coding-prove/prove-host-ports.ts'
import {
  brokerRetestSessionEnd,
  brokerRetestWebsocketPort,
  retestProveScript,
  type RetestProveScriptDeps,
} from '../coding-prove/retest-prove-script.ts'
import {
  disposableLifecycleOf,
  grantProvePersonaAttestationsOf,
} from '../coding-prove/support/host-tenancy-helpers.ts'
import { bindProberIdentityPort } from '../fact-log-prober-identity.ts'
import { hearScanDispatches } from '../scan-dispatch-feed.ts'
import { listSignIns } from '../scan-sign-in-marks.ts'
import { RETEST_WIRE_BODY_RECORDED, sendBrokerProveHop } from './broker-prove-hop.ts'
import type {
  ReplayVerificationResult,
  RetestReplayResult,
  VerifyReplaySpecParams,
} from './replay-verifier.ts'

const OUTCOME_TEXT_MAX = replayAssertionOutcomeSchema.shape.observed.maxLength ?? 0

/** Outcome text bounded to the replay outcome schema's own field limit. */
export const outcomeText = (text: string): string => text.slice(0, OUTCOME_TEXT_MAX)
export const payloadSha256 = (payload: unknown): string =>
  createHash('sha256').update(JSON.stringify(payload)).digest('hex')

/**
 * The run's credentialed prove personas, projected from the grant exactly as the live coding-swarm seam binds them
 * at confirmation (handle id; host tenant ref, else the metadata tenant; privilege, else role label, else tier; the
 * grant-attested seed markers + vault routing headers, `grantProvePersonaAttestationsOf`): a persona whose identity
 * changed since confirmation drifts and the retest is `inconclusive`. The ONE retest projection: Gate-6
 * (`patch-workflow-gate6-prove.ts`) binds it too.
 */
export function provePersonasOfGrant(grant: Pick<Grant, 'personas'>): CodingProvePersonaInfo[] {
  const out: CodingProvePersonaInfo[] = []
  const attestationsOf = grantProvePersonaAttestationsOf(grant.personas)
  for (const [id, p] of grant.personas ?? new Map()) {
    if (canonicalPersonaId(id) === ANONYMOUS_PERSONA) continue
    const cls = classifyPersonaMetadata({
      handle: p.handle,
      roleLabel: p.roleLabel,
      privilege: p.privilege,
      tenantRef: p.tenantRef,
    })
    const tenant = p.tenantRef?.trim() || cls.tenants[0] || null
    const role = declaredGridRoleOf(p, cls.elevated)
    const { seedMarkers, seedRows, routingHeaders, lifecycle } = attestationsOf(id, tenant)
    const parentTenant = declaredParentTenantOf(p.parentTenantRef)
    out.push({
      id,
      tenant,
      role,
      authenticated: true,
      ...(p.privilege ? { privilege: p.privilege } : {}),
      ...(p.platformScope === true ? { platformScope: true } : {}),
      ...(parentTenant ? { parentTenant } : {}),
      ...(seedMarkers.length > 0 ? { seedMarkers } : {}),
      ...(seedRows.length > 0 ? { seedRows } : {}),
      routingHeaders,
      ...disposableLifecycleOf(lifecycle),
    })
  }
  return out.sort((a, b) => a.id.localeCompare(b.id))
}

/**
 * The retest's fresh fact log with the grant's vault custody bound per persona as its prober identity port, exactly as
 * the live run binds it (`live-adapters.ts`): the ONE channel identity consumers (DB ownership resolution, prober
 * identity attestation) read, so a retest resolves the same parties the live round did.
 */
export function retestFactLogOf(grant: Pick<Grant, 'personas'>): HostFactLog {
  const factLog = createProveHostFactLog()
  bindProberIdentityPort(factLog, deriveVaultProberIdentities(grant.personas ?? new Map()))
  return factLog
}

function wireMethod(raw: string): HttpMethod {
  const upper = raw.trim().toUpperCase()
  const method = httpMethods.find(m => m === upper)
  if (!method) throw new TypeError(`prove retest: unsupported HTTP method ${raw}`)
  return method
}

/**
 * Single-hop brokered send under the retest grant: every exchange is recorded through `params.onExchange` AND into the
 * retest's own `factLog` (under the recorded id, else a retest-unique one) stamped on `x-kovo-exchange-id`; a broker-cut
 * body carries the reserved truncation mark on both planes; each send opens a run-ledger dispatch (`sendBrokerProveHop`).
 */
function brokerProveSend(
  params: VerifyReplaySpecParams,
  factLog: HostFactLog,
  tenantOf: (persona: string) => string | null,
  exchanges: BrokerExchangeResult[],
  exchangeIds: string[],
): RetestProveScriptDeps['send'] {
  let seq = 0
  return async (
    persona: string,
    req: RuntimeHttpRequest,
    signal: AbortSignal,
  ): Promise<RuntimeHttpResponse> => {
    const url = new URL(req.url)
    const credentialed = params.grant.personas?.has(persona) === true
    if (!credentialed && canonicalPersonaId(persona) !== ANONYMOUS_PERSONA) {
      throw new Error(`prove retest: persona ${persona} is not configured on the retest grant`)
    }
    // The round's timeout AND the retest job's own cancellation both abort the in-flight send.
    const both = AbortSignal.any([signal, params.signal])
    both.throwIfAborted()
    const brokerReq: BrokerHttpRequest = {
      origin: url.origin,
      method: wireMethod(req.method),
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: { ...(req.headers ?? {}) },
      ...brokerBodyFields(req),
      ...(req.session !== undefined ? { session: roundSessionBrokerHandle(req.session) } : {}),
      ...(req.roundMints !== undefined ? { roundMints: req.roundMints } : {}),
      ...(req.hostVaultSecrets ? { hostVaultSecrets: req.hostVaultSecrets } : {}),
      ...(req.disableAutoReauth === true ? { disableAutoReauth: true } : {}),
      ...(req.discardResponseCookies === true ? { discardResponseCookies: true } : {}),
      ...hostCookieCustodyBrokerFields(req.hostCookieCustody),
      ...(credentialed ? { persona } : {}),
      followRedirects: false,
      hopCustody: 'host_choreography',
      egress: { plane: 'retest_replay', roundId: brokerRoundIdOf(req.round) },
      ...(params.runId ? { runId: params.runId } : {}),
      ...(params.assignmentId ? { assignmentId: params.assignmentId } : {}),
    }
    return sendBrokerProveHop({
      factLog,
      brokerRequest: brokerReq,
      scriptRequest: req,
      grant: params.grant,
      actorTenant: credentialed ? tenantOf(persona) : null,
      execute: armed => params.broker.executeHttp(armed, params.grant, both),
      exchangeIdOf: res => {
        exchanges.push(res)
        const recordedId = params.onExchange?.(res)
        if (typeof recordedId !== 'string') return `${params.runId ?? 'retest'}:rt:x${++seq}`
        exchangeIds.push(recordedId)
        return recordedId
      },
      onRecordedUnadmitted: fact => {
        if (params.storage && params.runId)
          params.storage.event(
            params.runId,
            DISPATCH_RECORDED_UNADMITTED_EVENT,
            'retest dispatch recorded without origin quiesce admission; send-time mark kept (fail closed)',
            { exchangeId: fact.exchangeId, origin: fact.origin, method: fact.method },
          )
      },
      onWireBodyRecorded: fact => {
        if (params.storage && params.runId)
          params.storage.event(
            params.runId,
            RETEST_WIRE_BODY_RECORDED,
            'retest hop replayed its multipart / binary request body byte-exact',
            { exchangeId: fact.exchangeId, origin: fact.origin, method: fact.method },
          )
      },
    })
  }
}

const REPLAY_VERDICT = {
  reproduced: 'confirmed',
  fixed: 'dismissed',
  inconclusive: 'inconclusive',
} as const

/** The finding's persisted prove artifact JSON, or `null` when the record predates prove artifacts. */
function loadArtifact(params: VerifyReplaySpecParams): { runId: string; json: string } | null {
  const { storage, runId, findingId } = params
  if (!storage || !runId || !findingId) return null
  const row = storage.findingsRepo.proveArtifact(runId, findingId)
  return row ? { runId, json: row.artifactJson } : null
}

function refusal(
  reasonCode: string,
  observed: string,
  payload: Record<string, unknown>,
): RetestReplayResult {
  const evidencePayload = { kind: 'prove_artifact', reasonCode, ...payload }
  return {
    verdict: 'inconclusive',
    replay: {
      verdict: 'inconclusive',
      outcome: {
        confirmed: false,
        controlPassed: false,
        observed: outcomeText(observed),
        expected: outcomeText(EXPECTED),
        reason: outcomeText(observed),
      },
      exchangeIds: [],
      exchanges: [],
      evidencePayload,
      evidenceSha256: payloadSha256(evidencePayload),
    },
  }
}

/**
 * The project repos mount resolved exactly as the agentic seam resolves it, so source-attested witnesses (signed-URL
 * handler) re-attest over the current checkout; no mounted repo fails every such settlement closed.
 */
function replaySourceRepo(reposDir: string | undefined): RetestProveScriptDeps['sourceRepo'] {
  const repoRoot = reposDir ? resolveWhiteBoxRepoRoot(reposDir) : null
  return repoRoot
    ? { kind: 'mounted', repoRoot }
    : { kind: 'unavailable', reason: 'replay_retest_no_mounted_repo' }
}

const EXPECTED =
  'Persisted proof script re-settled by the confirmation kernel against the current target.'

/**
 * HTTP statuses that prove a live target served a hop: a `2xx`. A 5xx, an auth refusal (`401` / `403`), a rate limit
 * (`429`) or no exchange at all never proves the lab served the replayed request.
 */
const ANSWERED_STATUS = { min: 200, max: 299 } as const

/** Control leg of one retest: replayed hops on the artifact origin the target answered with a `2xx` status. */
function retestControlLeg(
  exchanges: readonly BrokerExchangeResult[],
  origin: string,
): { readonly passed: boolean; readonly answered: number; readonly exchanges: number } {
  const answered = exchanges.filter(
    ex =>
      ex.origin === origin && ex.status >= ANSWERED_STATUS.min && ex.status <= ANSWERED_STATUS.max,
  ).length
  return { passed: answered > 0, answered, exchanges: exchanges.length }
}

/** Re-execute the finding's persisted proof script; `null` when the record carries no prove artifact. */
export async function retestPersistedProveArtifact(
  params: VerifyReplaySpecParams,
): Promise<RetestReplayResult | null> {
  const loaded = loadArtifact(params)
  if (!loaded) return null
  let raw: PersistedProveArtifact
  try {
    raw = JSON.parse(loaded.json) as PersistedProveArtifact
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return refusal(
      'prove_artifact_unparseable',
      `Persisted prove artifact is not valid JSON: ${err.message}`,
      {},
    )
  }
  // A retired script never replays: refuse it before any persona, fact log or hop exists for it. An invalid artifact
  // still passes the scope audit below and is refused by `retestProveScript`.
  const checked = checkPersistedProveArtifactVersion(raw)
  if (checked.kind === 'retired_v1') {
    return refusal(checked.reason, checked.reason, { version: checked.version })
  }
  const origin = typeof raw?.targetOrigin === 'string' ? raw.targetOrigin : ''
  if (!origin || !params.grant.canRead(origin)) {
    params.grant.audit('denied', origin || 'unknown')
    return refusal(
      'origin_out_of_scope',
      `Prove artifact origin ${origin || '(missing)'} is not in approved scope.`,
      { origin },
    )
  }
  if ((params.grant.tier ?? 1) === 0) {
    return refusal('live_retest_disabled', 'Live prove-script retest is disabled in Tier 0.', {
      origin,
    })
  }
  const exchanges: BrokerExchangeResult[] = []
  const exchangeIds: string[] = []
  const personas = provePersonasOfGrant(params.grant)
  const tenants = new Map(personas.map(p => [p.id, p.tenant]))
  const factLog = retestFactLogOf(params.grant)
  const tenantOf = (p: string) => tenants.get(p) ?? null
  const recording = bindRecordedEvidence(
    factLog,
    brokerProveSend(params, factLog, tenantOf, exchanges, exchangeIds),
  )
  const sourceRepo = replaySourceRepo(params.reposDir)
  // The retest owns a fresh fact log + kernel; RBAC settles on the persisted role premise; the broker drops its jars per round.
  const endListing = listSignIns(loaded.runId, params.grant, factLog)
  // The scan of the run may still be going on: its requests stand on the retest's ordered list too.
  const endHearing = hearScanDispatches(loaded.runId, factLog)
  const settled = await retestProveScript(raw, {
    runId: loaded.runId,
    send: recording.send,
    personas,
    evidence: recording.evidence,
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    kernel: createProveHostKernel(),
    endSession: brokerRetestSessionEnd(params.broker, loaded.runId),
    sourceRepo,
    sendWebsocket: recording.websocket(
      brokerRetestWebsocketPort({
        ...{ runId: loaded.runId, broker: params.broker, grant: params.grant },
        ...{ factLog, tenantOf, assignmentId: params.assignmentId ?? null },
      }),
    ),
    positiveControl: { kind: 'none', reason: 'replay_retest_no_unpatched_baseline' },
  }).finally(() => {
    endListing()
    endHearing()
  })
  const controlLeg = retestControlLeg(exchanges, origin)
  // A kernel refutation over hops the target never answered is an outage, not a fix.
  const outcome =
    settled.verdict === 'fixed' && !controlLeg.passed
      ? { verdict: 'inconclusive' as const, reasonCode: 'control_leg_unanswered' }
      : { verdict: settled.verdict, reasonCode: settled.reasonCode }
  const verdict = REPLAY_VERDICT[outcome.verdict]
  const observed = `prove_script ${outcome.verdict}: ${outcome.reasonCode}`
  const evidencePayload = {
    kind: 'prove_artifact',
    oracle: raw.oracle,
    mode: raw.mode,
    scriptSha256: raw.scriptSha256,
    reasonCode: outcome.reasonCode,
    kernelReasonCode: settled.reasonCode,
    round: settled.settled?.round ?? null,
    controlLeg,
  }
  const replay: ReplayVerificationResult = {
    verdict,
    ...(verdict === 'confirmed' ? { verificationTier: 'runtime_confirmed' as const } : {}),
    outcome: {
      confirmed: outcome.verdict === 'reproduced',
      // `fixed` implies a passing control leg; a reproduction is the kernel's own controlled confirmation.
      controlPassed: outcome.verdict !== 'inconclusive',
      observed: outcomeText(observed),
      expected: outcomeText(EXPECTED),
      reason: outcomeText(outcome.reasonCode),
    },
    exchangeIds,
    exchanges,
    evidencePayload,
    evidenceSha256: payloadSha256(evidencePayload),
  }
  return { verdict: outcome.verdict, replay }
}

/**
 * Verify-Fix / Gate-6 retest of a confirmed `coding-prove` finding over the replay-verifier params: load the
 * finding's `PersistedProveArtifact`, re-execute it through `retestProveScript` (fresh host mints, untouched
 * kernel) with a single-hop broker send bound to the retest grant, and project the settled verdict onto the replay
 * result shape. `null` means the record has no prove artifact (every pre-C42 record); the caller settles it
 * `inconclusive`, never `fixed`.
 *
 * c58 M6: a retest grant may carry a grant-scoped loopback `originRemap` (the restarted lab's new port). The remap must
 * be bound to the artifact's own recorded origin, else the retest is refused. A `fixed` refutation additionally needs a
 * passing control leg (the target answered at least one replayed hop): a transcript the target never answered (dead
 * lab, every hop a 5xx) is indistinguishable from an outage and settles `inconclusive`.
 */
import { createHash } from 'node:crypto'
import { httpMethods, type HttpMethod } from '../../../domain.ts'
import { replayAssertionOutcomeSchema } from '../../../replay-spec.ts'
import type { BrokerExchangeResult, Grant } from '../../boundary/transport/broker.ts'
import {
  responseBinaryCustodyOf,
  responseCredentialAttestationOf,
  responseHeaderCustodyOf,
  responseWireRequestAttestationOf,
} from '../../boundary/transport/broker-response-custody.ts'
import type { BrokerHttpRequest } from '../../boundary/transport/broker-types.ts'
import { resolveWhiteBoxRepoRoot } from '../../core/fs/white-box-repo-root.ts'
import type { RuntimeHttpRequest, RuntimeHttpResponse } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../coding-prove/persona-aliases.ts'
import type { PersistedProveArtifact } from '../coding-prove/prove-artifact.ts'
import type { CodingProvePersonaInfo } from '../coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
  NO_ROLE_DENIAL_WITNESSES,
  NO_SESSION_JARS,
} from '../coding-prove/prove-host-ports.ts'
import {
  retestProveScript,
  type RetestProveScriptDeps,
} from '../coding-prove/retest-prove-script.ts'
import { grantSeedMarkersOf } from '../coding-prove/support/host-tenancy-helpers.ts'
import type {
  ReplayVerificationResult,
  RetestReplayResult,
  VerifyReplaySpecParams,
} from './replay-verifier.ts'

const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
const OUTCOME_TEXT_MAX = replayAssertionOutcomeSchema.shape.observed.maxLength ?? 0

/** Outcome text bounded to the replay outcome schema's own field limit. */
export const outcomeText = (text: string): string => text.slice(0, OUTCOME_TEXT_MAX)
export const payloadSha256 = (payload: unknown): string =>
  createHash('sha256').update(JSON.stringify(payload)).digest('hex')

/**
 * The run's credentialed prove personas, projected from the grant exactly as the live coding-swarm seam binds them
 * at confirmation (handle id; host tenant ref, else the metadata tenant; privilege, else role label, else tier; the
 * grant's host-attested seed markers): a persona whose identity changed since confirmation drifts and the retest is
 * `inconclusive`. The ONE retest projection: Gate-6 (`patch-workflow-gate6-prove.ts`) binds it too.
 */
export function provePersonasOfGrant(grant: Pick<Grant, 'personas'>): CodingProvePersonaInfo[] {
  const out: CodingProvePersonaInfo[] = []
  const seedMarkersOf = grantSeedMarkersOf(grant.personas)
  for (const [id, p] of grant.personas ?? new Map()) {
    if (canonicalPersonaId(id) === ANONYMOUS_PERSONA) continue
    const cls = classifyPersonaMetadata({
      handle: p.handle,
      roleLabel: p.roleLabel,
      privilege: p.privilege,
      tenantRef: p.tenantRef,
    })
    const tenant = p.tenantRef?.trim() || cls.tenants[0] || null
    const role = p.privilege || p.roleLabel?.trim() || (cls.elevated ? 'owner' : 'member')
    const seedMarkers = seedMarkersOf(p.handle, tenant)
    out.push({
      id,
      tenant,
      role,
      authenticated: true,
      ...(seedMarkers.length > 0 ? { seedMarkers } : {}),
    })
  }
  return out.sort((a, b) => a.id.localeCompare(b.id))
}

function wireMethod(raw: string): HttpMethod {
  const upper = raw.trim().toUpperCase()
  const method = httpMethods.find(m => m === upper)
  if (!method) throw new TypeError(`prove retest: unsupported HTTP method ${raw}`)
  return method
}

/** Round-isolated jar key -> the broker's opaque session handle grammar (same digest as the live seam transport). */
const brokerSessionHandle = (session: string): string =>
  createHash('shake256', { outputLength: 16 }).update(session).digest('hex')

/**
 * Single-hop brokered send under the retest grant: every exchange is recorded through `params.onExchange` AND into the
 * retest's own `factLog` (under the recorded id, else a retest-unique one) stamped on `x-kovo-exchange-id`.
 */
function brokerProveSend(
  params: VerifyReplaySpecParams,
  factLog: HostFactLog,
  tenantOf: (persona: string) => string | null,
  exchanges: BrokerExchangeResult[],
  exchangeIds: string[],
): RetestProveScriptDeps['send'] {
  let seq = 0
  return Object.assign(
    async (
      persona: string,
      req: RuntimeHttpRequest,
      signal: AbortSignal,
    ): Promise<RuntimeHttpResponse> => {
      // Multipart proofs are not re-executable over this transport: refuse (the round settles `inconclusive`).
      if (req.multipartParts !== undefined)
        throw new TypeError('prove retest: multipart bodies are unsupported')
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
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(req.bodyBase64 !== undefined ? { bodyBase64: req.bodyBase64 } : {}),
        ...(req.session !== undefined ? { session: brokerSessionHandle(req.session) } : {}),
        ...(credentialed ? { persona } : {}),
        followRedirects: false,
        ...(params.runId ? { runId: params.runId } : {}),
        ...(params.assignmentId ? { assignmentId: params.assignmentId } : {}),
      }
      const startedAt = Date.now()
      const res = await params.broker.executeHttp(brokerReq, params.grant, both)
      exchanges.push(res)
      const recordedId = params.onExchange?.(res)
      if (typeof recordedId === 'string') exchangeIds.push(recordedId)
      const exchangeId =
        typeof recordedId === 'string' ? recordedId : `${params.runId ?? 'retest'}:rt:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, res, {
        actorTenant: credentialed ? tenantOf(persona) : null,
        startedAt,
      })
      return {
        status: res.status,
        headers: { ...res.respHeaders, [EXCHANGE_ID_HEADER]: exchangeId },
        body: res.body,
        ...responseBinaryCustodyOf(res),
        ...responseHeaderCustodyOf(res),
        ...responseCredentialAttestationOf(res),
        ...responseWireRequestAttestationOf(req.headers, brokerReq, res),
      }
    },
    { byteBodies: true as const },
  )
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

/** HTTP statuses a live target answers with; a 5xx (or no exchange at all) never proves the target served the hop. */
const ANSWERED_STATUS = { min: 100, max: 499 } as const

/** Control leg of one retest: replayed hops on the artifact origin the target answered with a non-5xx status. */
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
  const origin = typeof raw?.targetOrigin === 'string' ? raw.targetOrigin : ''
  if (!origin || !params.grant.canRead(origin)) {
    params.grant.audit('denied', origin || 'unknown')
    return refusal(
      'origin_out_of_scope',
      `Prove artifact origin ${origin || '(missing)'} is not in approved scope.`,
      { origin },
    )
  }
  const remap = params.grant.originRemap
  if (remap && remap.logicalOrigin !== origin) {
    params.grant.audit('denied', remap.logicalOrigin)
    return refusal(
      'origin_remap_unbound',
      `Retest origin remap is bound to ${remap.logicalOrigin}, not the prove artifact origin ${origin}.`,
      { origin, logicalOrigin: remap.logicalOrigin },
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
  const factLog = createProveHostFactLog()
  const recording = bindRecordedEvidence(
    factLog,
    brokerProveSend(params, factLog, p => tenants.get(p) ?? null, exchanges, exchangeIds),
  )
  // The retest owns a fresh fact log + kernel; RBAC settles on the persisted role premise; the broker owns session jars.
  const settled = await retestProveScript(raw, {
    runId: loaded.runId,
    send: recording.send,
    personas,
    evidence: recording.evidence,
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    kernel: createProveHostKernel(),
    endSession: NO_SESSION_JARS,
    sourceRepo: replaySourceRepo(params.reposDir),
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
    originRemap: remap
      ? { logicalOrigin: remap.logicalOrigin, physicalOrigin: remap.physicalOrigin }
      : null,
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

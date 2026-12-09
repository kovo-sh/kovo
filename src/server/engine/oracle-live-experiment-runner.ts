/**
 * Host claim choreography runner for the Option 7 oracle tool handlers (`verify_claim` adjudication seam).
 *
 * Split out of `oracle-tool-handlers.ts` (single-read file diet): one live broker transport (every arm is a fresh,
 * host-credentialed persona request, persisted and captured as a replay step) feeding `adjudicateTranscriptWithChoreography`.
 */
import { httpMethods } from '../../domain.ts'
import type { Grant } from '../boundary/transport/broker.ts'
import type { NamedSecret } from '../redact.ts'
import type { Assignment, Run } from '../store.ts'
import { recordWireExchange } from '../verify/exchange-recorder.ts'
import {
  adjudicateTranscriptWithChoreography,
  mergePathAndQuery,
  type ExperimentBrokerTransport,
  type TranscriptAdjudicationOutcome,
  type V11OracleClaim,
} from '../verify/adjudicator/transcript-adjudicator.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import type { CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import {
  bindHostMintsFromRecordedExchanges,
  type HostCanaryMintRecord,
  type IntraTenantRolePremise,
} from '../verify/inline/live-tenancy-verifier.ts'
import {
  liveClaimOpId,
  liveKisSink,
  liveTelemetryCounterSink,
} from '../verify/replay/live-kis-sink.ts'
import {
  claimProbeExchangeId,
  roleTaggedClaimSteps,
  type ReplayTranscriptExchange,
} from './finding-narrative.ts'
import type { V9LiveMetrics, LiveRunGraph } from './live-adapters.ts'

/** Host claim choreography broker: every arm is a fresh brokered request as its persona (host credentials + CSRF bound), persisted and captured as a replay step. */
function buildLiveExperimentTransport(deps: {
  readonly host: LiveRunGraph
  readonly run: Run
  readonly assignment: Assignment
  readonly grant: Grant
  readonly secrets: readonly NamedSecret[]
  readonly metrics: V9LiveMetrics
}): (
  steps: ReplayTranscriptExchange[],
  recorded?: RecordedRequestExchange[],
) => ExperimentBrokerTransport {
  const { host, run, assignment, grant, secrets, metrics } = deps
  return (steps, recorded) => ({
    async sendHttp(arm) {
      const p =
        arm.principalId && arm.principalId !== 'anon' && grant.personas?.has(arm.principalId)
          ? arm.principalId
          : undefined
      const res = await host.broker.executeHttp(
        {
          origin: arm.origin,
          method: arm.method.toUpperCase() as (typeof httpMethods)[number],
          pathAndQuery: mergePathAndQuery(arm.path, arm.query),
          headers: { ...(arm.headers ?? {}) },
          ...(arm.body !== undefined ? { body: arm.body } : {}),
          ...(p ? { persona: p, csrfBind: true } : {}),
          runId: run.id,
          assignmentId: assignment.id,
          scopeRevision: run.scopeRevision,
          secrets,
        },
        grant,
        host.signal,
      )
      metrics.probesSent += 1
      const saved = recordWireExchange(host.storage, {
        run,
        assignmentId: assignment.id,
        exchange: res,
        secrets,
        requestedPersona: p,
      })
      steps.push({
        exchangeId: saved.id,
        origin: res.origin,
        method: res.method,
        pathAndQuery: res.pathAndQuery,
        status: res.status,
        personaHandle: res.personaHandle ?? p ?? null,
        sessionRole: EXPERIMENT_CONTROL_ROLES.has(arm.role) ? 'control' : 'probe',
      })
      recorded?.push({
        exchangeId: saved.id,
        origin: res.origin,
        method: res.method,
        pathAndQuery: res.pathAndQuery,
        ...(p ? { persona: p } : {}),
        ...(arm.body !== undefined ? { requestBody: arm.body } : {}),
        status: res.status,
        timestampMs: Date.now(),
      })
      return { exchangeId: saved.id, status: res.status, headers: res.respHeaders, body: res.body }
    },
  })
}
const EXPERIMENT_CONTROL_ROLES: ReadonlySet<string> = new Set([
  'anon_control',
  'denied_control',
  'privileged_control',
  'before_readback',
  'after_readback',
  'attacker_baseline',
])
/** Recorded-transcript claim adjudicator over ONE host choreography seam (live broker sender, v11 env gate). */
export function buildLiveExperimentRunner(
  deps: Parameters<typeof buildLiveExperimentTransport>[0] & {
    readonly hostMintLedger?: HostCanaryMintRecord[]
    readonly hostRolePremises?: readonly IntraTenantRolePremise[]
    readonly credentialProvenance?: CredentialProvenanceStore | null
  },
) {
  const brokerFor = buildLiveExperimentTransport(deps),
    personas = deps.grant.personas ?? new Map(),
    credentialProvenance = deps.credentialProvenance ?? null
  const hostHints = {
    ...(deps.hostMintLedger ? { hostMintLedger: deps.hostMintLedger } : {}),
    ...(deps.hostRolePremises ? { hostRolePremises: deps.hostRolePremises } : {}),
  }
  return {
    // LIVE transcript; choreographed controls are brokered, persisted + cited like arms
    async adjudicateLiveClaim(
      claim: V11OracleClaim,
      recorded: readonly RecordedRequestExchange[],
      vulnClassHint?: string,
    ): Promise<{
      readonly out: TranscriptAdjudicationOutcome
      readonly hostSteps: ReplayTranscriptExchange[]
    }> {
      bindHostMintsFromRecordedExchanges(deps.hostMintLedger, recorded, personas)
      const choreoRecorded: RecordedRequestExchange[] = [],
        broker = brokerFor([], choreoRecorded)
      const out = await adjudicateTranscriptWithChoreography({
        v11Claim: claim,
        recordedExchanges: recorded,
        personas,
        kisSink: liveKisSink(deps.host.storage, deps.run.id, liveClaimOpId(claim, recorded)),
        ...(vulnClassHint ? { vulnClassHint } : {}),
        ...hostHints,
        credentialProvenance,
        sendAsPersona: (persona, req) => broker.sendHttp({ ...req, principalId: persona }),
        custodyLease: deps.host.tenantCustodyLease,
        signal: deps.host.signal,
        onSecondaryFkScanTruncated: liveTelemetryCounterSink(
          deps.host.storage,
          deps.run.id,
          'v9.option7.telemetry_counter',
        ),
      })
      const cited = [...recorded, ...choreoRecorded].filter(ex =>
        out.exchangeIds.includes(ex.exchangeId),
      )
      const hostSteps = roleTaggedClaimSteps(cited, {
        probeExchangeId: claimProbeExchangeId(claim),
        targetPathAndQuery: out.receiptRow?.receipt.target.pathAndQuery ?? null,
      })
      return { out, hostSteps }
    },
  }
}

/**
 * Gate-6 dynamic retest of a confirmed `coding-prove` finding: re-execute its `PersistedProveArtifact` through a
 * fresh `CodingProveHost` against the (patched) target. The host mints fresh custody every round (the artifact holds
 * no minted value), and the untouched kernel settles both rounds exactly as at confirmation.
 *
 * Verdicts are fail closed: `fixed` is returned ONLY when the script ran cleanly and the kernel refuted Round 1.
 * A script / transport / timeout error, a Round-2 divergence after a confirmed Round 1, a premise-gap, glue-class (a
 * non-2xx victim setup included) or unclassified rejection, an unroutable oracle, an invalid artifact, a
 * `redacted_display_only` artifact (custody changed a replay input), or persona-binding drift are all `inconclusive`. The retest's
 * fact-log custody, role-denial witnesses, kernel and session disposal are REQUIRED ports: an `unbound` evidence binding
 * settles terminal rounds as glue `fact_log_unbound` (inconclusive), never a refutation (false `fixed`).
 */
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isKernelRefutation,
} from '../leads/reject-lattice.ts'
import {
  ProveArtifactValidationError,
  validatePersistedProveArtifact,
  type PersistedProveArtifact,
} from './prove-artifact.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
  type CodingProvePersonaInfo,
} from './prove-host.ts'

export type ProveScriptRetestVerdict = 'reproduced' | 'fixed' | 'inconclusive'

export interface ProveScriptRetestResult {
  readonly verdict: ProveScriptRetestVerdict
  readonly reasonCode: string
  /** The host's settled 2-round outcome; `null` when the retest refused to run (invalid artifact / drift). */
  readonly settled: ProofScriptOutcome | null
}

/** The retest's prove-host wiring (the target's single-hop recording send, current run personas, explicit ports). */
export interface RetestProveScriptDeps {
  readonly runId: string
  /** Records every hop into `evidence`'s fact log (see `bindRecordedEvidence`). */
  readonly send: CodingProveHostOptions['send']
  readonly personas: readonly CodingProvePersonaInfo[]
  /** Defaults to the artifact's `targetOrigin` alone. */
  readonly allowedOrigins?: readonly string[]
  readonly evidence: CodingProveHostOptions['evidence']
  readonly getRoleDenialWitnesses: CodingProveHostOptions['getRoleDenialWitnesses']
  readonly kernel: CodingProveHostOptions['kernel']
  readonly endSession: CodingProveHostOptions['endSession']
  /** The trial lab's source workspace for host AST witnesses (signed-URL handler); `unavailable` fails them closed. */
  readonly sourceRepo: CodingProveHostOptions['sourceRepo']
  readonly onCounter?: (name: string, delta?: number) => void
  /** Per-round timeout (host default when absent). */
  readonly timeoutMs?: number
}

/** A bound persona that is missing or whose tenant / role / auth state changed since confirmation. */
function roleBindingDrift(
  artifact: PersistedProveArtifact,
  personas: readonly CodingProvePersonaInfo[],
): string | null {
  const live = new Map(personas.map(p => [p.id, p]))
  for (const bound of artifact.roleBindings.personas) {
    const p = live.get(bound.id)
    if (
      !p ||
      p.tenant !== bound.tenant ||
      p.role !== bound.role ||
      p.authenticated !== bound.authenticated
    ) {
      return bound.id
    }
  }
  return null
}

function classifySettled(outcome: ProofScriptOutcome): {
  verdict: ProveScriptRetestVerdict
  reasonCode: string
} {
  if (outcome.confirmed) return { verdict: 'reproduced', reasonCode: 'prove_script_reproduced' }
  if (outcome.errorClass) {
    return { verdict: 'inconclusive', reasonCode: `retest_${outcome.errorClass}` }
  }
  // Round 1 re-confirmed, Round 2 did not: the exploit still partially reproduces, never `fixed`.
  if (outcome.round === 2) return { verdict: 'inconclusive', reasonCode: 'retest_round2_diverged' }
  if (!outcome.reasonCode) return { verdict: 'inconclusive', reasonCode: 'retest_unsettled' }
  // `fixed` needs a positive, explicitly classified kernel refutation; a host setup / plumbing code (e.g. a 503 on the
  // victim setup) or an unclassified code never judged the probe, so it stays inconclusive (fail closed).
  const code = outcome.reasonCode
  if (!isKernelRefutation(code)) {
    const rejectClass = isClassifiedRejectCode(code)
      ? classifyKernelRejectCode(code)
      : 'unclassified'
    return { verdict: 'inconclusive', reasonCode: `retest_rejected_${rejectClass}` }
  }
  return { verdict: 'fixed', reasonCode: `kernel_refuted:${outcome.reasonCode}` }
}

/** Re-execute a persisted proof script with fresh host-minted values and map the kernel verdict to a retest one. */
export async function retestProveScript(
  rawArtifact: PersistedProveArtifact,
  deps: RetestProveScriptDeps,
): Promise<ProveScriptRetestResult> {
  const settle = (result: ProveScriptRetestResult): ProveScriptRetestResult => {
    deps.onCounter?.('retest.prove_script.settled')
    deps.onCounter?.(`retest.prove_script.${result.verdict}`)
    return result
  }
  let artifact: PersistedProveArtifact
  try {
    artifact = validatePersistedProveArtifact(rawArtifact)
  } catch (err) {
    if (!(err instanceof ProveArtifactValidationError)) throw err
    return settle({ verdict: 'inconclusive', reasonCode: err.reasonCode, settled: null })
  }
  switch (artifact.replay) {
    case 'sealed':
      break
    case 'redacted_display_only':
      // Persistence redacted a replay input: replaying `[redacted]` placeholders can be refuted on an unchanged target.
      deps.onCounter?.('retest.prove_script.replay_source_redacted')
      return settle({
        verdict: 'inconclusive',
        reasonCode: 'prove_artifact_replay_source_redacted',
        settled: null,
      })
    default:
      return assertNever(artifact.replay, 'PersistedProveArtifact.replay')
  }
  const drifted = roleBindingDrift(artifact, deps.personas)
  if (drifted !== null) {
    deps.onCounter?.('retest.prove_script.role_binding_drift')
    return settle({ verdict: 'inconclusive', reasonCode: 'role_binding_drift', settled: null })
  }
  const allowedOrigins = deps.allowedOrigins ?? [artifact.targetOrigin]
  const host = createCodingProveHost({
    runId: deps.runId,
    targetOrigin: artifact.targetOrigin,
    allowedOrigins: allowedOrigins.includes(artifact.targetOrigin)
      ? allowedOrigins
      : [artifact.targetOrigin, ...allowedOrigins],
    send: deps.send,
    personas: deps.personas,
    evidence: deps.evidence,
    getRoleDenialWitnesses: deps.getRoleDenialWitnesses,
    kernel: deps.kernel,
    endSession: deps.endSession,
    // A Gate-6 trial lab has no run canary broker: an OOB-rule retest settles glue (`inconclusive`), never `fixed`.
    oobCustody: { kind: 'unavailable', reason: 'gate6_retest_no_oob_broker' },
    // A persisted artifact replays its recorded `rolePremise`; it never re-verifies a source guard anchor.
    guardAnchors: { kind: 'unavailable', reason: 'gate6_retest_replays_recorded_premise' },
    // Source-attested witnesses (signed-URL handler) re-attest over the lab's current workspace, as at confirmation.
    sourceRepo: deps.sourceRepo,
    kernelSnapshots: { kind: 'unavailable', reason: 'gate6_retest_no_kis_store' },
    // A Gate-6 retest replays brokered HTTP only: `kovo.browser` / `kovo.ws` fail closed with these reasons.
    browserPort: { kind: 'unavailable', reason: 'gate6_retest_no_rendered_browser' },
    sendWebsocket: { kind: 'unavailable', reason: 'gate6_retest_no_websocket_transport' },
    // One sequential script per retest host and no round lease on the trial broker: its brokered send admits every hop
    // on the broker's own per-hop origin quiesce lease (no `leaseToken`), and fact-log quiescence still gates settlement.
    originQuiesce: { kind: 'unavailable', reason: 'gate6_retest_per_hop_broker_quiesce' },
    // The trial lab hands no sentinel mount over: a `file_boundary` retest fails closed (`inconclusive`), never planting a
    // host temp file the containerized trial build cannot reach (an unreachable sentinel would read as a false `fixed`).
    fsSentinels: { kind: 'unavailable', reason: 'gate6_retest_no_lab_fs_sentinel_mount' },
    ...(deps.onCounter ? { onCounter: deps.onCounter } : {}),
  })
  if (!host.routesOracle(artifact.oracle)) {
    return settle({ verdict: 'inconclusive', reasonCode: 'oracle_not_routable', settled: null })
  }
  const { outcome } = await host.runProofScriptDecisive({
    oracle: artifact.oracle,
    script: artifact.scriptSource,
    hypothesis: `Gate-6 retest of ${artifact.oracle}`,
    ...(artifact.mode !== null ? { mode: artifact.mode } : {}),
    ...(artifact.targetPath !== null ? { targetPath: artifact.targetPath } : {}),
    ...(artifact.roleBindings.rolePremise
      ? { rolePremise: artifact.roleBindings.rolePremise }
      : {}),
    ...(artifact.args ? { args: artifact.args } : {}),
    ...(deps.timeoutMs !== undefined ? { timeoutMs: deps.timeoutMs } : {}),
  })
  return settle({ ...classifySettled(outcome), settled: outcome })
}

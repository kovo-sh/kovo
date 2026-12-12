/**
 * `ExecVerifier` replay layer (split from `exec-verify.ts`): replay-runner parameters, canary
 * listener arming, confirmed-replay persistence, finding demotion/restoration and the zero-LLM
 * dynamic retest job. `ExecVerifier` (the facade's most-derived class) keeps the replay-spec and
 * baseline verification jobs plus the OOB carrier and capability-vault run state.
 */
import type { Finding } from '../../../domain.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import type { BrokerExchangeResult, Grant } from '../../boundary/transport/broker.ts'
import { redact } from '../../redact.ts'
import { isPatchTrialActive, withLabExclusiveLease } from '../../runtime/lab/lab-exclusive-lease.ts'
import { LinuxWorkerBackend } from '../../runtime/sandbox/worker-backend.ts'
import { findings } from '../../storage/schema.ts'
import type { Assignment, ReplaySpecRow, Run, Store } from '../../store.ts'
import { retestReplaySpec } from '../replay/replay-verifier.ts'
import type { ExecVerifyHost } from './exec-verify.ts'
import {
  ExecServiceModule,
  createExchangeRecorder,
  findFindingRow,
  recordReportedFindingCoverage,
  type ExecActiveJob,
} from './exec-verify-exchange.ts'
import {
  bindConfirmedFindingIdentity,
  type ReplayVerificationResult,
} from './exec-verify-finding-identity.ts'
import {
  demoteFindingAndRestoreDependents,
  restoreSupersededFindings,
} from './exec-verify-finding-store.ts'

type Active = ExecActiveJob

/** Carry the prior finding's immutable identity onto `updated`; a field absent on the prior stays absent. */
function withPriorIdentity(updated: Finding, prior: Finding): Finding {
  const { cwe: _cwe, category: _category, fingerprintHash: _fingerprint, ...rest } = updated
  return {
    ...rest,
    ...(prior.cwe !== undefined ? { cwe: prior.cwe } : {}),
    origin: prior.origin,
    title: prior.title,
    ...(prior.category !== undefined ? { category: prior.category } : {}),
    ...(prior.fingerprintHash !== undefined ? { fingerprintHash: prior.fingerprintHash } : {}),
  }
}

export abstract class ExecVerifierReplay extends ExecServiceModule<ExecVerifyHost> {
  protected persistReplayConfirmation(
    run: Run,
    assignment: Assignment,
    findingRow: Pick<typeof findings.$inferSelect, 'id' | 'assetId' | 'finding'>,
    spec: DeclarativeReplaySpec,
    specRowId: string,
    origins: string[],
    updatedFinding: Finding,
    result: ReplayVerificationResult,
    finalStatus: Finding['status'],
    cancelSiblingStepId?: string | null,
  ): void {
    // H-18: If the finding is already runtime_confirmed, preserve its immutable core identity
    // (CWE, origin, title, category, fingerprintHash); otherwise bind identity strictly to the
    // confirming spec & receipt before persisting.
    const alreadyRuntimeConfirmed = findingRow.finding.status === 'confirmed'
    const boundFinding = alreadyRuntimeConfirmed
      ? withPriorIdentity(updatedFinding, findingRow.finding)
      : bindConfirmedFindingIdentity(updatedFinding, spec, result)
    this.storage.upsertChainFinding(run, findingRow.assetId, boundFinding, specRowId, origins)
    recordReportedFindingCoverage(
      this.storage,
      run,
      assignment.id,
      boundFinding.origin,
      boundFinding.category ?? spec.category,
      `${finalStatus === 'static_verified' ? 'Static verified' : 'Confirmed'}: ${boundFinding.title}`,
      findingRow.id,
      (r, o) => this.host.permitted(r, o),
    )
    if (cancelSiblingStepId !== undefined)
      this.host.cancelSiblingTrialsOnConfirmation(run, cancelSiblingStepId, findingRow.id)
  }

  protected async ensureCanaryListenerForSpec(spec: DeclarativeReplaySpec): Promise<void> {
    if (
      (spec.kind === 'rce_proof' && spec.proofMode === 'oob_canary') ||
      this.host.isCanaryListenerConfigured()
    ) {
      await this.canaryBroker
        .startListener({ enableDns: this.host.isCanaryDnsConfigured() })
        .catch(() => undefined)
    }
  }

  protected baseReplayRunnerParams(
    spec: DeclarativeReplaySpec,
    runId: string,
    assignmentId: string,
    grant: Grant,
    signal: AbortSignal,
    reposDir: string | undefined,
    onExchange: (ex: BrokerExchangeResult) => string,
  ) {
    return {
      spec,
      broker: this.broker,
      browser: this.browser,
      canaryBroker: this.canaryBroker,
      backend: this.backend,
      ...(reposDir !== undefined ? { reposDir } : {}),
      grant,
      signal,
      storage: this.storage,
      runId,
      assignmentId,
      onExchange,
    }
  }

  // --- Phase 3b: agent script proofs (v7 M5) ---------------------------------

  /**
   * The Layer-3 script path needs a backend that can open an air-gapped session with the attempt's
   * verification RPC directory mounted. A replay-only backend (local-jq) must keep the declarative
   * compilers instead of exposing a script tool that can never run.
   */
  backendSupportsVerifyScript(): boolean {
    return this.backend instanceof LinuxWorkerBackend
  }

  /**
   * R3-H-13: Restore any findings previously superseded by `findingId` whenever `findingId` transitions to a non-confirmed status;
   * each restored chain row re-dedups at the store chokepoint (incl. the W2-P2 quotient) and re-collapses onto any other confirmed canonical finding.
   */
  protected restoreSupersededDependents(run: Run, findingId: string): string[] {
    return restoreSupersededFindings(this.storage, run, findingId)
  }

  /**
   * R3-H-13: Single authoritative path for transitioning a finding to a non-confirmed status
   * (`inconclusive` or `dismissed`) and unconditionally restoring any superseded dependents.
   */
  protected demoteFindingToNonConfirmed(
    run: Run,
    findingId: string,
    patch: Parameters<Store['updateProposedFinding']>[2],
  ): string[] {
    return demoteFindingAndRestoreDependents(this.storage, run, findingId, patch)
  }

  async runRetestJob(job: Active) {
    const run = this.host.check(job)
    const findingId = job.assignment.stepId
    if (!findingId) throw new Error('Retest worker missing finding reference.')
    const findingRow = findFindingRow(this.storage, run.id, findingId)
    if (!findingRow?.replaySpecId) throw new Error('Finding has no Declarative Replay Spec.')
    const specRow: ReplaySpecRow = this.storage.getReplaySpec(run.id, findingRow.replaySpecId)
    const permittedAtAdmission = this.host.approvedOriginsSet(run)
    const { grant, secrets, currentSecrets } = this.host.buildGrant(job, run, permittedAtAdmission)

    await this.ensureCanaryListenerForSpec(specRow.spec)

    const { reposDir } = this.host.projectReposMount(run.projectId)
    const persistedProof = this.storage.replaySpecProof(run.id, specRow.id)
    const hasHostTrustedEnvelope =
      findingRow.provenance === 'floor' ||
      Boolean(persistedProof && persistedProof.verdict === 'confirmed')
    const retestParams = {
      ...this.baseReplayRunnerParams(
        specRow.spec,
        run.id,
        job.assignment.id,
        grant,
        job.controller.signal,
        reposDir,
        createExchangeRecorder(this.storage, () => run, job.assignment.id, currentSecrets),
      ),
      envelopeTrust: hasHostTrustedEnvelope ? ('host_persisted' as const) : ('untrusted' as const),
      // C42: the finding's persisted prove artifact (when present) is the retest's executable proof.
      findingId: findingRow.id,
    }
    // B5 P0-1: a Gate-6 patch trial serves UNCOMMITTED patched code until its rollback completes; serialize behind
    // the run's lab exclusivity lease so Verify-Fix can never record `fixed` against a temporary trial patch.
    if (isPatchTrialActive(run.id)) {
      this.storage.event(
        run.id,
        'verify_fix.retest_waiting_on_patch_trial',
        'Verify Fix retest queued behind an in-flight patch trial',
        { findingId, assignmentId: job.assignment.id },
      )
    }
    // c58 M6: a grant-scoped loopback remap (restarted lab on a new port) rides on the grant itself; record it so a
    // retest that dialed a physical origin other than the recorded one is never silent.
    if (grant.originRemap) {
      this.storage.event(
        run.id,
        'verify_fix.retest_origin_remapped',
        'Verify Fix retest replays onto a remapped lab origin',
        {
          findingId,
          assignmentId: job.assignment.id,
          logicalOrigin: grant.originRemap.logicalOrigin,
          physicalOrigin: grant.originRemap.physicalOrigin,
        },
      )
    }
    const retestRes = await withLabExclusiveLease(
      run.id,
      'verify_fix_retest',
      async () => await retestReplaySpec(retestParams),
      job.controller.signal,
    )
    const retestEvidence = retestRes.replay.evidencePayload

    const current = this.storage.run(run.id)
    this.storage.transaction(
      () => {
        const secretsList = currentSecrets()
        const cleanObserved = redact(retestRes.replay.outcome.observed, secretsList)
        const ev = this.storage.addArtifact(
          current,
          job.assignment,
          'replay',
          `Verify Fix retest · ${findingRow.finding.title}`,
          JSON.stringify(
            {
              findingId,
              replaySpecId: specRow.id,
              verdict: retestRes.verdict,
              outcome: retestRes.replay.outcome,
              exchangeIds: retestRes.replay.exchangeIds,
              evidenceSha256: retestRes.replay.evidenceSha256,
              controlLeg: retestEvidence.controlLeg ?? null,
              originRemap: retestEvidence.originRemap ?? null,
            },
            null,
            2,
          ),
          'retest:' + job.assignment.id,
          secretsList,
        )
        const summary = `${retestRes.verdict}: ${cleanObserved}`
        this.storage.recordRetestRun(
          current,
          findingId,
          specRow.id,
          retestRes.verdict,
          summary,
          [ev.id],
          retestRes.replay.exchangeIds,
        )
        this.host.completeWorker(
          job.assignment,
          current,
          `Verify Fix verdict: ${retestRes.verdict}`,
          [ev.id],
          undefined,
          secretsList,
        )
        this.storage.message(
          current.id,
          current.coordinatorId,
          'kovo',
          `Verify Fix retest for "${findingRow.finding.title}": ${retestRes.verdict}. ${cleanObserved}`,
          undefined,
          undefined,
          secretsList,
        )
      },
      { behavior: 'immediate' },
    )
  }
}

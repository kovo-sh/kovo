import type { AccessPolicySnapshot } from '../../../access-policy.ts'
import {
  responseCheckIds,
  type AssessmentCheckId,
  type CheckCoverage,
  type ResponseCheckId,
} from '../../../domain.ts'
import { accessPolicyReviews } from '../../access-policy-checks.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import { checkCoverage, readComparisons, verificationCommand } from '../../evidence-checks.ts'
import {
  type ExecAdmittedJob,
  type ExecCapture,
  type ExecCoreServices,
  type ExecReviewInput,
} from './exec-verify-exchange.ts'
import { proofReceiptMode } from '../../kernel/support/replay-envelope-guard.ts'
import { type NamedSecret } from '../../redact.ts'
import { responseReview } from '../../response-checks.ts'
import { assessmentAssignments, type Assignment, type Run } from '../../store.ts'
import { selectBaselineFindingRow, upsertBaselineFinding } from './exec-verify-finding-store.ts'
import { ExecVerifierReplay } from './exec-verify-replay.ts'

type Active = ExecAdmittedJob
type Capture = ExecCapture
type ReviewInput = ExecReviewInput

export interface ExecVerifyHost extends ExecCoreServices {
  approvedOriginsSet: (run: Run) => Set<string>
  permitted: (run: Run, origin: string) => boolean
  check: (job: Active) => Run
  buildGrant: (
    job: Active,
    run: Run,
    permittedAtAdmission: ReadonlySet<string>,
  ) => { grant: Grant; secrets: NamedSecret[]; currentSecrets: () => NamedSecret[] }
  projectReposMount: (projectId: string) => { reposDir?: string; mountedRepos: string[] }
  isCanaryDnsConfigured: () => boolean
  isCanaryListenerConfigured: () => boolean
  completeWorker: (
    worker: Assignment,
    run: Run,
    outcome: string,
    evidenceIds: string[],
    checks?: CheckCoverage[],
    secrets?: readonly NamedSecret[],
  ) => void
}

/**
 * Effective proof-receipt mode recorded in `run.effective_config` telemetry: the validated
 * `KOVO_PROOF_RECEIPT` mode, or its normalized raw value when validation rejects it.
 */
export function effectiveProofReceiptMode(
  env: Readonly<Record<string, string | undefined>>,
): string {
  try {
    return proofReceiptMode(env)
  } catch {
    return (env.KOVO_PROOF_RECEIPT ?? 'strict').trim().toLowerCase() || 'strict'
  }
}

export class ExecVerifier extends ExecVerifierReplay {
  async verifyBaselineJob(job: Active) {
    const run = this.host.check(job)
    const asset = run.candidates.find(c => c.id === job.assignment.assetId)
    if (!asset) {
      this.host.completeWorker(job.assignment, run, 'Host is no longer in run inventory.', [])
      return
    }
    const { analysis } = assessmentAssignments(
      this.storage.workerList(run.id),
      asset.id,
      run.goalRevision,
    )
    const ready = analysis?.status === 'complete' ? analysis : undefined
    const selected: readonly AssessmentCheckId[] =
      run.reviewPlan?.status === 'ready' ? run.reviewPlan.checks : responseCheckIds
    const responseChecks = selected.filter(id => id !== 'access-policy') as ResponseCheckId[]
    const includesAccess = selected.includes('access-policy')

    const response: ReviewInput | undefined = responseChecks.length
      ? (() => {
          const stored = ready ? this.storage.assignmentObservation(ready.id) : undefined
          const record = stored
            ? (JSON.parse(this.storage.artifact(run.id, stored.id).content) as Capture)
            : undefined
          const origins =
            ready && record?.observation
              ? [
                  ...new Set([
                    record.observation.origin,
                    record.observation.finalOrigin,
                    ...this.storage.brokerOrigins(ready),
                  ]),
                ]
              : []
          const authorized = origins.every(origin => this.host.permitted(run, origin))
          const observation = authorized ? record?.observation : null
          const note = authorized
            ? record?.note
            : 'The saved observation includes a host outside the current approval.'
          if (authorized) for (const origin of origins) job.origins.add(origin)
          return {
            artifactId: authorized ? stored?.id : undefined,
            reviews: responseReview(observation, note, responseChecks),
          }
        })()
      : undefined

    const access: ReviewInput | undefined = includesAccess
      ? (() => {
          const stored = ready
            ? this.storage.assignmentEvidence(ready.id, 'access-policy')
            : undefined
          const record = stored
            ? (JSON.parse(this.storage.artifact(run.id, stored.id).content) as {
                origin: string
                snapshot: AccessPolicySnapshot | null
              })
            : undefined
          const snapshot =
            record?.origin === asset.origin && record.snapshot?.origin === asset.origin
              ? record.snapshot
              : undefined
          return {
            artifactId: record?.origin === asset.origin ? stored?.id : undefined,
            reviews: accessPolicyReviews(snapshot),
            policy: snapshot,
          }
        })()
      : undefined

    const inputs = [response, access].filter((i): i is ReviewInput => i !== undefined)
    const responseComparisons =
      response?.reviews.flatMap(r => (r.comparison ? [r.comparison] : [])) ?? []
    const accessComparisons =
      access?.reviews.flatMap(r => (r.comparison ? [r.comparison] : [])) ?? []
    const comparisons = [...responseComparisons, ...accessComparisons]
    const payload = { response: responseComparisons, access: access?.policy ?? null }
    const reposDir = this.requireSourceDir(run)
    const result = comparisons.length
      ? await this.backend.run(
          {
            assignmentId: job.assignment.id,
            files: [{ name: 'verification-input.json', content: JSON.stringify(payload) }],
            command: verificationCommand,
            outputs: ['verification.json'],
          },
          job.controller.signal,
          { reposDir, runId: run.id },
        )
      : undefined

    const outcomes = readComparisons(
      result?.exitCode === 0 ? result.outputs['verification.json'] : undefined,
      comparisons,
    )
    const verified = inputs.flatMap(({ artifactId, reviews }) =>
      reviews.map(review => ({ artifactId, review, coverage: checkCoverage(review, outcomes) })),
    )
    const checks = verified.map(item => item.coverage)
    const current = this.host.check(job)
    const assessed = checks.filter(check => check.status === 'met' || check.status === 'gap').length
    const gaps = checks.filter(check => check.status === 'gap').length
    const outcome = assessed
      ? `${assessed} checks verified · ${gaps === 1 ? '1 gap' : gaps + ' gaps'}`
      : 'Inconclusive: ' + (checks[0]?.reason ?? 'No checks evaluated.')

    this.storage.transaction(
      () => {
        const title = includesAccess
          ? responseChecks.length
            ? 'Evidence verification'
            : 'Access policy verification'
          : 'Response policy verification'
        const ev = this.storage.addArtifact(
          current,
          job.assignment,
          'verification',
          title,
          JSON.stringify(
            {
              origin: asset.origin,
              inputEvidence: inputs.flatMap(i => (i.artifactId ? [i.artifactId] : [])),
              checks,
              comparisons,
              accessRecord: access?.artifactId,
              command: result ? verificationCommand : undefined,
              exitStatus: result?.exitCode,
              interpreter: result ? 'just-bash 3.6.1' : undefined,
            },
            null,
            2,
          ),
          'verification',
        )
        for (const { artifactId, review, coverage } of verified) {
          const links = artifactId ? [artifactId, ev.id] : [ev.id]
          const earlier = selectBaselineFindingRow(this.storage, current, asset, review)
          if (coverage.status === 'gap')
            upsertBaselineFinding(
              this.storage,
              current,
              asset,
              review,
              'needs_review',
              coverage.reason,
              links,
              earlier?.id,
            )
          else if (coverage.status === 'inconclusive' && (earlier || review.rule.id === 'hsts')) {
            upsertBaselineFinding(
              this.storage,
              current,
              asset,
              review,
              'inconclusive',
              coverage.reason,
              links,
              earlier?.id,
            )
          } else if (earlier)
            upsertBaselineFinding(
              this.storage,
              current,
              asset,
              review,
              'dismissed',
              coverage.reason,
              links,
              earlier.id,
            )
        }
        this.host.completeWorker(job.assignment, current, outcome, [ev.id], checks)
      },
      { behavior: 'immediate' },
    )
  }
}

/**
 * SYNTHETIC: a claim that the repository's own policy text excuses an access, asked of the fresh-context span-claim check the
 * way the policy lookup of a confirmed finding asks it (`tier1-policy-disclaimer-pass.ts`). The tests of that check's
 * machinery (reads, retries, output limits, shortened bodies) run on it.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { Phase2AbortSignal } from '../../src/server/core/lifecycle/phase-signals.ts'
import { liveHostRuntime, type HostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { UNRECORDED_REVIEW } from '../../src/server/observability/post-loop-review.ts'
import { UNWATCHED_FACT_CHECK } from '../../src/server/observability/post-loop-verdict-records.ts'
import { bindPinnedRepoReviewer } from '../../src/server/orchestration/pinned-repo-reviewer.ts'
import { TIER2_JUDGED_EVENT } from '../../src/server/orchestration/run-session-judged.ts'
import { judgedSpanClaimMessagesOf } from '../../src/server/orchestration/run-session-span-claims.ts'
import { projectReposDir } from '../../src/server/remediation/github-repo-sync-api.ts'
import type { ResolvedModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import { defenseCaseDocOf } from '../../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../../src/server/verify/policy-corroboration/host-draw.ts'
import { releaseRepoIntake } from '../../src/server/verify/policy-corroboration/intake-pin.ts'
import {
  pinRepoIntake,
  type VerifiedPolicyDisclaimerSpan,
} from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  spanClaimProbeOf,
  type SpanClaimCheckEnd,
  type SpanClaimCheckInput,
  type SpanClaimFinding,
  type SpanClaimProbe,
} from '../../src/server/verify/policy-corroboration/span-claim-check.ts'
import type { KernelInputSnapshotV1 } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { livePhase2Signal } from './branded-seams.ts'
import { stripped, type closeScan } from './close-scan.ts'
import { backendOf } from './post-loop-close.ts'
import { ROTATE } from './review-lead-premise-fixture.ts'
import { BARE_PROBE } from './review-offer.ts'

export const POLICY_BOUNDARY = 'Key rotation by any signed-in member is intentional'
const POLICY_PATH = 'SECURITY.md'
const POLICY_TEXT = `# Trust model\n\n${POLICY_BOUNDARY}\nand not a security boundary.\n`

/** The report arguments and the finding of a check that holds the disclaimer verified. */
export const DISCLAIMS = {
  verdict: 'consistent',
  disclaimedBoundaryQuote: POLICY_BOUNDARY,
} as const
export const DISCLAIMED = {
  kind: 'consistent',
  disclaimedBoundaryQuote: POLICY_BOUNDARY,
} as const satisfies SpanClaimFinding

const POLICY_SPAN = {
  ...{ spanId: 'policy', path: POLICY_PATH, startLine: 3, endLine: 3, commitSha: 'c'.repeat(40) },
  ...{ fileSha256: 'f'.repeat(64), spanSha256: 's'.repeat(64), text: POLICY_BOUNDARY },
} as VerifiedPolicyDisclaimerSpan

export type DisclaimerInput = SpanClaimCheckInput

/** One check's input, without a run. */
export const disclaimerInputOf = (over: Partial<DisclaimerInput> = {}): DisclaimerInput => ({
  kind: 'policy_disclaimer_acquittal',
  review: { kind: 'sealed_effect', probe: BARE_PROBE },
  violationCase: 'Any member is served.',
  steelmanDefense: 'The policy text allows it.',
  addressedDenials: [],
  citedSpans: [],
  policySpans: [POLICY_SPAN],
  ...over,
})

/** Commits `files` beside the policy text in the scan's repository, before the run is closed. */
export function commitPolicyText(
  s: Awaited<ReturnType<typeof closeScan>>,
  files: Readonly<Record<string, string>> = {},
): void {
  const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
  const repo = join(root, 'acme', 'app')
  for (const [path, text] of Object.entries({ [POLICY_PATH]: POLICY_TEXT, ...files })) {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['add', '-f', '.'],
    ['commit', '-qm', 'documents'],
  ])
    execFileSync('git', ['-C', repo, ...identity, ...args], { stdio: 'ignore' })
}

/** The probe of the case `snapshot` records, as the policy lookup of a confirmed finding reads it. */
export function checkedProbeOf(snapshot: KernelInputSnapshotV1): SpanClaimProbe {
  const probe = spanClaimProbeOf(
    defenseCaseDocOf({
      lead: { method: 'POST', pathTemplate: ROTATE },
      ...{ snapshot, secrets: [], observedDenials: [] },
      draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
    }),
  )
  assert.ok(probe !== null)
  return probe
}

/**
 * What the production check settles about one claim on the case of `snapshot`, over the real reviewer pool behind `profile`
 * and the scan's own git intake. Only the model is scripted.
 */
export async function checkLive(
  s: Awaited<ReturnType<typeof closeScan>>,
  profile: ResolvedModelProfile,
  {
    snapshot = stripped(),
    claims = {},
    runtime = liveHostRuntime,
    signal = livePhase2Signal(),
  }: {
    readonly snapshot?: KernelInputSnapshotV1
    readonly claims?: Partial<DisclaimerInput>
    readonly runtime?: HostRuntime
    readonly signal?: Phase2AbortSignal
  } = {},
): Promise<SpanClaimCheckEnd> {
  const opened = s.open('ahead', undefined, { backend: backendOf(() => ''), profiles: [profile] })
  const session = Object.create(opened, {
    graph: { value: Object.create(opened.graph, { runtime: { value: runtime } }) },
  }) as typeof opened
  const pin = await pinRepoIntake(opened.repoDir!, opened.intakeSnapshotParent, signal)
  assert.ok(pin.kind === 'pinned')
  const reviewer = bindPinnedRepoReviewer({
    ...{ session, config: { kind: 'run_pool' }, repo: pin.repo, leadCount: 1, signal },
    ...{ deadlineMs: Date.now() + 600_000, maxWallMs: 600_000 },
    ...{ expireWallIfDue: () => undefined, timeline: UNRECORDED_REVIEW },
    ...{ reviewerId: 'policy-check', sandboxCloseFailedEvent: 'policy.check.close_failed' },
  })
  assert.ok(reviewer.kind !== 'unavailable')
  try {
    const review = { kind: 'sealed_effect', probe: checkedProbeOf(snapshot) } as const
    return await reviewer
      .spanClaimsOf(judgedSpanClaimMessagesOf)
      .verify(disclaimerInputOf({ review, ...claims }), signal, UNWATCHED_FACT_CHECK)
  } finally {
    await reviewer.close()
    releaseRepoIntake(pin)
  }
}

/** The outcome counts of the one pass, settled or failed. */
export function outcomesOf(s: Awaited<ReturnType<typeof closeScan>>): unknown {
  const ended: readonly string[] = [TIER2_JUDGED_EVENT.settled, TIER2_JUDGED_EVENT.failed]
  const ends = s.storage.eventsAfter(s.runId, 0).filter(e => ended.includes(e.kind))
  assert.equal(ends.length, 1)
  return ends[0]!.detail['outcomes']
}

/**
 * SYNTHETIC: an acquittal that rests on the repository's own policy text. It is the one review that still asks the
 * fresh-context span-claim check about a recorded probe, so the tests of that check's shared machinery (reads, retries,
 * output limits, shortened bodies, records) run on it.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { TIER2_JUDGED_EVENT } from '../../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../../src/server/remediation/github-repo-sync-api.ts'
import type { AttorneyInvocation } from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import type { VerifiedPolicyDisclaimerSpan } from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import type {
  SpanClaimCheckInput,
  SpanClaimFinding,
} from '../../src/server/verify/policy-corroboration/span-claim-check.ts'
import { ACQUITS, type closeScan } from './close-scan.ts'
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

/** How a run ends when the check held the text, and when it withheld it. */
export const TEXT_HELD = { 'abstain.label_intentionally_open': 1 }
export const TEXT_REFUSED = { 'abstain.acquittal_policy_disclaimer_unverified': 1 }

const POLICY_SPAN = {
  ...{ spanId: 'policy', path: POLICY_PATH, startLine: 3, endLine: 3, commitSha: 'c'.repeat(40) },
  ...{ fileSha256: 'f'.repeat(64), spanSha256: 's'.repeat(64), text: POLICY_BOUNDARY },
} as VerifiedPolicyDisclaimerSpan

export type DisclaimerInput = Extract<SpanClaimCheckInput, { kind: 'policy_disclaimer_acquittal' }>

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

/** An acquittal that cites the committed policy text. */
export function acquitsByPolicy(patch: object = {}): AttorneyInvocation & { kind: 'submitted' } {
  assert.ok(ACQUITS.kind === 'submitted')
  const policyDisclaimerCitations = [{ path: POLICY_PATH, startLine: 3, endLine: 4 }]
  return {
    ...ACQUITS,
    args: { ...(ACQUITS.args as object), policyDisclaimerCitations, ...patch },
  }
}

/** The outcome counts of the one pass, settled or failed. */
export function outcomesOf(s: Awaited<ReturnType<typeof closeScan>>): unknown {
  const ended: readonly string[] = [TIER2_JUDGED_EVENT.settled, TIER2_JUDGED_EVENT.failed]
  const ends = s.storage.eventsAfter(s.runId, 0).filter(e => ended.includes(e.kind))
  assert.equal(ends.length, 1)
  return ends[0]!.detail['outcomes']
}

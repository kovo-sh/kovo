/** A Tier 3 verdict minted by the real host gate (`settleSourceEvidencedVerdict`) over one verified span. */
import assert from 'node:assert/strict'
import {
  settleSourceEvidencedVerdict,
  type SettledSourceEvidence,
  type SourceEvidenceIntakeRef,
} from '../../src/server/verify/source-evidence/verdict.ts'

export function mintSourceEvidence(
  intake: SourceEvidenceIntakeRef,
  vulnerabilityCase: string,
): SettledSourceEvidence {
  const citation = { path: 'src/routes/webhooks.ts', startLine: 42, endLine: 68 }
  const commitSha = 'c'.repeat(40)
  const settled = settleSourceEvidencedVerdict({
    intake,
    vulnClass: 'authz',
    intakeCommitSha: commitSha,
    packetSha256: 'b'.repeat(64),
    outcome: {
      kind: 'replied',
      reply: {
        vulnerabilityCase,
        steelmanDefense: 'A gateway could verify the signature upstream.',
        guardCheckTrace: 'app.ts mounts no middleware on this route.',
        missingRuntimeProofReason: 'The provider secret is not configured in this environment.',
        label: 'SOURCE_EVIDENCED_DEFECT',
        citations: [citation],
      },
      checks: [
        {
          kind: 'verified',
          span: {
            ...citation,
            spanId: 'span-t3',
            commitSha,
            fileSha256: 'f'.repeat(64),
            spanSha256: 'e'.repeat(64),
            text: 'accounts.update(req.body.accountId)',
          },
        },
      ],
      spanClaim: { kind: 'consistent' },
    },
  })
  if (settled.kind !== 'source_evidenced') assert.fail(`abstained: ${settled.reason}`)
  return settled.verdict
}

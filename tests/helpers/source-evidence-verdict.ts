/** A Tier 3 verdict minted by the real host gate (`settleSourceEvidencedVerdict`) over one verified span. */
import { repoPath } from './branded-seams.ts'
import assert from 'node:assert/strict'
import {
  settleSourceEvidencedVerdict,
  type SettledSourceEvidence,
  type SourceEvidenceIntakeRef,
} from '../../src/server/verify/policy-corroboration/tier3-verdict-mint.ts'

export function mintSourceEvidence(
  intake: SourceEvidenceIntakeRef,
  vulnerabilityCase: string,
): SettledSourceEvidence {
  const citation = { path: 'src/routes/webhooks.ts', startLine: 42, endLine: 68 }
  const commitSha = 'c'.repeat(40)
  const settled = settleSourceEvidencedVerdict({
    intake,
    vulnClass: 'authz',
    premise: { scope: 'access_control', operation: { kind: 'decoded', effect: 'write' } },
    unproved: 'No HTTP exchange was recorded for this claim.',
    intakeCommitSha: commitSha,
    packetSha256: 'b'.repeat(64),
    outcome: {
      kind: 'replied',
      reply: {
        violationCase: vulnerabilityCase,
        steelmanDefense: 'A gateway could verify the signature upstream.',
        platformGlobalAuthority: 'none',
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        label: 'EXPLICIT_RESTRICTION_VIOLATED',
        // One span shows both: a check on this path that is misapplied.
        citations: [{ ...citation, role: 'restriction' }],
      },
      checks: [
        {
          kind: 'verified',
          span: {
            ...citation,
            path: repoPath(citation.path),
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

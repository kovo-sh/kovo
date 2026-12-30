/**
 * `forced_session_invalidation` (a request that ends another user's session) is reported as its own class: CWE-613,
 * Medium, and wording about a terminated session, never as `auth_bypass` (CWE-287, High, "crafted header"). Pure, < 1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { cweOfJudgedClass } from '../src/server/app/export/judged-lead-cwe.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { deriveVerifiedCvss31 } from '../src/server/verify/cvss-v31.ts'
import {
  agentProofAttribution,
  cweFamilyForReceiptClass,
} from '../src/server/verify/inline/exec-verify-finding-identity.ts'
import {
  factScopeOf,
  reviewedContractOf,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { lookupVulnTaxonomy } from '../src/vuln-taxonomy.ts'

const FSI = 'forced_session_invalidation'

describe('forced_session_invalidation taxonomy', () => {
  it('is the class its route settles under, and resolves to its own CWE-613 entry', () => {
    assert.equal(resolveOracleRoute(FSI)?.kernelVulnClass, FSI)
    const entry = lookupVulnTaxonomy(FSI)
    assert.equal(entry?.id, FSI)
    assert.equal(entry.canonicalCwe, 'CWE-613')
    assert.deepEqual(entry.cweFamily, ['CWE-613'])
    assert.equal(entry.owaspCategory, 'auth-identity')
    // The scope its `nonAuthz` route already gives every review of this class.
    assert.equal(entry.reviewScope, 'not_access_control')
    assert.equal(factScopeOf(FSI), entry.reviewScope)
    assert.equal(reviewedContractOf(FSI), FSI)
    assert.equal(cweFamilyForReceiptClass(FSI).cwe, 'CWE-613')
    assert.equal(cweOfJudgedClass(FSI), 'CWE-613')
  })

  it('describes a terminated session, not a sign-in bypass', () => {
    const { label, impact, remediation } = agentProofAttribution(FSI)
    const bypass = agentProofAttribution('auth_bypass')
    assert.equal(label, 'forced session termination')
    assert.match(impact, /ended another user’s active session/)
    assert.match(remediation, /session/)
    assert.doesNotMatch(`${label} ${impact} ${remediation}`, /bypass|crafted|header/i)
    assert.notEqual(impact, bypass.impact)
    assert.notEqual(remediation, bypass.remediation)
  })

  it('scores Medium for every actor the kernel confirms, on any method and tenancy', () => {
    for (const [actorTier, score] of [
      ['unauthenticated', 6.5],
      ['low_privilege', 5.4],
    ] as const)
      for (const method of ['GET', 'POST'])
        for (const crossTenant of [false, true]) {
          const cvss = deriveVerifiedCvss31({ vulnClass: FSI, method, actorTier, crossTenant })
          assert.equal(cvss?.severity, 'medium', `${actorTier} ${method}`)
          assert.equal(cvss.score, score, `${actorTier} ${method}`)
          assert.equal(cvss.components.C, 'N')
        }
  })

  it('leaves auth_bypass and credential_redemption on the High / CWE-287 class', () => {
    assert.equal(resolveOracleRoute('credential_redemption')?.kernelVulnClass, 'auth_bypass')
    assert.equal(lookupVulnTaxonomy('auth_bypass')?.canonicalCwe, 'CWE-287')
    const bypass = deriveVerifiedCvss31({
      ...{ vulnClass: 'auth_bypass', method: 'POST' },
      ...{ actorTier: 'low_privilege', crossTenant: false },
    })
    assert.equal(bypass?.severity, 'high')
  })
})

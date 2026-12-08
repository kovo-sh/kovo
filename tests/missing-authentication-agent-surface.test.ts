/**
 * CWE-306 `missing_authentication` agent surface contract (<1s, hermetic).
 *
 * The host + kernel auth-state differential already settles CWE-306 end to end; this guard keeps every agent-facing
 * surface (verify_finding dispatch, Mode D recipe, script vulnClass routing, prove handler alias rewrite)
 * steering the LLM to the one shape that can settle it: a Mode D script recording an anonymous sibling guard plus
 * `ctx.prove.isolation({ probePersona: null })`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { scriptProveVulnClass } from '../src/server/engine/tools/verify-finding-script-hint.ts'
import type { MissingAuthenticationRejectCode } from '../src/server/kernel/support/missing-authentication.ts'
import {
  canonicalMissingAuthLabel,
  isMissingAuthClass,
  MISSING_AUTH_NEXT_HINTS,
  missingAuthHintFromReason,
} from '../src/server/verify/compiler/missing-auth-hints.ts'
import { createHostFactLog } from '../src/server/verify/compiler/trace-to-kernel.ts'
import { MISSING_AUTH_PROVE_RECIPE } from '../src/server/verify/script/plain-reproducer-shim.ts'

const SCRIPT =
  "export default async function (ctx) { await ctx.http.get('/api/files/envelope/env_1'); " +
  "await ctx.prove.isolation({ vulnClass: 'missing_authentication', route: '/api/files/upload-pdf', method: 'POST', " +
  "controlPersona: 'alice', probePersona: null }) }"

function deps(seen: string[] = []) {
  return {
    factLog: createHostFactLog(),
    personas: new Map(),
    transport: async () => {
      throw new Error('missing_authentication never uses the choreography transport')
    },
    runScriptProof: async (req: { vulnClass: string }) => {
      seen.push(req.vulnClass)
      return {
        confirmed: false,
        reason:
          'missing_authentication rejected (missing_non_public_premise): no host-recorded credential-free 401/403.',
      }
    },
  }
}

describe('missing_authentication agent surface', () => {
  it('the Mode D recipe teaches the CWE-306 script shape', () => {
    for (const token of [
      'ctx.http.get(',
      'ctx.prove.isolation(',
      'probePersona: null',
      '401/403',
      'multipart',
      'multipart/form-data',
      'Content-Disposition: form-data',
      'filename=',
      'Origin',
      "origin: '<origin:0>'",
      'expectControlDenied: false',
    ])
      assert.ok(MISSING_AUTH_PROVE_RECIPE.includes(token), `recipe names ${token}`)
    assert.ok(
      !MISSING_AUTH_PROVE_RECIPE.includes('scriptRunId'),
      'the recipe never primes a scriptRunId',
    )
  })

  it('scriptProveVulnClass reads ctx.prove.isolation and the legacy access-boundary calls', () => {
    assert.equal(scriptProveVulnClass(SCRIPT), 'missing_authentication')
    for (const call of ['ctx.prove_access_boundary', 'ctx.proveAccessBoundary'])
      assert.equal(
        scriptProveVulnClass(
          `export default async function (ctx) { await ${call}({ route: '/r', vulnClass: 'missing_authentication' }) }`,
        ),
        'missing_authentication',
      )
    assert.equal(
      scriptProveVulnClass(
        'export default async function (ctx) { await ctx.http.get({ vulnClass: "x" }) }',
      ),
      undefined,
    )
  })

  it('oracle missing_authentication: non-script traces get the recipe, script traces route the CWE-306 vulnClass', async () => {
    for (const args of [
      { oracle: 'missing_authentication', exchangeIds: ['ex-1'] },
      { oracle: 'CWE-306', scriptRunId: 'run-1' },
    ]) {
      const out = await executeVerifyFinding(args, {
        ...deps(),
        resolveScriptRun: () => ['ex-1'],
      } as never)
      assert.equal(out.verified, false)
      if (!out.verified) {
        assert.equal(out.failureCode, 'missing_auth_needs_script')
        assert.equal(out.nextHint, MISSING_AUTH_PROVE_RECIPE)
      }
    }
    for (const oracle of ['missing_authentication', 'missing_auth', undefined]) {
      const seen: string[] = []
      const out = await executeVerifyFinding(
        { script: SCRIPT, ...(oracle ? { oracle } : {}) },
        deps(seen) as never,
      )
      assert.deepEqual(seen, ['missing_authentication'], `oracle=${oracle}`)
      assert.equal(out.verified, false)
      if (!out.verified) {
        assert.notEqual(out.failureCode, 'unknown_oracle')
        assert.equal(out.nextHint, MISSING_AUTH_NEXT_HINTS.missing_non_public_premise)
      }
    }
  })

  it('every kernel reject code maps to its hint; foreign reasons map to nothing', () => {
    const codes: MissingAuthenticationRejectCode[] = [
      'missing_arms',
      'probe_denied',
      'probe_not_anonymous',
      'control_not_authenticated',
      'non_mutating_method',
      'operation_mismatch',
      'credential_lifecycle',
      'no_persisted_resource',
      'missing_non_public_premise',
      'publicness',
    ]
    assert.deepEqual(Object.keys(MISSING_AUTH_NEXT_HINTS).sort(), [...codes].sort())
    for (const code of codes) {
      const hint = missingAuthHintFromReason(`missing_authentication rejected (${code}): detail`)
      assert.equal(hint, MISSING_AUTH_NEXT_HINTS[code])
      assert.ok(hint && hint.length > 20)
    }
    for (const code of ['probe_denied', 'credential_lifecycle', 'publicness'] as const)
      assert.match(MISSING_AUTH_NEXT_HINTS[code], /do not retry/)
    assert.match(MISSING_AUTH_NEXT_HINTS.probe_not_anonymous, /probePersona: null/)
    assert.equal(missingAuthHintFromReason('kernel rejected (probe_denied)'), undefined)
    assert.equal(
      missingAuthHintFromReason('missing_authentication rejected (not_a_code): x'),
      undefined,
    )
  })

  it('explicit CWE-306 aliases rewrite to missing_authentication; unauthenticated_* stays untouched', () => {
    for (const alias of [
      'missing_auth',
      'missing_authn',
      'missing_authentication_for_critical_function',
      'cwe-306',
      'CWE_306',
    ])
      assert.equal(canonicalMissingAuthLabel(alias), 'missing_authentication', alias)
    for (const other of ['unauthenticated_access', 'auth_bypass', 'bfla'])
      assert.equal(canonicalMissingAuthLabel(other), other)
    assert.equal(isMissingAuthClass(undefined), false)
  })
})

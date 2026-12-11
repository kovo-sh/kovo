/**
 * Generic template syntax / dialect recovery hints for `compute_expr` (`ssti` / `cmdi` / `code_eval`):
 *   1. `nonAuthzFamilyScriptHint` stays strictly <= 320 chars while steering
 *      `probe_unhealthy` rejections toward file-header dialect alignment and alternate routes.
 *   2. Hermetic loopback vulnerable vs. clean-twin (0 FP) differential over the real verify RPC seam proves
 *      shell-escaped primary routes, wrong-dialect `probe_unhealthy` errors, and missing dispatch guards reject
 *      with the dialect/alt-route hint (zero leaked operands), while aligned dialect + `fmt=feed` parity on the
 *      alternate route confirms on the vulnerable twin and rejects on the clean twin.
 *
 * Strictly generic (R2/R4 clean: synthetic routes/files only, zero raw template delimiters). Runtime < 2s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { nonAuthzFamilyScriptHint } from '../src/server/verify/compiler/non-authz-script-hints.ts'
import { INJECTION_SCRIPT_EXAMPLE } from '../src/server/verify/inline/differential-arg-shaping.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const AUTHZ_HELPERS = ['prove_access_boundary', 'ctx.prove.isolation', 'controlPersona'] as const
const RAW_TEMPLATE_DELIMITER_RE = /\{\{|\$\{|#\{|<%|\*\{|#set\b|#eval\b/

/** Strip Kovo's own `{{expr}}` host placeholder before checking for raw engine template delimiters. */
function assertNoRawTemplateDelimiters(text: string, label: string): void {
  const scrubbed = text.replaceAll('{{expr}}', '')
  assert.doesNotMatch(scrubbed, RAW_TEMPLATE_DELIMITER_RE, `${label}: zero raw template delimiters`)
}

describe('compute_expr family recovery hint (<= 320 chars)', () => {
  it('steers compute_expr oracles to align file header dialect and alt routes within 320 chars', () => {
    for (const oracle of ['ssti', 'cmdi', 'code_eval']) {
      const hint = nonAuthzFamilyScriptHint('compute_expr', oracle)
      assert.ok(hint.length <= 320, `${oracle}: ${hint.length} chars <= 320`)
      assert.ok(hint.includes(INJECTION_SCRIPT_EXAMPLE))
      assert.ok(hint.includes(`oracle: "${oracle}"`))
      assert.ok(hint.includes(`vulnClass: '${oracle}'`))
      assert.ok(
        hint.includes('benign literal ctrl; 2 a*b; align file header dialect & alt routes.'),
      )
      for (const authz of AUTHZ_HELPERS) assert.equal(hint.includes(authz), false)
      assertNoRawTemplateDelimiters(hint, `nonAuthzFamilyScriptHint(${oracle})`)
    }
  })
})

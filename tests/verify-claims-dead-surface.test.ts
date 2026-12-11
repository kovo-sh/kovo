/**
 * BL-VERIFY-CLAIMS-ORPHANS-AND-PROSE guard: the retired verify-RPC orphan cluster (causal
 * fingerprints, dynamic-ID normalizer, script-result parser, SameSite record shim, dead wire
 * constants, and re-exports) stays deleted from `verify-claims.ts`, and `inferInjectionFamily`
 * reads typed signals only (worker-authored prose never selects an injection family).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import * as verifyClaims from '../src/server/verify-claims.ts'

const DELETED_EXPORTS = [
  'causalFingerprints',
  'normalizeDynamic',
  'MAX_DYNAMIC_NORMALIZE_LENGTH',
  'parseVerifyScriptResult',
  'sameSiteFromRecord',
  'compileSafeClaimRegex',
  'VERIFY_NONCE_ENV',
  'VERIFY_RESULT_ENV',
  'VERIFY_RPC_HEADER',
  'VERIFY_NONCE_HEADER',
  'VERIFY_RESULT_MARKER',
  'VERIFY_RPC_CONTAINER_DIR',
  'VERIFY_RPC_CONTEXT_ENV',
  'VERIFY_RPC_CONTEXT_NAME',
  'VERIFY_RPC_SOCKET_ENV',
  'VERIFY_RPC_SOCKET_NAME',
  'VERIFY_RPC_TOKEN_ENV',
  'VERIFY_RPC_TOKEN_NAME',
] as const

test('verify-claims dead surface: retired orphan exports stay deleted', () => {
  const present = DELETED_EXPORTS.filter(name => Object.hasOwn(verifyClaims, name))
  assert.deepEqual(present, [])
  assert.equal(typeof verifyClaims.evaluateClaims, 'function')
  assert.equal(typeof verifyClaims.TranscriptStore, 'function')
  assert.equal(typeof verifyClaims.asRecord, 'function')
})

test('verify-claims dead surface: inferInjectionFamily ignores prose and resolves typed CWE', () => {
  assert.equal(
    verifyClaims.inferInjectionFamily({ title: 'query differential prose only' }, []),
    null,
  )
  assert.equal(
    verifyClaims.inferInjectionFamily(
      { title: 'SQL injection', description: 'command injection via template' },
      [],
    ),
    null,
  )
  assert.equal(verifyClaims.inferInjectionFamily({ cwe: 'CWE-89' }, []), 'sqli')
  assert.equal(
    verifyClaims.inferInjectionFamily({ cwe: 'CWE-78', title: 'SQL injection' }, []),
    'cmdi',
  )
  assert.equal(
    verifyClaims.inferInjectionFamily({ cwe: 'CWE-639', title: 'SQL injection' }, []),
    null,
  )
})

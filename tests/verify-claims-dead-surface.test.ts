/**
 * BL-VERIFY-CLAIMS-ORPHANS-AND-PROSE guard: the retired verify-RPC orphan cluster (causal
 * fingerprints, dynamic-ID normalizer, script-result parser, SameSite record shim, dead wire
 * constants, and re-exports) stays deleted from `verify-claims.ts`, and so does the zero-production-caller
 * structured-claim engine (`evaluateClaims` and its claim helpers) that BL Wave-12 retired from the kernel, and
 * the 512-record evicting `TranscriptStore` (with its `HostFactLog.fromTranscriptStore` rebuild) that
 * systemic-1160ddbd55 retired: race custody reads the sealed `HostFactLog` window instead. Only `asRecord` remains.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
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
  'evaluateClaims',
  'evaluateClaim',
  'evaluateJsonPath',
  'describeMissingEvidence',
  'detectIntermediateStub',
  'inferInjectionFamily',
  'mannWhitneyU',
  'STANDALONE_TERMINAL_IMPACT_HINT',
  'TranscriptStore',
] as const

test('verify-claims dead surface: retired orphan exports stay deleted', () => {
  const present = DELETED_EXPORTS.filter(name => Object.hasOwn(verifyClaims, name))
  assert.deepEqual(present, [])
  assert.equal(typeof verifyClaims.asRecord, 'function')
  assert.equal(Object.hasOwn(HostFactLog, 'fromTranscriptStore'), false)
})

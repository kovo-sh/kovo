/**
 * SDK DevEx S3a (pure, < 5s):
 *   1. rejected `--prove` codes classify on the reject lattice, a rejected outcome renders no `fix:` line unless the
 *      host holds a concrete correction, and it always carries the typed `rejectionFacts`;
 *   2. terminal `evidence_not_in_fact_log` rejections always carry a non-empty actionable hint.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  type RecordedProveExchange,
  rejectedProofOutcome,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { settleTerminalOracle } from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'

describe('reject lattice classes of rejected prove outcomes', () => {
  it('classifies refutations, glue, setup contamination and premise gaps', () => {
    const classes = {
      public_resource: 'refuted',
      same_tenant: 'refuted',
      answer_in_request: 'refuted',
      verify_backend_unavailable: 'glue',
      destructive_payload: 'safety_blocked_destructive',
      throttled_429: 'glue',
      anon_window_tainted: 'flash_suppliable',
      oob_unsupported_class: 'taxonomy_unclassified',
      missing_role_restriction_premise: 'premise_gap',
    } as const
    for (const [code, cls] of Object.entries(classes))
      assert.equal(classifyKernelRejectCode(code), cls, code)
  })

  it('the rendered hint carries no fix: line without a host correction, and typed rejection facts', () => {
    const ex: RecordedProveExchange = {
      exchangeId: 'r:x1',
      seq: 1,
      origin: 'http://127.0.0.1:9',
      method: 'GET',
      path: '/api/a',
      pathAndQuery: '/api/a',
      query: {},
      rawRequestUrl: '/api/a',
      rawRequestHeaders: {},
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: 200,
      responseHeaders: {},
      responseBody: '',
      responseJson: undefined,
      actorPersona: 'alice',
      actorTenant: 't-a',
      actorRole: 'member',
      credentialFingerprint: null,
      roleTag: 'probe',
      usedHandles: [],
    }
    const record = {
      exchanges: [ex],
      mintKinds: [],
      browserRoleTags: [],
      boundParams: [],
      console: [],
      scrub: (t: string) => t,
    }
    const input: ProofScriptInput = { oracle: 'cross_surface_pivot', script: 'await 0' }
    for (const reasonCode of [
      'public_resource',
      'verify_backend_unavailable',
      'throttled_503',
      'x',
    ]) {
      const out = rejectedProofOutcome({
        round: 1,
        round1: record,
        input,
        result: { reasonCode },
        evidence: { kind: 'unbound', reason: 'test_no_fact_log' },
        notes: new Map(),
        onCounter: undefined,
        detail: [],
      })
      assert.doesNotMatch(out.hint ?? '', /\n\s+fix:/, reasonCode)
      assert.ok(out.rejectionFacts, reasonCode)
    }
  })
})

describe('terminal evidence rejections carry actionable hints', () => {
  it('evidence_not_in_fact_log names the fix whether or not exchanges were recorded', () => {
    const factLog = { getExchange: () => undefined } as unknown as HostFactLog
    const deps = {
      kernel: createKernel(),
      evidence: { kind: 'recorded' as const, factLog, recordedIds: new Set<string>() },
      runId: 'r',
      kernelVulnClassOf: () => 'auth_state_machine',
    }
    const unrecorded = {
      exchangeId: 'x1',
      origin: 'http://127.0.0.1:9',
      method: 'GET',
      pathAndQuery: '/a',
      status: 200,
      actorPersona: 'alice',
      actorRole: 'member',
      roleTag: 'probe',
    }
    for (const exchanges of [[], [unrecorded]]) {
      const res = settleTerminalOracle(deps, { oracle: 'auth_state_machine' }, exchanges, undefined)
      assert.equal(res.reasonCode, 'evidence_not_in_fact_log')
      assert.match(res.hint ?? '', /kovo\.http/)
    }
  })
})

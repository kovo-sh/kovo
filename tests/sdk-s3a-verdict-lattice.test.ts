/**
 * SDK DevEx S3a (pure, < 5s):
 *   1. the `verdict:` category of a rejected `--prove` is driven by the reject lattice, and `fix_script` is emitted
 *      ONLY with concrete `fix:` lines (refuted -> target_refuted, glue -> environment_blocked, transient /
 *      host-resuppliable -> retry_unchanged, denied probe -> target_enforced_pivot, no-oracle -> wrong_oracle_pivot);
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
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import { settleTerminalOracle } from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'

const NO_FIX: readonly string[] = []
const nextMoveOf = (reasonCode: string, probeStatus?: number, fix = NO_FIX) =>
  proveNextMoveOf({
    reasonCode,
    fix,
    visibility: null,
    probe: probeStatus === undefined ? undefined : { status: probeStatus },
  }).category

describe('lattice-driven prove verdict', () => {
  it('maps lattice classes to factual next moves and never fix_script without fix lines', () => {
    for (const code of ['public_resource', 'same_tenant', 'answer_in_request']) {
      assert.equal(nextMoveOf(code, 200), 'target_refuted', code)
    }
    assert.equal(nextMoveOf('public_resource', 403), 'target_enforced_pivot')
    assert.equal(nextMoveOf('verify_backend_unavailable'), 'environment_blocked')
    assert.equal(nextMoveOf('destructive_payload'), 'environment_blocked')
    assert.equal(nextMoveOf('throttled_429'), 'retry_unchanged')
    assert.equal(nextMoveOf('anon_window_tainted'), 'retry_unchanged')
    assert.equal(nextMoveOf('oob_unsupported_class'), 'wrong_oracle_pivot')
    assert.equal(nextMoveOf('missing_role_restriction_premise', 200), 'evidence_gap')
    assert.equal(nextMoveOf('not_a_known_code', 404), 'target_enforced_pivot')
    assert.equal(nextMoveOf('not_a_known_code', 200), 'evidence_gap')
    assert.equal(nextMoveOf('public_resource', 200, ['supply args.x']), 'fix_script')
  })

  it('the rendered hint never reads fix_script when the host holds no fix line', () => {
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
        notes: new Map(),
        onCounter: undefined,
        detail: [],
      })
      assert.doesNotMatch(out.hint ?? '', /\n\s+fix:/, reasonCode)
      assert.doesNotMatch(out.hint ?? '', /verdict: fix_script/, reasonCode)
      assert.match(out.hint ?? '', /verdict: [a-z_]+: \S/, reasonCode)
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

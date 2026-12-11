/**
 * SDK DevEx S3a (pure + one unix-socket loopback, < 5s):
 *   1. the `verdict:` category of a rejected `--prove` is driven by the reject lattice, and `fix_script` is emitted
 *      ONLY with concrete `fix:` lines (refuted -> target_refuted, glue -> environment_blocked, transient /
 *      host-resuppliable -> retry_unchanged, denied probe -> target_enforced_pivot, no-oracle -> wrong_oracle_pivot);
 *   2. terminal `evidence_not_in_fact_log` rejections always carry a non-empty actionable hint;
 *   3. the worker SDK keeps a GraphQL `{ query: "..." }` POST body a body, rejects the retired regex selector and
 *      unknown primitive labels with `KovoSdkPreflightError`, and wraps RPC auth / transport failures in `KovoRpcError`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { once } from 'node:events'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  type RecordedProveExchange,
  rejectedProofOutcome,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import { settleTerminalOracle } from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import {
  KovoRpcError,
  KovoSdkPreflightError,
  makeHttpApi,
  resolveUniversalPrimitive,
  VerifyContext,
  type HttpOptions,
  type HttpTarget,
} from '../worker/kovo_verify/kovo_verify.ts'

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
    const record = { exchanges: [ex], mintKinds: [], console: [], scrub: (t: string) => t }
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

describe('worker SDK ergonomics', () => {
  it('a GraphQL { query: string } POST body stays a body; typed options still route as options', () => {
    const calls: Array<{ input: HttpTarget; options: HttpOptions | undefined }> = []
    const api = makeHttpApi((input, options) => {
      calls.push({ input, options })
      return Promise.resolve({} as never)
    })
    void api.post('/graphql', { query: '{ viewer { id } }' })
    assert.deepEqual(calls[0]!.options, { body: { query: '{ viewer { id } }' }, method: 'POST' })
    void api.post('/search', { query: { q: 'x' }, as: 'alice' })
    assert.deepEqual(calls[1]!.options, { query: { q: 'x' }, as: 'alice', method: 'POST' })
  })

  it('unknown primitive labels throw instead of defaulting to causal_dag', () => {
    assert.equal(resolveUniversalPrimitive('dual_tenant_abac'), 'access_differential')
    assert.throws(() => resolveUniversalPrimitive('bola'), KovoSdkPreflightError)
  })

  describe('over a unix-socket RPC loopback', () => {
    let dir = ''
    const saved: Record<string, string | undefined> = {}
    const server = createServer((_req, res) => {
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: false, error: 'Invalid verification RPC capability.' }))
    })
    const ENV = [
      'KOVO_RPC_SOCKET',
      'KOVO_RPC_TOKEN_FILE',
      'KOVO_RPC_CONTEXT_FILE',
      'KOVO_VERIFY_NONCE',
    ]
    before(async () => {
      dir = mkdtempSync(join(tmpdir(), 'kovo-s3a-'))
      writeFileSync(join(dir, 'token'), 'tok')
      writeFileSync(
        join(dir, 'context.json'),
        JSON.stringify({ nonce: 'n1', runId: 'r1', targetOrigins: ['http://127.0.0.1:9'] }),
      )
      server.listen(join(dir, 'rpc.sock'))
      await once(server, 'listening')
      for (const k of ENV) saved[k] = process.env[k]
      process.env.KOVO_RPC_SOCKET = join(dir, 'rpc.sock')
      process.env.KOVO_RPC_TOKEN_FILE = join(dir, 'token')
      process.env.KOVO_RPC_CONTEXT_FILE = join(dir, 'context.json')
      process.env.KOVO_VERIFY_NONCE = 'n1'
    })
    after(async () => {
      for (const k of ENV) {
        if (saved[k] === undefined) delete process.env[k]
        else process.env[k] = saved[k]
      }
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
      rmSync(dir, { recursive: true, force: true })
    })

    it('the retired regex selector fails preflight before any RPC (object and chain string forms)', async () => {
      const ctx = new VerifyContext()
      const sel = { exchangeId: 'ex1', slot: 's', regex: '(.+)' } as never
      await assert.rejects(
        () => ctx.seal_capability(sel),
        (e: Error) => e instanceof KovoSdkPreflightError && e.record.code === 'retired_selector',
      )
      assert.equal(ctx.lastRpcOp, null)
      const ch = ctx.chain('c1', 'idor')
      await assert.rejects(
        () => ch.seal('ex1', 'regex:(.+)'),
        (e: Error) =>
          e instanceof KovoSdkPreflightError && /regex selector is retired/.test(e.message),
      )
    })

    it('an RPC auth rejection is a structured KovoRpcError (code, op, timeoutMs, guidance)', async () => {
      const ctx = new VerifyContext()
      await assert.rejects(
        () => ctx.seal_capability({ exchangeId: 'ex1', slot: 's', jsonPath: '$.a' }),
        (e: unknown) => {
          assert.ok(e instanceof KovoRpcError)
          assert.equal(e.code, 'rpc_auth_rejected')
          assert.equal(e.op, 'capability.seal')
          assert.equal(e.timeoutMs, 30_000)
          assert.ok(e.guidance.length > 0)
          return true
        },
      )
    })

    it('an unreachable socket is a structured rpc_transport_error', async () => {
      process.env.KOVO_RPC_SOCKET = join(dir, 'missing.sock')
      const ctx2 = new VerifyContext()
      process.env.KOVO_RPC_SOCKET = join(dir, 'rpc.sock')
      await assert.rejects(
        () => ctx2.seal_capability({ exchangeId: 'ex1', slot: 's', jsonPath: '$.a' }),
        (e: unknown) => e instanceof KovoRpcError && e.code === 'rpc_transport_error',
      )
    })
  })
})

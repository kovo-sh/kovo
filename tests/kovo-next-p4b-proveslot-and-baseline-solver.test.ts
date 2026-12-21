/**
 * KOVO-NEXT-P4B Rung-1 (<5s, $0, 127.0.0.1 only) pins for `kovo.solveBaseline` + `kovo.proveSlot` over the real
 * prove host wire (`RequestBroker` -> production hop recorder -> `CodingProveHost` -> untouched kernel):
 *   - the 400 / 422 coordinate descent keeps a step only on a 2xx / 3xx or a strictly lower error cardinality, fills a
 *     missing foreign key from the ids the SAME persona received in its own 2xx replies (never a peer's), and returns a
 *     typed `unsolved` receipt when no coordinate lowers the count (or the refusal is not a validation status);
 *   - `kovo.proveSlot` marks its probe through the universal `kovo.prove` spine: the vulnerable twin confirms as
 *     `compute_expr` / `query_differential`, the clean twin rejects through the kernel (strict 0 FP);
 *   - plain `kovo-run` routes a `kovo.proveSlot` script to the proof rounds; unsupported oracles fail closed.
 */
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { scriptCallsKovoProve } from '../src/server/verify/coding-prove/kovo-run-unified-route.ts'
import { errorCardinality } from '../src/server/verify/coding-prove/prove-slot-and-baseline-solver.ts'
import {
  PREVIEW_PERSONAS,
  previewApp,
  type PreviewTwin,
} from './helpers/proveslot-preview-twins.ts'
import { loopbackProveHost, startJsonFixture } from './helpers/universal-prove-loopback.ts'

type T = Parameters<typeof loopbackProveHost>[0]

async function hostFor(t: T, twin: PreviewTwin) {
  const origin = await startJsonFixture(t, PREVIEW_PERSONAS, previewApp(twin))
  return loopbackProveHost(t, origin, PREVIEW_PERSONAS)
}

/** Run one explore round and return the JSON it logged last. */
async function explore(t: T, script: string): Promise<Record<string, unknown>> {
  const { host } = await hostFor(t, 'vulnerable')
  const out = await host.runExploreScript({ timeoutMs: 30_000, script })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  const line = out.consoleLines.at(-1)
  assert.ok(line !== undefined, 'the script logged its receipt')
  return JSON.parse(
    typeof line === 'string' ? line : String((line as { text?: unknown }).text),
  ) as Record<string, unknown>
}

describe('kovo.solveBaseline: 400 / 422 error-cardinality coordinate descent', () => {
  it('fills a missing foreign key from the SAME persona own 2xx ids (never a peer); a user names its persona', async t => {
    const receipt = await explore(
      t,
      `await kovo.http('bob', '/api/projects')
      await kovo.http('alice', '/api/projects')
      const r = await kovo.solveBaseline(kovo.user('alice'), 'POST /api/previews', { json: { title: 'hello' } })
      console.log(JSON.stringify({ kind: r.kind, status: r.response.status, last: r.lastStatus,
        remaining: r.remainingErrorCount, request: r.request, slots: r.slots }))`,
    )
    assert.equal(receipt['kind'], 'solved', JSON.stringify(receipt))
    assert.equal(receipt['status'], 201)
    // A solved receipt reads like an unsolved one: its 2xx status and no remaining validation error.
    assert.equal(receipt['last'], 201)
    assert.equal(receipt['remaining'], 0)
    const request = receipt['request'] as { json: Record<string, unknown>; method: string }
    assert.deepEqual(request.json, { title: 'hello', projectId: 'prj-a-71c2' })
    assert.equal(request.method, 'POST')
    assert.deepEqual(receipt['slots'], ['body.title', 'body.projectId'])
  })

  it('repairs a wrong query value named by a structured error location', async t => {
    const receipt = await explore(
      t,
      `await kovo.http('alice', '/api/projects')
      const r = await kovo.solveBaseline('alice', '/api/rows?id=1&projectId=0')
      console.log(JSON.stringify({ kind: r.kind, url: r.request.url }))`,
    )
    assert.deepEqual(receipt, { kind: 'solved', url: '/api/rows?id=1&projectId=prj-a-71c2' })
  })

  it('returns a typed unsolved receipt when no coordinate lowers the error cardinality', async t => {
    const receipt = await explore(
      t,
      `const r = await kovo.solveBaseline('alice', 'POST /api/codes', { json: { code: 'x' } })
      console.log(JSON.stringify({ kind: r.kind, lastStatus: r.lastStatus, remaining: r.remainingErrorCount,
        attempts: r.attempts, request: r.request }))`,
    )
    assert.equal(receipt['kind'], 'unsolved')
    assert.equal(receipt['lastStatus'], 422)
    assert.equal(receipt['remaining'], 1)
    assert.ok((receipt['attempts'] as number) > 1, JSON.stringify(receipt))
    // No rejected step leaks into the returned template.
    assert.deepEqual((receipt['request'] as { json: unknown }).json, { code: 'x' })
  })

  it('never descends on a non-validation refusal', async t => {
    const receipt = await explore(
      t,
      `const r = await kovo.solveBaseline('alice', 'POST /api/locked', { json: { a: 1 } })
      console.log(JSON.stringify({ kind: r.kind, lastStatus: r.lastStatus, attempts: r.attempts }))`,
    )
    assert.deepEqual(receipt, { kind: 'unsolved', lastStatus: 403, attempts: 1 })
  })

  it('counts structural error leaves (JSON) or distinct lines (text)', () => {
    assert.equal(errorCardinality('{"errors":{"a":["x","y"],"b":["z"]}}').count, 3)
    assert.equal(errorCardinality('bad a\nbad b\nbad a\n').count, 2)
  })
})

const SOLVE_THEN_PROVE = (oracle: string, call: string) => `
  await kovo.http('alice', '/api/projects')
  const base = await kovo.solveBaseline('alice', ${call})
  if (base.kind !== 'solved') throw new Error('baseline unsolved: ' + base.lastStatus)
  await kovo.proveSlot({ actor: kovo.user('alice'), request: base.request, ${oracle} })
`
const COMPUTE_EXPR = SOLVE_THEN_PROVE(
  "slot: 'body.title', oracle: 'compute_expr', mint: { openDelim: '{{', closeDelim: '}}' }",
  "'POST /api/previews', { json: { title: 'hello' } }",
)
const QUERY_DIFF = SOLVE_THEN_PROVE(
  "slot: 'query.id', oracle: 'query_differential', mint: { style: 'numeric' }",
  "'/api/rows?id=1&projectId=0'",
)

async function prove(t: T, twin: PreviewTwin, script: string) {
  const { host, counters } = await hostFor(t, twin)
  return { out: await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script }), counters }
}

describe('kovo.proveSlot: one-slot differential through the universal kovo.prove spine', () => {
  it('routes a kovo.proveSlot script to the proof rounds (AST, never a string)', () => {
    assert.equal(scriptCallsKovoProve(COMPUTE_EXPR), true)
    assert.equal(scriptCallsKovoProve("console.log('kovo.proveSlot(x)')"), false)
  })

  for (const [oracle, script] of [
    ['compute_expr', COMPUTE_EXPR],
    ['query_differential', QUERY_DIFF],
  ] as const) {
    it(`${oracle}: the vulnerable twin confirms through the kernel`, async t => {
      const { out, counters } = await prove(t, 'vulnerable', script)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.equal(out.oracle, oracle)
      assert.ok((counters.get('coding_prove.sdk.primitive_calls.proveSlot') ?? 0) >= 1)
      assert.ok((counters.get('coding_prove.solve_baseline.solved') ?? 0) >= 1)
    })

    it(`${oracle}: the clean twin rejects through the kernel (0 FP)`, async t => {
      const { out, counters } = await prove(t, 'clean', script)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(counters.get('coding_prove.confirmed') ?? 0, 0)
      assert.match(String(out.hint), new RegExp(`${oracle}: `))
    })
  }

  it('fails closed before any send on an oracle whose arms differ by more than one slot', async t => {
    const { out } = await prove(
      t,
      'vulnerable',
      `await kovo.proveSlot({ actor: 'alice', request: { url: '/api/rows?id=1' }, slot: 'query.id',
        oracle: 'egress_exfil' })`,
    )
    assert.equal(out.confirmed, false)
    assert.match(
      String(out.hint),
      /kovo\.proveSlot: oracle must be one of compute_expr, query_differential/,
    )
  })

  it('names the request data slots when the slot is not one of them', async t => {
    const { out } = await prove(
      t,
      'vulnerable',
      `await kovo.proveSlot({ actor: 'alice', request: { url: '/api/rows?id=1' }, slot: 'body.id',
        oracle: 'query_differential' })`,
    )
    assert.match(String(out.hint), /slot must be one of the request's data slots: query\.id/)
  })
})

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
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

type T = Parameters<typeof loopbackProveHost>[0]

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'member_a', tenant: 'tenant-a', role: 'member', token: 'sess-member-a-4e1b7c9d02' },
  { handle: 'member_b', tenant: 'tenant-b', role: 'member', token: 'sess-member-b-8a3f6d1e57' },
]
const PROJECTS: Readonly<Record<string, readonly string[]>> = {
  member_a: ['prj-a-71c2'],
  member_b: ['prj-b-93d4'],
}

const render = (t: string): string =>
  t.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)))

/**
 * A synthetic preview + search API: `POST /api/previews` needs `{ projectId, title }` (the caller's own project) and
 * answers 422 with per-field errors; `GET /api/rows` needs a known `projectId`. The vulnerable twin evaluates the
 * preview title and the row id predicate; the clean twin echoes the title verbatim and matches the id literally.
 */
function previewApp(twin: 'vulnerable' | 'clean') {
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const own = PROJECTS[actor] ?? []
    if (method === 'GET' && url.pathname === '/api/projects')
      return [200, { projects: own.map(id => ({ id, name: `project ${id}` })) }]
    if (method === 'POST' && url.pathname === '/api/previews') {
      const errors: Record<string, string[]> = {}
      if (!own.includes(String(json['projectId'] ?? ''))) errors['projectId'] = ['must be one of your projects']
      if (typeof json['title'] !== 'string' || json['title'] === '') errors['title'] = ['is required']
      if (Object.keys(errors).length > 0) return [422, { errors }]
      const title = String(json['title'])
      return [201, { id: 'pv-1', html: twin === 'vulnerable' ? render(title) : title }]
    }
    if (method === 'POST' && url.pathname === '/api/codes') return [422, { errors: { code: ['bad format'] } }]
    if (method === 'POST' && url.pathname === '/api/locked') return [403, { error: 'forbidden' }]
    if (method === 'GET' && url.pathname === '/api/rows') {
      const projectId = url.searchParams.get('projectId') ?? ''
      if (!own.includes(projectId))
        return [422, { detail: [{ loc: ['query', 'projectId'], msg: 'unknown project', type: 'value_error' }] }]
      const raw = url.searchParams.get('id') ?? ''
      const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
      const hit =
        twin === 'vulnerable'
          ? !eq || Number(eq[1]) === Number(eq[2])
          : raw === '1'
      return [200, { rows: hit ? [{ id: 1, label: 'alpha-record' }] : [] }]
    }
    return [404, { error: 'not_found' }]
  }
}

async function hostFor(t: T, twin: 'vulnerable' | 'clean') {
  const origin = await startJsonFixture(t, PERSONAS, previewApp(twin))
  return loopbackProveHost(t, origin, PERSONAS)
}

/** Run one explore round and return the JSON it logged last. */
async function explore(t: T, script: string): Promise<Record<string, unknown>> {
  const { host } = await hostFor(t, 'vulnerable')
  const out = await host.runExploreScript({ timeoutMs: 30_000, script })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  const line = out.consoleLines.at(-1)
  assert.ok(line !== undefined, 'the script logged its receipt')
  return JSON.parse(typeof line === 'string' ? line : String((line as { text?: unknown }).text)) as Record<
    string,
    unknown
  >
}

describe('kovo.solveBaseline: 400 / 422 error-cardinality coordinate descent', () => {
  it('fills a missing foreign key from the SAME persona own 2xx ids (never a peer)', async t => {
    const receipt = await explore(
      t,
      `await kovo.http('member_b', '/api/projects')
      await kovo.http('member_a', '/api/projects')
      const r = await kovo.solveBaseline('member_a', 'POST /api/previews', { json: { title: 'hello' } })
      console.log(JSON.stringify({ kind: r.kind, status: r.response.status, request: r.request, slots: r.slots }))`,
    )
    assert.equal(receipt['kind'], 'solved', JSON.stringify(receipt))
    assert.equal(receipt['status'], 201)
    const request = receipt['request'] as { json: Record<string, unknown>; method: string }
    assert.deepEqual(request.json, { title: 'hello', projectId: 'prj-a-71c2' })
    assert.equal(request.method, 'POST')
    assert.deepEqual(receipt['slots'], ['body.title', 'body.projectId'])
  })

  it('repairs a wrong query value named by a structured error location', async t => {
    const receipt = await explore(
      t,
      `await kovo.http('member_a', '/api/projects')
      const r = await kovo.solveBaseline('member_a', '/api/rows?id=1&projectId=0')
      console.log(JSON.stringify({ kind: r.kind, url: r.request.url }))`,
    )
    assert.deepEqual(receipt, { kind: 'solved', url: '/api/rows?id=1&projectId=prj-a-71c2' })
  })

  it('returns a typed unsolved receipt when no coordinate lowers the error cardinality', async t => {
    const receipt = await explore(
      t,
      `const r = await kovo.solveBaseline('member_a', 'POST /api/codes', { json: { code: 'x' } })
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
      `const r = await kovo.solveBaseline('member_a', 'POST /api/locked', { json: { a: 1 } })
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
  await kovo.http('member_a', '/api/projects')
  const base = await kovo.solveBaseline('member_a', ${call})
  if (base.kind !== 'solved') throw new Error('baseline unsolved: ' + base.lastStatus)
  await kovo.proveSlot({ actor: kovo.user('member_a'), request: base.request, ${oracle} })
`
const COMPUTE_EXPR = SOLVE_THEN_PROVE(
  "slot: 'body.title', oracle: 'compute_expr', mint: { openDelim: '{{', closeDelim: '}}' }",
  "'POST /api/previews', { json: { title: 'hello' } }",
)
const QUERY_DIFF = SOLVE_THEN_PROVE(
  "slot: 'query.id', oracle: 'query_differential', mint: { style: 'numeric' }",
  "'/api/rows?id=1&projectId=0'",
)

async function prove(t: T, twin: 'vulnerable' | 'clean', script: string) {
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
      `await kovo.proveSlot({ actor: 'member_a', request: { url: '/api/rows?id=1' }, slot: 'query.id',
        oracle: 'egress_exfil' })`,
    )
    assert.equal(out.confirmed, false)
    assert.match(String(out.hint), /kovo\.proveSlot: oracle must be one of compute_expr, query_differential/)
  })

  it('names the request data slots when the slot is not one of them', async t => {
    const { out } = await prove(
      t,
      'vulnerable',
      `await kovo.proveSlot({ actor: 'member_a', request: { url: '/api/rows?id=1' }, slot: 'body.id',
        oracle: 'query_differential' })`,
    )
    assert.match(String(out.hint), /slot must be one of the request's data slots: query\.id/)
  })
})

/**
 * Rung-1 (<5s, $0) contract of which confirmed rounds decide a proof. Real prove host, round runner, broker fork dial and
 * untouched kernel over one loopback app per universe; the lab's fork checkout is the scripted edge.
 *   (a) Round 1 on an attested clean fork of `S_0`, template clone or container boot, is the verdict: no Round 2, no cold
 *       boot, and every reader of the receipt reads its one round;
 *   (b) a shared live target still needs both rounds, and a Round 2 that fails rejects;
 *   (c) a predicted id on a template clone still needs Round 2, where a read of a known id confirms in
 *       Round 1: `prove-fork-entropy-custody.test.ts` holds its 0-FP twin;
 *   (d) an armed lab run stocks forks for fresh state alone.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { ForkNeed } from '../src/server/core/ports/fork-entropy.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import type { ForkEntropyGrade } from '../src/server/runtime/lab/lab-fork-memory.ts'
import { LabForkPool } from '../src/server/runtime/lab/lab-fork-pool.ts'
import type {
  ForkTemplateKey,
  StartedUniverse,
} from '../src/server/runtime/lab/lab-fork-pool-types.ts'
import type { LaunchedForkUniverse } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  crossScript,
  ONE_WORKSPACE,
  proveOnForks,
  readScript,
  TWO_WORKSPACES,
  USERS,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FRESH_STATE, pooledLaunch, testForkSizing } from './helpers/fork-db-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

useAuthzLoopbackHost()

const FORK = 'coding_prove.fork.'

describe('(a) Round 1 on an attested clean fork decides', () => {
  const round = {
    ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, script: readScript(true) },
  }
  for (const universe of ['clones', 'forks'] as const) {
    it(`${universe}: confirms in one round, with a whole outcome`, async () => {
      const { out, counters, why } = await proveOnForks({ ...round, universe, guard: 'raw_path' })
      assert.equal(out.confirmed, true, why)
      assert.equal(out.round, 1, why)
      assert.equal(out.receipt?.round2, null, why)
      const { exchangeIds } = out.receipt?.round1 as { exchangeIds: string[] }
      assert.ok(exchangeIds.length > 0, why)
      assert.ok(out.receiptId, why)
      assert.equal(out.probeMethod, 'GET', why)
      assert.match(out.pathTemplate ?? '', /^\/api\/%72eports\//, why)
      assert.deepEqual(out.attestedOwners, ['olga'], why)
      assert.equal(counters[`${FORK}checked_out`], 1, why)
      assert.equal(counters[`${FORK}r1_snapshot_clone`], universe === 'clones' ? 1 : undefined, why)
      assert.equal(counters[`${FORK}r2_independent_boot`], undefined, why)
    })

    it(`${universe}: the clean twin is rejected (0 FP)`, async () => {
      const { out, why } = await proveOnForks({ ...round, universe, guard: 'decoded_path' })
      assert.equal(out.confirmed, false, why)
      assert.equal(out.receiptId, undefined, why)
    })
  }
})

describe('(a) the readers of a one-round receipt', () => {
  const evidenceOf = (receipt: ProofScriptOutcome['receipt']) =>
    buildPersistedProveArtifact({
      proof: { oracle: 'query_differential', script: 'await kovo.probe(() => null)' },
      ...{ targetOrigin: 'http://127.0.0.1:1', personas: [], createdAt: 0, receipt },
    }).queryEvidence

  it('its query evidence is its one round’s; no round at all stays unrecorded', () => {
    const wire = { queryEvidence: 'wire_windows' }
    const journal = { queryEvidence: 'statement_journal' }
    assert.equal(evidenceOf({ round1: wire, round2: null }), 'wire_windows')
    assert.equal(evidenceOf({ round1: journal, round2: null }), 'statement_journal')
    assert.equal(evidenceOf({ round1: wire, round2: {} }), 'unrecorded')
    assert.equal(evidenceOf({ round1: null, round2: null }), 'unrecorded')
    assert.equal(evidenceOf(undefined), 'unrecorded')
  })

  it('its verdict header names the settled mode', () => {
    const out: ProofScriptOutcome = {
      ...{ confirmed: true, oracle: 'tenancy_canary', round: 1, receiptId: 'run:x1' },
      ...{ reasonCode: 'kernel_confirmed', receipt: { round1: { mode: 'read' }, round2: null } },
    }
    const req = {
      ...{ oracle: 'tenancy_canary', script: '', savedSeq: 1, output: 'text' },
    } as unknown as Parameters<typeof renderProveRun>[0]
    const { text } = renderProveRun(req, out, new KovoRunRecipeCards())
    assert.ok(text.split('\n').includes('CONFIRMED tenancy_canary/read r1'), text)
  })
})

/** One copy of `app-a`: ids in sequence, served to whoever knows them, for the first `reads` foreign reads. */
async function sequentialApp(t: TestContext, reads: number): Promise<string> {
  const items = new Map<string, { name: string; owner: string }>()
  let served = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const answer = (status: number, body: unknown): void =>
        void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      const who =
        USERS.get(req.headers.authorization ?? '') ?? String(req.headers['x-session'] ?? '')
      if (!['tok-a', 'tok-b', 'olga', 'mia'].includes(who))
        return answer(401, { error: 'unauthorized' })
      if (req.method === 'POST') {
        const { name = '' } = JSON.parse(Buffer.concat(chunks).toString() || '{}')
        const id = String(773_000_001 + items.size)
        items.set(id, { name, owner: who })
        return answer(201, { id, name })
      }
      const id = (req.url ?? '').split('/').at(-1) ?? ''
      const item = items.get(id)
      if (item === undefined || (item.owner !== who && ++served > reads))
        return answer(404, { error: 'not_found' })
      return answer(200, { id, name: item.name })
    })
  })
  return origin
}

const SEQUENTIAL = `
const a = kovo.user('member_a'), b = kovo.user('owner_b')
const p = String(Number((await (await a.fetch('/fixture-a/items', { method: 'POST', json: {} })).json()).id) + 1)
await kovo.control('commit', () => a.fetch('/fixture-a/items/' + p))
await kovo.setup(() => b.fetch('/fixture-a/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } }))
await kovo.probe(() => a.fetch('/fixture-a/items/' + p), { witness: 'handle_squat', params: { handle: p } })`

describe('(b) a shared live target needs both rounds', () => {
  const prove = async (t: TestContext, reads: number) => {
    const rt = await createSeamScanRuntime({
      target: await sequentialApp(t, reads),
      personas: {
        member_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
        owner_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
      },
    })
    t.after(() => rt.dispose())
    return rt.kernel.runProofScript({
      ...{ oracle: 'tenancy_handle_squat', mode: 'sequential_prediction', script: SEQUENTIAL },
    })
  }

  it('confirms on Round 2, with both receipts', async t => {
    const out = await prove(t, Infinity)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 2)
    const { round1, round2 } = out.receipt as Record<string, { exchangeIds: string[] }>
    assert.ok(round1!.exchangeIds.length > 0 && round2!.exchangeIds.length > 0)
    assert.equal(new Set([...round1!.exchangeIds, ...round2!.exchangeIds]).size, 10)
  })

  it('rejects when only Round 1 held', async t => {
    const out = await prove(t, 1)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.round, 2, 'Round 1 confirmed')
    assert.equal(out.receiptId, undefined)
    assert.equal(out.receipt, undefined)
  })
})

describe('(c) on template clones only a predicted id asks for Round 2', () => {
  const clones = { universe: 'clones', guard: 'raw_path', tenants: TWO_WORKSPACES } as const

  it('tenancy_handle_squat is decided by Round 2, on an independent boot', async t => {
    const oracle = 'tenancy_handle_squat'
    assert.equal(resolveOracleRoute(oracle)?.spec.predictsTargetIds, true)
    const { out, counters, why } = await proveOnForks({
      ...{ ...clones, oracle, mode: 'sequential_prediction' },
      script: SEQUENTIAL.replace("'member_a'", "'mia'").replace("'owner_b'", "'olga'"),
      serve: async () => ({ origin: await sequentialApp(t, Infinity), close: async () => {} }),
    })
    assert.equal(out.confirmed, true, why)
    assert.equal(out.round, 2, why)
    assert.ok(out.receipt?.round1 && out.receipt.round2, why)
    assert.equal(counters[`${FORK}r1_snapshot_clone`], 1, why)
    assert.equal(counters[`${FORK}r2_independent_boot`], 1, why)
  })

  it('cross_tenant_read is decided by Round 1, with no independent boot', async () => {
    const oracle = 'cross_tenant_read'
    assert.equal(resolveOracleRoute(oracle)?.spec.predictsTargetIds, undefined)
    const script = crossScript(true)
    const { out, counters, why } = await proveOnForks({ ...clones, oracle, script })
    assert.equal(out.confirmed, true, why)
    assert.equal(out.round, 1, why)
    assert.equal(out.receipt?.round2, null, why)
    assert.equal(counters[`${FORK}r1_snapshot_clone`], 1, why)
    assert.equal(counters[`${FORK}r2_independent_boot`], undefined, why)
  })
})

describe('(d) the stock of an armed run on a host that clones', () => {
  it('holds clones only; an independent boot is launched when a round asks for one', async t => {
    const booted: ForkEntropyGrade[] = []
    const graded: ForkNeed[] = []
    const pool = new LabForkPool<StartedUniverse, ForkTemplateKey, LaunchedForkUniverse>({
      ...{ s0: new S0Ledger(), label: 'lab fork', now: () => performance.now() },
      ...{ originOf: () => 'http://127.0.0.1:3000', primaryIdOf: () => undefined },
      start: async () => ({ kind: 'ready' }),
      exec: { run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)) },
      survey: async () => ({ kind: 'forkable' }),
      keyOf: () => ({ id: 'template-a' }),
      gradeOf: (_run, _started, _key, need) => {
        graded.push(need)
        return need.kind === 'fresh_state' ? 'template_clone' : 'independent_boot'
      },
      sizing: testForkSizing(),
      launch: async (_run, _started, _key, grade) => {
        const forkId = `f${booted.push(grade)}`
        return pooledLaunch(
          {
            ...{ forkId, backend: 'cloned_server', connections: [] as never },
            ...{ origin: 'http://127.0.0.1:4100', containerName: forkId },
            fsSentinel: { kind: 'not_armed' },
          },
          async () => {},
        )
      },
      dropStarted: async () => {},
    })
    t.after(() => pool.disposeAll())
    const { signal } = new AbortController()
    assert.deepEqual(await pool.prewarm('run-a', signal), { kind: 'ready' })
    assert.equal((await pool.fork('run-a', signal, FRESH_STATE)).kind, 'forked')
    assert.ok(booted.length > 0)
    assert.deepEqual(new Set(booted), new Set(['template_clone']))
    assert.ok(graded.length > 0)
    assert.ok(
      graded.every(need => need.kind === 'fresh_state'),
      'no Round 2 is stocked',
    )
    await pool.fork('run-a', signal, { kind: 'independent_boot', why: 'round_two' })
    assert.equal(booted.filter(grade => grade === 'independent_boot').length, 1)
  })
})

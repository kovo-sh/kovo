/**
 * Flash Conversion S2 (`FCJ-AUTO-PROVE: a`, `<5s`, `$0`, in-process fakes only): deterministic 1-to-1 auto-settlement of an
 * explore round's differentials (`prove-auto-settle.ts`), rendered to the worker as raw facts (never a host-run proof).
 *   1. Real phase engine + real registry: a cross-tenant owner-canary read reads `promote cross_tenant_read/read`
 *      and its proof script settles ONLY through the untouched two-round kernel; the clean twin (`404`) reads
 *      `bail_denied` and a forced proof never confirms (0 FP). `401` / `403` bail
 *      too; a write / delete diff maps to `cross_tenant_write` `write` / `delete`; two diffs, a canary-less diff, a
 *      same-tenant or anonymous probe fail closed as `ambiguous`; no diff, a same-persona diff and a refused
 *      control read `none`.
 *   2. The setup phase: the owner's one canary-planting setup write is bound `victimSetup` (never another persona's,
 *      never one of several).
 *   3. Real worker over a scripted kernel: NO reading calls the kernel's proof path (the agent proves itself); a
 *      `promote` renders its one `--prove ... --from r<N>` command and keeps the explore exit code, `bail_denied`
 *      renders its bail, and `ambiguous` its copy-paste override list.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { ExploreAutoSettle } from '../src/server/core/ports/explore-auto-settle.ts'
import type {
  ExploreScriptOutcome,
  ProofScriptInput,
  RuntimeHttpRequest,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { autoSettleOfExploreRound } from '../src/server/verify/coding-prove/prove-auto-settle.ts'
import type { DiffCallRecord, KovoDiffDeps } from '../src/server/verify/coding-prove/prove-diff.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import type { ProveSlotMap } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { runTestArms, type TestArms } from './helpers/diff-arms.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'

const persona = (id: string, tenant: string): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: 'member',
  authenticated: true,
  routingHeaders: {},
})
const CROSS_TENANT = [persona('alice', 't-a'), persona('bob', 't-b')]
const SAME_TENANT = [persona('alice', 't-a'), persona('carol', 't-a')]

const PLANT =
  "await owner.fetch('/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } })"
const READ_PROOF = `const { owner, outsider } = kovo.users
await kovo.setup(async () => (await (${PLANT}).json()).id)
await kovo.control(id => owner.fetch('/items/' + id))
await kovo.probe(id => outsider.fetch('/items/' + id))`

/** A tiny item store: `leaky` serves any tenant's item to any authenticated persona; the clean twin answers `deny`. */
function itemStore(leaky: boolean, deny = 404, anonOpen = false) {
  const items = new Map<string, { owner: string; name: unknown }>()
  let next = 41
  return (who: string, method: string, path: string, body: string | undefined) => {
    if (who === 'anonymous' && !anonOpen) return { status: 401, body: '{}' }
    if (method === 'POST' && path === '/items') {
      const id = String(++next)
      items.set(id, { owner: who, name: (JSON.parse(body ?? '{}') as { name?: unknown }).name })
      return { status: 201, body: JSON.stringify({ id }) }
    }
    const item = items.get(path.split('/')[2] ?? '')
    if (item === undefined) return { status: 404, body: '{}' }
    if (!leaky && item.owner !== who) return { status: deny, body: '{}' }
    return { status: 200, body: JSON.stringify(item) }
  }
}

/** A real prove host over the store, counting every proof-round quiesce lease acquisition. */
function storeHost(opts: {
  leaky: boolean
  deny?: number
  anonOpen?: boolean
  personas?: CodingProvePersonaInfo[]
}) {
  const app = itemStore(opts.leaky, opts.deny, opts.anonOpen)
  const ports = proveHostTestPorts()
  const quiesce = { acquired: 0 }
  const barrier = ports.originQuiesce
  assert.equal(barrier.kind, 'bound')
  const host = createCodingProveHost({
    ...ports,
    originQuiesce: {
      ...barrier,
      acquire: (...a: Parameters<typeof barrier.acquire>) => (
        quiesce.acquired++,
        barrier.acquire(...a)
      ),
    },
    runId: `auto-settle-${randomUUID()}`,
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas(opts.personas ?? CROSS_TENANT),
    send: async (who: string, req: RuntimeHttpRequest) => {
      const body = typeof req.body === 'string' ? req.body : undefined
      const r = app(who, req.method ?? 'GET', new URL(req.url).pathname, body)
      return { status: r.status, headers: { 'content-type': 'application/json' }, body: r.body }
    },
  })
  return { host, quiesce }
}

/** What one differential of an explore round sends as `(who, method, path, minted)`. */
type Send = (who: string, method: string, path: string, minted?: string) => Promise<string>
/** `id` is the owner's item, created by a setup write that carries the owner canary unless `plain`. */
interface DiffShape {
  readonly plain?: boolean
  readonly observed?: boolean
  readonly control?: (send: Send, id: string) => Promise<unknown>
  readonly probe: (send: Send, id: string) => Promise<unknown>
}

/** The host's reading of an explore round that ran `shapes` as differentials over the item store. */
async function readingOf(
  store: Omit<Parameters<typeof storeHost>[0], 'personas'> & {
    personas?: CodingProvePersonaInfo[]
  },
  shapes: readonly DiffShape[],
): Promise<ExploreAutoSettle> {
  const app = itemStore(store.leaky, store.deny, store.anonOpen)
  const exchanges: RecordedProveExchange[] = []
  const mints = new Map<string, { kind: string }>()
  const calls: DiffCallRecord[] = []
  const send: Send = async (who, method, path, minted) => {
    const seq = exchanges.length + 1
    const handle = minted === undefined ? null : `m${seq}`
    if (handle !== null) mints.set(handle, { kind: minted! })
    const body = method === 'GET' ? undefined : JSON.stringify({ name: handle ?? 'plain' })
    const res = app(who, method, path, body)
    const ex = {
      ...{ exchangeId: `ex${seq}`, seq, method, path, status: res.status, actorPersona: who },
      usedHandles: handle === null ? [] : [handle],
    } as unknown as RecordedProveExchange
    exchanges.push(ex)
    recordScopedExchange(ex)
    return res.body
  }
  const deps: KovoDiffDeps = {
    gate: op => op(),
    callScript: async (fn, args) => fn(...args),
    onCounter: undefined,
    bind: () => {},
    view: recorded => recorded.exchangeId,
    isOwnerCanary: handle => mints.get(handle)?.kind === 'victimCanary',
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: call => void calls.push(call),
    crossSite: { kind: 'none' },
  }
  const read = (id: string) => send('alice', 'GET', `/items/${id}`)
  for (const { plain, observed, control, probe } of shapes)
    await runTestArms(deps, {
      setup: async () => {
        const body = await send('alice', 'POST', '/items', plain ? undefined : 'victimCanary')
        return (JSON.parse(body) as { id: string }).id
      },
      control: id => (control === undefined ? read(id as string) : control(send, id as string)),
      ...(observed ? { observe: (id: unknown) => read(id as string) } : {}),
      probe: id => probe(send, id as string),
    })
  const core = {
    personaMap: new Map(attestedPersonas(store.personas ?? CROSS_TENANT).map(p => [p.id, p])),
  }
  const state = { exchanges, mints } as unknown as Pick<RoundState, 'exchanges' | 'mints'>
  return autoSettleOfExploreRound(core, state, { ok: true, cleanupWarnings: 0 }, calls)
}

/** The owner reads its own item, then `who` reads it. */
const readBy = (who: string): DiffShape => ({
  probe: (send, id) => send(who, 'GET', `/items/${id}`),
})

const proofOf = (s: ExploreAutoSettle, script: string): ProofScriptInput => {
  assert.equal(s.kind, 'promote')
  return { oracle: s.oracle, mode: s.mode, opId: s.op, script, timeoutMs: 4_000 }
}

describe('prove host: differential auto-settle reading (real phase engine, real registry)', () => {
  it('promotes a cross-tenant owner-canary read; only the untouched two-round kernel leaves open it', async () => {
    const settle = await readingOf({ leaky: true }, [readBy('bob')])
    assert.deepEqual(settle, {
      kind: 'promote',
      oracle: 'cross_tenant_read',
      mode: 'read',
      op: 'GET /items/:id',
      match: { op: 'GET /items/:id', control: 'alice', probe: 'bob' },
    })
    const { host, quiesce } = storeHost({ leaky: true })
    const proof = await host.runProofScript(proofOf(settle, READ_PROOF))
    assert.equal(proof.reasonCode, 'effect_policy_open', JSON.stringify(proof))
    assert.ok(quiesce.acquired > 0, 'the promoted proof rounds take their quiesce lease')
  })

  it('clean twin: 401 / 403 / 404 probes bail; a forced proof never confirms', async () => {
    for (const deny of [401, 403, 404]) {
      assert.deepEqual(await readingOf({ leaky: false, deny }, [readBy('bob')]), {
        kind: 'bail_denied',
        op: 'GET /items/:id',
        probe: 'bob',
        status: deny,
      })
      if (deny !== 404) continue
      const forced = await storeHost({ leaky: false, deny }).host.runProofScript({
        oracle: 'cross_tenant_read',
        mode: 'read',
        script: READ_PROOF,
        timeoutMs: 4_000,
      })
      assert.equal(forced.confirmed, false, 'clean twin: 0 FP')
      assert.equal(forced.reasonCode, 'probe_not_ok_or_empty_data')
    }
  })

  it('maps an observed PATCH / DELETE diff onto cross_tenant_write write / delete (registry fit, never the method)', async () => {
    const write = (method: 'PATCH' | 'DELETE', minted?: string): DiffShape => ({
      observed: true,
      control: (send, id) => send('alice', 'PATCH', `/items/${id}`),
      probe: (send, id) => send('bob', method, `/items/${id}`, minted),
    })
    const pick = (s: ExploreAutoSettle) => s.kind === 'promote' && [s.oracle, s.mode, s.op]
    assert.deepEqual(pick(await readingOf({ leaky: true }, [write('PATCH', 'mutationCanary')])), [
      'cross_tenant_write',
      'write',
      'PATCH /items/:id',
    ])
    assert.deepEqual(pick(await readingOf({ leaky: true }, [write('DELETE')])), [
      'cross_tenant_write',
      'delete',
      'DELETE /items/:id',
    ])
  })

  it('fails closed as ambiguous: two diffs, a canary-less diff, a same-tenant or an anonymous probe', async () => {
    const two = await readingOf({ leaky: true }, [readBy('bob'), readBy('bob')])
    assert.equal(two.kind, 'ambiguous')
    assert.equal(two.diffCalls, 2)
    assert.deepEqual(two.candidates, [
      { oracle: 'cross_tenant_read', mode: 'read', op: 'GET /items/:id' },
    ])
    const cases: [DiffShape, CodingProvePersonaInfo[], string][] = [
      [{ ...readBy('bob'), plain: true }, CROSS_TENANT, 'bob'],
      [readBy('carol'), SAME_TENANT, 'carol'],
      [readBy('anonymous'), CROSS_TENANT, 'anonymous'],
    ]
    for (const [shape, personas, probe] of cases) {
      const s = await readingOf({ leaky: true, anonOpen: true, personas }, [shape])
      assert.equal(s.kind, 'ambiguous', probe)
      assert.deepEqual(s.matches, [{ op: 'GET /items/:id', control: 'alice', probe }])
      assert.deepEqual(s.candidates, [], 'no relational registry mode fits: explicit --prove only')
    }
  })

  it('reads none without a diff (and takes no lease), for a same-persona diff and for a refused control', async () => {
    const { host, quiesce } = storeHost({ leaky: true })
    const plain = await host.runExploreScript({
      timeoutMs: 4_000,
      script: "await kovo.users.owner.fetch('/items/1')",
    })
    assert.equal(plain.ok, true, JSON.stringify(plain.error))
    assert.deepEqual(plain.autoSettle, { kind: 'none' })
    assert.equal(quiesce.acquired, 0, 'an explore round takes no proof-round lease')
    assert.deepEqual(await readingOf({ leaky: true }, [readBy('alice')]), { kind: 'none' })
    const refusedControl: DiffShape = {
      ...readBy('bob'),
      control: send => send('alice', 'GET', '/items/missing'),
    }
    assert.deepEqual(await readingOf({ leaky: true }, [refusedControl]), { kind: 'none' })
  })
})

describe('setup phase: the owner canary planting write maps onto victimSetup', () => {
  function diffRound(owned: ReadonlySet<string>) {
    const bound: ProveSlotMap[] = []
    const records: unknown[] = []
    let seq = 0
    const send = async (who: string, method: string, handles: readonly string[] = []) => {
      const ex = {
        exchangeId: `ex${++seq}`,
        method,
        path: '/items/1',
        actorPersona: who,
        usedHandles: handles,
      } as unknown as RecordedProveExchange
      recordScopedExchange(ex)
      return ex
    }
    const deps: KovoDiffDeps = {
      gate: op => op(),
      callScript: async (fn, args) => fn(...args),
      onCounter: undefined,
      bind: slots => void bound.push(slots),
      view: recorded => recorded.exchangeId,
      isOwnerCanary: handle => owned.has(handle),
      afterControl: async () => {},
      observesBeforeProbe: () => true,
      afterProbe: async () => {},
      record: call => void records.push(call),
      crossSite: { kind: 'none' },
    }
    const diff = (phases: TestArms) => runTestArms(deps, phases)
    return { diff, send, bound, records }
  }
  const arms = (send: (who: string, method: string) => Promise<unknown>) => ({
    control: () => send('alice', 'GET'),
    probe: () => send('bob', 'GET'),
  })

  it('binds the owner one canary-carrying setup exchange as victimSetup and records the call', async () => {
    const r = diffRound(new Set(['H1']))
    await r.diff({
      setup: async () => (await r.send('alice', 'GET'), await r.send('alice', 'POST', ['H1'])),
      ...arms(r.send),
    })
    assert.deepEqual(r.bound, [{ single: { victimSetup: 'ex2', probe: 'ex4' }, controls: ['ex3'] }])
    assert.deepEqual(r.records, [
      { victimSetup: 'ex2', control: 'ex3', beforeRead: null, probe: 'ex4', afterRead: null },
    ])
  })

  it('never binds another persona plant, one of several plants, or a non-canary handle', async () => {
    const setups: [string, (r: ReturnType<typeof diffRound>) => Promise<unknown>][] = [
      ['other persona', r => r.send('bob', 'POST', ['H1'])],
      [
        'several',
        async r => (await r.send('alice', 'POST', ['H1']), r.send('alice', 'POST', ['H1'])),
      ],
      ['not a canary', r => r.send('alice', 'POST', ['OTHER'])],
    ]
    for (const [name, setup] of setups) {
      const r = diffRound(new Set(['H1']))
      await r.diff({ setup: () => setup(r), ...arms(r.send) })
      assert.equal(r.bound[0]?.single['victimSetup'], undefined, name)
    }
  })
})

describe('worker: every differential reading renders raw facts; the host never runs --prove on its own', () => {
  const dirs: string[] = []
  after(() => {
    for (const d of dirs) rmSync(d, { recursive: true, force: true })
  })
  const match = { op: 'GET /items/:id', control: 'alice', probe: 'bob' }
  const PROMOTE: ExploreAutoSettle = {
    kind: 'promote',
    oracle: 'cross_tenant_read',
    mode: 'read',
    op: 'GET /items/:id',
    match,
  }
  const AMBIGUOUS: ExploreAutoSettle = {
    kind: 'ambiguous',
    diffCalls: 1,
    matches: [{ ...match, op: 'GET /docs/:id' }],
    candidates: [
      { oracle: 'cross_tenant_read', mode: 'read', op: 'GET /docs/:id' },
      { oracle: 'intra_tenant_rbac', mode: 'read', op: 'GET /docs/:id' },
    ],
  }
  const BAIL: ExploreAutoSettle = {
    kind: 'bail_denied',
    op: 'GET /items/:id',
    probe: 'bob',
    status: 403,
  }

  async function runWorker(settles: ExploreAutoSettle[]) {
    const proofs: ProofScriptInput[] = []
    const seen: string[] = []
    let calls = 0
    const turns = settles.map((_, i) => ({
      command: 'kovo-run',
      stdin: `await kovo.users.owner.fetch('/r${i + 1}')`,
    }))
    const llm: SwarmLlmPort = {
      model: 'mock',
      contextWindow: 200_000,
      calls: () => calls,
      spendUsd: () => 0,
      async complete(req) {
        // The previous tool result, plus the per-turn `[host progress]` tail appended after it.
        const last = req.messages.findLastIndex(m => m.role === 'tool')
        seen.push(JSON.stringify(last < 0 ? null : req.messages.slice(last)))
        const args = turns[calls]
        calls += 1
        const fn = args ? { name: 'bash', arguments: JSON.stringify(args) } : null
        const toolCalls = fn ? [{ id: `c${calls}`, type: 'function' as const, function: fn }] : []
        const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 }
        const finishReason = toolCalls.length > 0 ? 'tool_calls' : 'stop'
        return { text: 'probe', toolCalls, finishReason, usage, model: 'mock' }
      },
    }
    const outcome = (autoSettle: ExploreAutoSettle): ExploreScriptOutcome => ({
      ...{ ok: true, exitCode: 0, consoleLines: [], notes: [], browserExchanges: 0, exchanges: [] },
      autoSettle,
    })
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      allowedOrigins: ['http://app.test'],
      llm,
      personas: [{ id: 'alice', authenticated: true, tenant: 't-a', role: 'member' }],
      broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
      kernel: testKernelPort({
        listOracles: () => ['cross_tenant_read'],
        runExploreScript: async () => outcome(settles.shift()!),
        runProofScript: async input => {
          proofs.push(input)
          return { confirmed: false, oracle: input.oracle, round: 2, reasonCode: 'no_diff' }
        },
      }),
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      repo: null,
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: {
        recordEvent: () => undefined,
        recordCounter: () => {},
        spendUsd: () => 0,
        elapsedSec: () => 1,
      },
      surface: { read: () => null },
    }
    const scratchDir = join(mkdtempSync(join(tmpdir(), 'auto-settle-')), 'w1')
    dirs.push(scratchDir)
    await runMinimalCodingWorker({
      role: { kind: 'subworker', brief: '' } as const,
      rt,
      llm,
      board: new SwarmBoard(() => {}),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: 'http://app.test',
      sessionId: 's-w1',
      ...hostOnlySession(scratchDir),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 32_000,
      toolOutputMaxBytes: 16_384,
      runway: { kind: 'bounded', budgetUsd: 50, deadlineMs: () => null },
    })
    return { proofs, seen }
  }

  it('never proves a promote, bail or ambiguous reading; renders each as facts + commands', async () => {
    const { proofs, seen } = await runWorker([PROMOTE, BAIL, AMBIGUOUS])
    assert.deepEqual(proofs, [], 'the host never replays a round through --prove on its own')
    const [r1, r2, r3] = seen.slice(1)
    const prove = "kovo-run --prove cross_tenant_read --mode read --op 'GET /items/:id' --from"
    assert.ok(
      r1?.includes(
        `diff_settle: GET /items/:id control=alice probe=bob 2xx; one registry fit, prove it: ${prove} r1`,
      ),
      r1,
    )
    assert.ok(r1?.includes('exit=0'), 'the round keeps its explore exit code')
    assert.ok(r2?.includes('diff_settle: bail_denied GET /items/:id probe=bob status=403'), r2)
    for (const c of AMBIGUOUS.kind === 'ambiguous' ? AMBIGUOUS.candidates : [])
      assert.ok(
        r3?.includes(
          `kovo-run --prove ${c.oracle} --mode ${c.mode} --op 'GET /docs/:id' --from r3`,
        ),
        r3,
      )
  })
})

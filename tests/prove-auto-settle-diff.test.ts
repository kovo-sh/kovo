/**
 * Flash Conversion S2 (`FCJ-AUTO-PROVE: a`, `<5s`, `$0`, in-process fakes only): deterministic 1-to-1 auto-settlement of an
 * explore round's `kovo.diff` (`prove-auto-settle.ts`) and its worker-side promotion (`kovo-run-auto-settle.ts`).
 *   1. Real prove host + real registry: a cross-tenant owner-canary read diff reads `promote cross_tenant_read/read`
 *      and its promoted script confirms ONLY through the untouched two-round kernel; the clean twin (`404`) reads
 *      `bail_denied` with zero quiesce-lease acquisitions and a forced proof never confirms (0 FP). `401` / `403` bail
 *      too; a write / delete diff maps to `cross_tenant_write` `write` / `delete`; two diffs, a canary-less diff, a
 *      same-tenant or anonymous probe fail closed as `ambiguous`; no diff, a same-persona diff and a refused
 *      control read `none`.
 *   2. `kovo.diff` setup: the owner's one canary-planting setup write is bound `victimSetup` (never another persona's,
 *      never one of several).
 *   3. Real worker over a scripted kernel: `promote` runs `--prove` once per `(oracle, mode, op)` (a repeat is
 *      `already_promoted`), never after an abort; `bail_denied` / `ambiguous` never call the kernel's proof path and
 *      `ambiguous` renders its copy-paste override list and a `cross_principal_2xx` entry in `unproved_signals`.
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
import {
  AutoSettlePromotions,
  unpromotedMatchesOf,
} from '../src/server/engine/coding-swarm/kovo-run-auto-settle.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import { kovoDiffApi } from '../src/server/verify/coding-prove/prove-diff.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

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
  "await owner.fetch('/items', { method: 'POST', json: { name: kovo.mint.canary({ kind: 'owner' }) } })"
const READ_DIFF = `const { owner, outsider } = kovo.users
await kovo.diff({
  setup: async () => (await (${PLANT}).json()).id,
  control: id => owner.fetch('/items/' + id),
  probe: id => outsider.fetch('/items/' + id),
})`
const WRITE_DIFF = `const { owner, outsider } = kovo.users
await kovo.diff({
  setup: async () => (await (${PLANT}).json()).id,
  observe: id => owner.fetch('/items/' + id),
  control: id => owner.fetch('/items/' + id, { method: 'PATCH', json: { name: 'x' } }),
  probe: id => outsider.fetch('/items/' + id, PROBE_INIT),
})`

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
  const explore = async (script: string) => {
    const out = await host.runExploreScript({ timeoutMs: 4_000, script })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out.autoSettle
  }
  return { host, quiesce, explore }
}

const proofOf = (s: ExploreAutoSettle | undefined, script: string): ProofScriptInput => {
  assert.equal(s?.kind, 'promote')
  return { oracle: s.oracle, mode: s.mode, opId: s.op, script, timeoutMs: 4_000 }
}

describe('prove host: kovo.diff auto-settle reading (real sandbox, real registry)', () => {
  it('promotes a cross-tenant owner-canary read; only the untouched two-round kernel confirms it', async () => {
    const { host, quiesce, explore } = storeHost({ leaky: true })
    const settle = await explore(READ_DIFF)
    assert.deepEqual(settle, {
      kind: 'promote',
      oracle: 'cross_tenant_read',
      mode: 'read',
      op: 'GET /items/:id',
      match: { op: 'GET /items/:id', control: 'alice', probe: 'bob' },
    })
    assert.equal(quiesce.acquired, 0, 'the explore round reads it without any proof-round lease')
    const proof = await host.runProofScript(proofOf(settle, READ_DIFF))
    assert.equal(proof.confirmed, true, JSON.stringify(proof))
    assert.ok(quiesce.acquired > 0, 'the promoted proof rounds take their quiesce lease')
  })

  it('clean twin: 401 / 403 / 404 probes bail in the one explore round (no lease); a forced proof never confirms', async () => {
    for (const deny of [401, 403, 404]) {
      const { host, quiesce, explore } = storeHost({ leaky: false, deny })
      assert.deepEqual(await explore(READ_DIFF), {
        kind: 'bail_denied',
        op: 'GET /items/:id',
        probe: 'bob',
        status: deny,
      })
      assert.equal(quiesce.acquired, 0, `bail_denied ${deny}: zero quiesce acquisitions`)
      if (deny !== 404) continue
      const forced = await host.runProofScript({
        oracle: 'cross_tenant_read',
        mode: 'read',
        script: READ_DIFF,
        timeoutMs: 4_000,
      })
      assert.equal(forced.confirmed, false, 'clean twin: 0 FP')
    }
  })

  it('maps an observed PATCH / DELETE diff onto cross_tenant_write write / delete (registry fit, never the method)', async () => {
    const patch = WRITE_DIFF.replace(
      'PROBE_INIT',
      "{ method: 'PATCH', json: { name: kovo.mint.canary() } }",
    )
    const del = WRITE_DIFF.replace('PROBE_INIT', "{ method: 'DELETE' }")
    const pick = (s: ExploreAutoSettle | undefined) =>
      s?.kind === 'promote' && [s.oracle, s.mode, s.op]
    assert.deepEqual(pick(await storeHost({ leaky: true }).explore(patch)), [
      'cross_tenant_write',
      'write',
      'PATCH /items/:id',
    ])
    assert.deepEqual(pick(await storeHost({ leaky: true }).explore(del)), [
      'cross_tenant_write',
      'delete',
      'DELETE /items/:id',
    ])
  })

  it('fails closed as ambiguous: two diffs, a canary-less diff, a same-tenant or an anonymous probe', async () => {
    const twice = `${READ_DIFF}\n${READ_DIFF.replace('const { owner, outsider } = kovo.users', '')}`
    const two = await storeHost({ leaky: true }).explore(twice)
    assert.equal(two?.kind, 'ambiguous')
    assert.equal(two.diffCalls, 2)
    assert.deepEqual(two.candidates, [
      { oracle: 'cross_tenant_read', mode: 'read', op: 'GET /items/:id' },
    ])
    const bare = `const { owner, outsider } = kovo.users
      const id = (await (await owner.fetch('/items', { method: 'POST', json: { name: 'plain' } })).json()).id
      await kovo.diff({ control: () => owner.fetch('/items/' + id), probe: () => outsider.fetch('/items/' + id) })`
    const cases: [string, CodingProvePersonaInfo[], string][] = [
      [bare, CROSS_TENANT, 'bob'],
      [READ_DIFF.replaceAll('outsider', 'peer'), SAME_TENANT, 'carol'],
      [READ_DIFF.replaceAll('outsider', 'anon'), CROSS_TENANT, 'anonymous'],
    ]
    for (const [script, personas, probe] of cases) {
      const s = await storeHost({ leaky: true, anonOpen: true, personas }).explore(script)
      assert.equal(s?.kind, 'ambiguous', probe)
      assert.deepEqual(s.matches, [{ op: 'GET /items/:id', control: 'alice', probe }])
      assert.deepEqual(s.candidates, [], 'no relational registry mode fits: explicit --prove only')
    }
  })

  it('reads none without a diff, for a same-persona diff and for a refused control', async () => {
    const { explore } = storeHost({ leaky: true })
    assert.deepEqual(await explore("await kovo.users.owner.fetch('/items/1')"), { kind: 'none' })
    assert.deepEqual(await explore(READ_DIFF.replace('outsider.fetch', 'owner.fetch')), {
      kind: 'none',
    })
    const refusedControl = READ_DIFF.replace(
      "owner.fetch('/items/' + id)",
      "owner.fetch('/missing')",
    )
    assert.deepEqual(await explore(refusedControl), { kind: 'none' })
  })
})

describe('kovo.diff setup: the owner canary planting write maps onto victimSetup', () => {
  function diffRound(owned: ReadonlySet<string>) {
    const bound: Record<string, string>[] = []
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
    const diff = kovoDiffApi({
      gate: op => op(),
      callScript: async (fn, args) => fn(...args),
      onCounter: undefined,
      bind: slots => void bound.push({ ...slots }),
      view: recorded => recorded.exchangeId,
      isOwnerCanary: handle => owned.has(handle),
      afterControl: async () => {},
      record: call => void records.push(call),
      crossSite: { kind: 'none' },
    })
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
    assert.deepEqual(r.bound, [{ victimSetup: 'ex2', control: 'ex3', probe: 'ex4' }])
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
      assert.equal(r.bound[0]?.['victimSetup'], undefined, name)
    }
  })
})

describe('worker: promote -> kovo-run --prove once per (oracle, mode, op); bail / ambiguous never prove', () => {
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

  async function runWorker(settles: ExploreAutoSettle[], abortOnExplore = false) {
    const proofs: ProofScriptInput[] = []
    const seen: string[] = []
    const stop = new AbortController()
    let calls = 0
    const turns = settles.map((_, i) => ({
      command: 'kovo-run',
      stdin: `await kovo.diff(/* r${i + 1} */)`,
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
        runExploreScript: async () => {
          if (abortOnExplore) stop.abort()
          return outcome(settles.shift()!)
        },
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
      role: { kind: 'child', mode: 'verify', brief: '' } as const,
      rt,
      llm,
      board: new SwarmBoard(() => {}),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: 'http://app.test',
      sessionId: 's-w1',
      scratchDir,
      signal: stop.signal,
      admitTurn: () => true,
      contextWindow: 32_000,
      toolOutputMaxBytes: 16_384,
      budgetUsd: 50,
    })
    return { proofs, seen }
  }

  it('promotes once, dedupes the repeat, never proves a bail or an ambiguous reading', async () => {
    const { proofs, seen } = await runWorker([PROMOTE, PROMOTE, BAIL, AMBIGUOUS])
    assert.deepEqual(
      proofs.map(p => [p.oracle, p.mode, p.opId, p.script]),
      [['cross_tenant_read', 'read', 'GET /items/:id', 'await kovo.diff(/* r1 */)']],
    )
    const [r1, r2, r3, r4] = seen.slice(1)
    const prove = "kovo-run --prove cross_tenant_read --mode read --op 'GET /items/:id' --from"
    assert.ok(
      r1?.includes(`[auto-settle] GET /items/:id control=alice probe=bob 2xx -> ${prove} r1`),
      r1,
    )
    assert.ok(r1?.includes('no_diff'), 'the promoted verdict follows the round output')
    // The explore round exited 0; the promoted proof was rejected, so the tool result exits with ITS code.
    assert.ok(r1?.includes('exit=1') && !r1.includes('exit=0'), r1)
    assert.ok(r2?.includes('exit=0'), 'a non-promoting round keeps the explore exit code')
    assert.ok(
      r2?.includes(
        `already promoted once as cross_tenant_read --mode read; explicit replay: ${prove} r2`,
      ),
      r2,
    )
    assert.ok(r3?.includes('auto_settle: bail_denied GET /items/:id probe=bob status=403'), r3)
    for (const c of AMBIGUOUS.kind === 'ambiguous' ? AMBIGUOUS.candidates : [])
      assert.ok(
        r4?.includes(
          `kovo-run --prove ${c.oracle} --mode ${c.mode} --op 'GET /docs/:id' --from r4`,
        ),
        r4,
      )
    assert.ok(
      r4?.includes('cross_principal_2xx(bob)'),
      'the unpromoted match rides unproved_signals',
    )
  })

  it('never promotes once the run was aborted', async () => {
    const { proofs } = await runWorker([PROMOTE], true)
    assert.deepEqual(proofs, [])
  })

  it('plans: dedupe key is (oracle, mode, op); every unsettled match surfaces', () => {
    const ledger = new AutoSettlePromotions()
    const first = ledger.plan(PROMOTE, false)
    assert.equal(first.kind, 'promote')
    // The claimed promotion still surfaces its match: only a settled verdict on the operation retires it, so a
    // promotion that never reaches one (host error, unsettled reject) never hides its cross-principal signal.
    assert.deepEqual(unpromotedMatchesOf(first), [match])
    assert.equal(ledger.plan({ ...PROMOTE, mode: 'delete' }, false).kind, 'promote')
    const repeat = ledger.plan(PROMOTE, false)
    assert.equal(repeat.kind, 'already_promoted')
    assert.deepEqual(unpromotedMatchesOf(repeat), [match])
    assert.equal(ledger.plan({ ...PROMOTE, op: 'GET /docs/:id' }, true).kind, 'aborted')
    assert.deepEqual(unpromotedMatchesOf(ledger.plan(BAIL, false)), [])
    assert.deepEqual(unpromotedMatchesOf(ledger.plan(AMBIGUOUS, false)), AMBIGUOUS.matches)
    assert.equal(ledger.plan({ kind: 'none' }, false).kind, 'none')
  })
})

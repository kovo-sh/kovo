/**
 * The differential's proof path and its setup phase (`<5s`, `$0`, in-process fakes only):
 *   1. a cross-tenant owner-canary read settles ONLY through the two-round kernel, under the proof rounds' quiesce lease;
 *      the clean twin (`404`) never confirms (0 FP); an explore round takes no lease;
 *   2. the owner's one canary-planting setup write is bound `victimSetup` (never another persona's, never one of several).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { KovoDiffDeps } from '../src/server/verify/coding-prove/prove-diff.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import type { ProveSlotMap } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  differentialOf,
  newRoundPhaseLedger,
} from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { runTestArms, type TestArms } from './helpers/diff-arms.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const persona = (id: string, tenant: string): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: 'member',
  authenticated: true,
  routingHeaders: {},
})
const CROSS_TENANT = [persona('alice', 't-a'), persona('bob', 't-b')]

const PLANT =
  "await owner.fetch('/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } })"
const READ_PROOF = `const { owner, outsider } = kovo.users
await kovo.setup(async () => (await (${PLANT}).json()).id)
await kovo.control(id => owner.fetch('/items/' + id))
await kovo.probe(id => outsider.fetch('/items/' + id))`

/** A tiny item store: `leaky` serves any tenant's item to any authenticated persona; the clean twin answers `404`. */
function itemStore(leaky: boolean) {
  const items = new Map<string, { owner: string; name: unknown }>()
  let next = 41
  return (who: string, method: string, path: string, body: string | undefined) => {
    if (who === 'anonymous') return { status: 401, body: '{}' }
    if (method === 'POST' && path === '/items') {
      const id = String(++next)
      items.set(id, { owner: who, name: (JSON.parse(body ?? '{}') as { name?: unknown }).name })
      return { status: 201, body: JSON.stringify({ id }) }
    }
    const item = items.get(path.split('/')[2] ?? '')
    if (item === undefined) return { status: 404, body: '{}' }
    if (!leaky && item.owner !== who) return { status: 404, body: '{}' }
    return { status: 200, body: JSON.stringify(item) }
  }
}

/** A real prove host over the store, counting every proof-round quiesce lease acquisition. */
function storeHost(leaky: boolean) {
  const app = itemStore(leaky)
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
    runId: `diff-proof-${randomUUID()}`,
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas(CROSS_TENANT),
    send: async (who: string, req: RuntimeHttpRequest) => {
      const body = typeof req.body === 'string' ? req.body : undefined
      const r = app(who, req.method ?? 'GET', new URL(req.url).pathname, body)
      return { status: r.status, headers: { 'content-type': 'application/json' }, body: r.body }
    },
  })
  return { host, quiesce }
}

describe('prove host: the two-round kernel alone settles a differential', () => {
  const READ_CALL = { oracle: 'cross_tenant_read', mode: 'read', timeoutMs: 4_000 } as const

  it('vulnerable twin: a cross-tenant owner-canary read is left open by the two-round kernel, under its lease', async () => {
    const { host, quiesce } = storeHost(true)
    const proof = await host.runProofScript({
      ...READ_CALL,
      opId: 'GET /items/:id',
      script: READ_PROOF,
    })
    assert.equal(proof.reasonCode, 'effect_policy_open', JSON.stringify(proof))
    assert.ok(quiesce.acquired > 0, 'the proof rounds take their quiesce lease')
  })

  it('clean twin: a proof against an owner-scoped store never confirms', async () => {
    const forced = await storeHost(false).host.runProofScript({ ...READ_CALL, script: READ_PROOF })
    assert.equal(forced.confirmed, false, 'clean twin: 0 FP')
    assert.equal(forced.reasonCode, 'probe_not_ok_or_empty_data')
  })

  it('an explore round takes no proof-round lease', async () => {
    const { host, quiesce } = storeHost(true)
    const plain = await host.runExploreScript({
      timeoutMs: 4_000,
      script: "await kovo.users.owner.fetch('/items/1')",
    })
    assert.equal(plain.ok, true, JSON.stringify(plain.error))
    assert.equal(quiesce.acquired, 0)
  })
})

describe('setup phase: the owner canary planting write maps onto victimSetup', () => {
  function diffRound(owned: ReadonlySet<string>) {
    const bound: ProveSlotMap[] = []
    const ledger = newRoundPhaseLedger()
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
      isSinkHandle: () => false,
      isBlindExecHandle: () => false,
      readsFsSentinel: () => false,
      onStagedSentinelRead: () => {},
      afterControl: async () => {},
      observesBeforeProbe: () => true,
      afterProbe: async () => {},
      crossSite: { kind: 'none' },
    }
    const diff = (phases: TestArms) => runTestArms(deps, phases, ledger)
    return { diff, send, bound, recorded: () => differentialOf(ledger.records) }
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
    assert.deepEqual(r.recorded(), {
      victimSetup: 'ex2',
      control: 'ex3',
      beforeRead: null,
      probe: 'ex4',
      afterRead: null,
    })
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

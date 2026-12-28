/**
 * RSR-W0 (`DECISION: RSR-EXEC: a + b`, Rung-1, < 5s, loopback only): custody bugs + their real-wire twin.
 *
 *   1. Session routing: `resolveIsolatedSessionKey` routes every `authMutation` probe onto the shared persona session
 *      (a mutated credential never mints an isolated login).
 *   2. Restore ordering: the restore re-probe runs after every script `afterEach` restore and BEFORE the host teardown
 *      the sandbox registered at round open (the revocation jar release). An unpinned round never verifies (fail
 *      closed: the epoch stays open).
 *   3. Real-wire twin (loopback HTTP store, real kernel): a setup-created object's proof reaches the kernel's open effect
 *      policy; against an owner-scoped store the same proof never confirms (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { AuthMutation } from '../src/replay-spec.ts'
import { resolveIsolatedSessionKey } from '../src/server/broker-session-isolation.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  type GrantRestoreProbe,
  OriginStateEpochLedger,
  pinRestoreVerificationSlot,
} from '../src/server/verify/coding-prove/prove-origin-state-epoch.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

// ---- 1. authMutation session routing ----

const ALG_NONE: AuthMutation = { kind: 'alg_none' }
describe('authMutation probes never ride an isolated login', () => {
  it('an authMutation probe rides the shared persona session (never an isolated login)', () => {
    const req = { session: 'probe-1', authMutation: ALG_NONE }
    assert.equal(resolveIsolatedSessionKey(req, { personaHandle: 'member_a' }), null)
  })
})

// ---- 2. restore ordering vs the sandbox's round-open host teardown ----

const ORIGIN = 'http://127.0.0.1:4100'
const recorded = (path: string, persona: string, status: number) =>
  ({
    exchangeId: `x-${path}`,
    origin: ORIGIN,
    path,
    actorPersona: persona,
    status,
  }) as RecordedProveExchange
const probe: GrantRestoreProbe = {
  principal: 'principal_a',
  persona: 'principal_a',
  gate: recorded('/gate', 'principal_a', 200),
  deniedStatus: 403,
  alive: recorded('/me', 'principal_a', 200),
  grantExchangeId: 'x-/gate',
}
const runLifo = async (deferred: Array<() => unknown>) => {
  for (const cleanup of [...deferred].reverse()) await cleanup()
}

describe('restore verification runs before the round-open jar release', () => {
  it('orders script restore -> host re-probe -> revocation jar release; a released jar is never re-probed', async () => {
    const order: string[] = []
    const wire = { gate: 200, jarReleased: false }
    const deferred: Array<() => unknown> = []
    // The sandbox's round-open teardown (registered first, runs last): the revocation round jar release.
    deferred.push(() => {
      order.push('jar_release')
      wire.jarReleased = true
    })
    pinRestoreVerificationSlot({ deferred })
    deferred.push(() => {
      order.push('script_restore')
      wire.gate = 403
    })
    const counters: string[] = []
    const ledger = new OriginStateEpochLedger(n => void counters.push(n))
    ledger.open(ORIGIN, 'principal_a', null, 'x-/gate')
    ledger.scheduleRestoreVerification(deferred, ORIGIN, [probe], async (src, persona) => {
      assert.equal(wire.jarReleased, false, 're-probe rides the live round jar')
      order.push(`reprobe_${src.path}`)
      return recorded(src.path, persona, src.path === '/gate' ? wire.gate : 200)
    })
    await runLifo(deferred)
    assert.deepEqual(order, ['script_restore', 'reprobe_/gate', 'reprobe_/me', 'jar_release'])
    assert.deepEqual(
      ledger.openEpochs(ORIGIN).map(e => e.principal),
      [],
    )
  })

  it('an unpinned round never verifies: the epoch stays open (fail closed)', async () => {
    const counters: string[] = []
    const ledger = new OriginStateEpochLedger(n => void counters.push(n))
    const deferred: Array<() => unknown> = []
    ledger.scheduleRestoreVerification(deferred, ORIGIN, [probe], async (src, p) =>
      recorded(src.path, p, src.path === '/gate' ? 403 : 200),
    )
    await runLifo(deferred)
    assert.equal(deferred.length, 0)
    assert.deepEqual(
      ledger.openEpochs(ORIGIN).map(e => e.principal),
      ['principal_a'],
    )
    assert.ok(counters.includes('coding_prove.state_epoch.restore_slot_unpinned'))
  })
})

// ---- 3. real-wire proof twin ----

const persona = (id: string, tenant: string): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: 'member',
  authenticated: true,
  routingHeaders: {},
})

/**
 * An item store (anonymous `401`): `leaky` serves any tenant's item to any authenticated persona; the clean twin answers
 * another tenant `404`.
 */
function itemStore(leaky: boolean) {
  const items = new Map<string, { owner: string; name: unknown }>()
  let next = 41
  return (who: string, method: string, path: string, body: string) => {
    if (who === 'anonymous') return { status: 401, body: '{}' }
    const parsed = (JSON.parse(body || '{}') as { name?: unknown }).name
    if (method === 'POST' && path === '/items') {
      const id = String(++next)
      items.set(id, { owner: who, name: parsed })
      return { status: 201, body: JSON.stringify({ id }) }
    }
    const item = items.get(path.split('/')[2] ?? '')
    if (item === undefined || (!leaky && item.owner !== who)) return { status: 404, body: '{}' }
    if (method === 'PATCH') item.name = parsed
    return { status: 200, body: JSON.stringify(item) }
  }
}

/**
 * Real-wire twin: a loopback HTTP item store (`x-persona` names the caller) behind a real prove host and the real
 * kernel (`proveHostTestPorts`); every brokered request crosses the loopback socket.
 */
async function loopbackStoreHost(t: Pick<TestContext, 'after'>, leaky: boolean) {
  const app = itemStore(leaky)
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const who = String(req.headers['x-persona'] ?? 'anonymous')
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const r = app(who, req.method ?? 'GET', path, raw)
      res.writeHead(r.status, { 'content-type': 'application/json' })
      res.end(r.body)
    })
  })
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `rsr-twin-${randomUUID()}`,
    targetOrigin: listener.origin,
    personas: attestedPersonas([persona('alice', 't-a'), persona('bob', 't-b')]),
    send: async (who: string, req: RuntimeHttpRequest) => {
      const url = new URL(req.url)
      const res = await fetch(`${listener.origin}${url.pathname}${url.search}`, {
        method: req.method ?? 'GET',
        headers: { 'content-type': 'application/json', 'x-persona': who },
        body: typeof req.body === 'string' ? req.body : undefined,
        redirect: 'manual',
      })
      return {
        status: res.status,
        headers: { 'content-type': 'application/json' },
        body: await res.text(),
      }
    },
  })
  return host
}

const PLANT =
  "await owner.fetch('/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } })"
const READ_DIFF = `const { owner, outsider } = kovo.users
await kovo.setup(async () => (await (${PLANT}).json()).id)
await kovo.control(id => owner.fetch('/items/' + id))
await kovo.probe(id => outsider.fetch('/items/' + id))`
/** The outer `reasonCode` of a two-round proof the untouched kernel confirmed. */
const CONFIRMED_REASON = 'kernel_confirmed'

describe('real-wire proof twin: a setup-created object, an owner-scoped clean twin', () => {
  it('vulnerable twin: a setup-created object read cross-tenant is left open by the real kernel', async t => {
    const proof = await (
      await loopbackStoreHost(t, true)
    ).runProofScript({
      oracle: 'cross_tenant_read',
      mode: 'read',
      opId: 'GET /items/:id',
      script: READ_DIFF,
      timeoutMs: 4_000,
    })
    assert.equal(proof.reasonCode, 'effect_policy_open', JSON.stringify(proof))
  })

  it('clean twin: a proof against an owner-scoped store never confirms (0 FP)', async t => {
    const forced = await (
      await loopbackStoreHost(t, false)
    ).runProofScript({
      oracle: 'cross_tenant_read',
      mode: 'read',
      script: READ_DIFF,
      timeoutMs: 4_000,
    })
    assert.equal(forced.confirmed, false, JSON.stringify(forced))
    assert.notEqual(forced.reasonCode, CONFIRMED_REASON)
  })
})

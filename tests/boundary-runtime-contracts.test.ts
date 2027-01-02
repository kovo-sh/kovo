/**
 * The runtime contracts of the brokered wire, the fork sign-in, the provider circuit and the lead selection (< 5s, `$0`):
 * each one trips on its broken state, stays silent on the healthy one next to it, and records no raw text. The wired
 * seams run for real where a loopback socket or a pure call reaches them.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  ForkLoginLatches,
  lostInClone,
  noteForkLogin,
} from '../src/server/boundary/auth/fork-session-contracts.ts'
import { forkLoginEgress } from '../src/server/boundary/auth/persona-auth.ts'
import { egressRawHttp1 } from '../src/server/boundary/egress/gateway.ts'
import { defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import {
  assertForkHopIsolated,
  assertPinnedPeer,
  assertSharedWriteJudged,
  WithheldPageRequests,
} from '../src/server/boundary/transport/broker-contracts.ts'
import { resolveJarKey } from '../src/server/boundary/transport/broker-jar-key.ts'
import {
  ContractViolationError,
  createContractScope,
  withContractScope,
  type ContractId,
  type ContractScope,
} from '../src/server/core/contracts/index.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/runtime/llm/provider-circuit.ts'
import { checkStreamDropEpisode } from '../src/server/runtime/llm/provider-contracts.ts'
import { promiseHooksActive } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { vetoDisjointSelection } from '../src/server/verify/leads/lead-admission-contracts.ts'
import type { WireLeadSelection } from '../src/server/verify/leads/lead-admission.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

const strict = (): ContractScope => createContractScope({ kind: 'enforce', expectDiagnostics: [] })
const idsOf = (scope: ContractScope): ContractId[] => scope.trips().map(t => t.first.id)

/** `broken` trips `id` alone in a strict scope: thrown unless it is a diagnostic, and never clean afterwards. */
function trips(id: string, broken: () => unknown, severity: 'thrown' | 'diagnostic'): void {
  const scope = strict()
  if (severity === 'thrown')
    assert.throws(() => withContractScope(scope, broken), ContractViolationError)
  else withContractScope(scope, broken)
  assert.deepEqual(idsOf(scope), [id])
  assert.throws(() => scope.assertClean())
}

function silent(healthy: () => unknown): void {
  const scope = strict()
  withContractScope(scope, healthy)
  assert.deepEqual(idsOf(scope), [])
  scope.assertClean()
}

const DIAL = {
  forkId: 'f1',
  loopbackOrigin: 'http://127.0.0.1:4201',
  canonicalOrigin: 'http://127.0.0.1:4100',
  s0Epoch: 's0-a',
  templateId: null,
}
const jarKeyOf = (forkDial?: typeof DIAL): string =>
  resolveJarKey({
    ...{ runId: 'run-1', assignmentId: 'a1', persona: 'alice', session: 'jar-r1' },
    ...(forkDial ? { forkDial } : {}),
  }).assignmentKey

describe('boundary.egress.pinned_dial_matches_policy', () => {
  const pinned = [{ address: '127.0.0.1' }, { address: '::1' }]

  it('trips when another peer answered', () => {
    trips(
      'boundary.egress.pinned_dial_matches_policy',
      () => assertPinnedPeer({ remoteAddress: '127.0.0.2' }, pinned),
      'thrown',
    )
  })

  it('reads every spelling of a pinned address as that address', () => {
    silent(() => {
      assertPinnedPeer({ remoteAddress: '::ffff:127.0.0.1' }, pinned)
      assertPinnedPeer({ remoteAddress: '0:0:0:0:0:0:0:1' }, pinned)
      assertPinnedPeer({ remoteAddress: undefined }, pinned)
      assertPinnedPeer(null, pinned)
    })
  })

  it('stays silent on a real loopback exchange', async t => {
    const { origin } = await listenDisposable(t, (_req, res) => void res.end('ok'))
    const url = new URL(origin)
    const scope = strict()
    const res = await withContractScope(scope, () =>
      egressRawHttp1(
        url,
        { address: '127.0.0.1', family: 4 },
        {
          signal: AbortSignal.timeout(4_000),
        },
      ),
    )
    assert.equal(res.status, 200)
    scope.assertClean()
  })
})

describe('boundary.broker.fork_host_and_jar_isolated', () => {
  const id = 'boundary.broker.fork_host_and_jar_isolated'

  it('trips on the live host, the live jar, and a sibling fork jar', () => {
    const sameHost = { ...DIAL, loopbackOrigin: DIAL.canonicalOrigin }
    trips(id, () => assertForkHopIsolated(sameHost, null), 'thrown')
    trips(id, () => assertForkHopIsolated(DIAL, jarKeyOf()), 'thrown')
    trips(id, () => assertForkHopIsolated(DIAL, jarKeyOf({ ...DIAL, forkId: 'f11' })), 'thrown')
    trips(id, () => assertForkHopIsolated(null, jarKeyOf(DIAL)), 'thrown')
  })

  it('stays silent on the jar keys the broker really resolves, and on a fork sign-in', () => {
    silent(() => {
      assertForkHopIsolated(DIAL, jarKeyOf(DIAL))
      assertForkHopIsolated(null, jarKeyOf())
      assertForkHopIsolated(DIAL, null)
      forkLoginEgress(defaultEgressBoundary, DIAL)
    })
  })
})

describe('boundary.egress.mutating_shared_hop_judged', () => {
  const id = 'boundary.egress.mutating_shared_hop_judged'
  const write = { mutating: true, sealed: true, judgeOpen: true, basis: 'no_concern' } as const

  it('trips on a write past an unsealed run or a closed judge', () => {
    trips(id, () => assertSharedWriteJudged({ ...write, sealed: false }), 'thrown')
    trips(id, () => assertSharedWriteJudged({ ...write, judgeOpen: false }), 'thrown')
  })

  it('stays silent on a judged write and on any read', () => {
    silent(() => {
      assertSharedWriteJudged(write)
      assertSharedWriteJudged({ ...write, mutating: false, sealed: false })
    })
  })
})

describe('boundary.browser.withheld_write_never_evidenced', () => {
  const refusing = {
    kind: 'admitted',
    admit: ({ method }: { method: string }) =>
      method === 'GET' ? Promise.resolve() : Promise.reject(new Error('withheld')),
    admitTunnel: () => Promise.resolve(),
    admitClientMessage: () => Promise.resolve(),
  } as const

  it('trips in the opener scope when a withheld request is answered, whatever scope the callback runs in', async () => {
    const [opener, foreign] = [strict(), strict()]
    const withheld = withContractScope(opener, () => new WithheldPageRequests())
    const [read, write] = [{}, {}]
    let current = read
    const guard = withheld.watch(refusing, () => current)
    assert.equal(guard.kind, 'admitted')
    if (guard.kind !== 'admitted') return
    await guard.admit({ method: 'GET', url: 'http://127.0.0.1:1/' })
    current = write
    await assert.rejects(guard.admit({ method: 'POST', url: 'http://127.0.0.1:1/' }), /withheld/)
    withContractScope(foreign, () => {
      withheld.assertAnswerable(read)
      withheld.assertAnswerable(undefined)
      assert.deepEqual(idsOf(opener), [])
      assert.throws(() => withheld.assertAnswerable(write), ContractViolationError)
    })
    assert.deepEqual(idsOf(opener), ['boundary.browser.withheld_write_never_evidenced'])
    foreign.assertClean()
  })
})

describe('boundary.auth.fork_login_bounce_unhealed', () => {
  const key = { runId: 'run-1', s0Epoch: 's0-a', personaHandle: 'alice', forkId: 'fork-1' }
  const lost = { kind: 'lost', reason: 'signed_out_differential' } as const

  it('trips, without throwing, on a bounce no fork login healed; the error is masked', () => {
    const scope = strict()
    const error = 'Error: password hunter2 refused'
    withContractScope(scope, () => {
      noteForkLogin({ healed: true, latched: false, status: 302, error: null })
      noteForkLogin({ healed: false, latched: false, status: 302, error })
    })
    assert.deepEqual(idsOf(scope), ['boundary.auth.fork_login_bounce_unhealed'])
    assert.equal(JSON.stringify(scope.trips()).includes('hunter2'), false)
  })

  it('latches per run, `S_0` and persona, never for a hop that tests its own credential', () => {
    const latches = new ForkLoginLatches()
    assert.deepEqual(latches.settleCarry(key, lost), { prior: null, status: lost })
    assert.equal(latches.settleCarry(key, lost), null)
    latches.settleCarry({ ...key, s0Epoch: null }, lost)
    assert.equal(latches.requiresLogin({ ...key, s0Epoch: null }, {}), false)
    assert.equal(latches.requiresLogin(key, {}), true)
    assert.equal(latches.requiresLogin({ ...key, forkId: 'fork-2' }, {}), true)
    for (const probe of [
      { authMutation: { kind: 'alg_none' } },
      { disableAutoReauth: true },
      { allowSessionDestructive: true },
    ])
      assert.equal(latches.requiresLogin(key, probe), false)
    for (const other of [{ runId: 'run-2' }, { s0Epoch: 's0-b' }, { personaHandle: 'bob' }])
      assert.equal(latches.requiresLogin({ ...key, ...other }, {}), false)
    latches.disposeRun('run-1')
    assert.equal(latches.requiresLogin(key, {}), false)
  })

  it('learns nothing from a session the fork itself ended', () => {
    assert.equal(lostInClone({ expired: true, reason: 'login_redirect' }), true)
    assert.equal(lostInClone({ expired: true, reason: 'session_end_wire' }), false)
  })
})

describe('runtime.llm.stream_drop_episode_accounting', () => {
  it('trips on a drop counted twice or never demoted', () => {
    const id = 'runtime.llm.stream_drop_episode_accounting'
    const once = { strikes: 1, demotions: 1, failbackPolicy: true }
    trips(id, () => checkStreamDropEpisode({ ...once, strikes: 2 }), 'diagnostic')
    trips(id, () => checkStreamDropEpisode({ ...once, demotions: 0 }), 'diagnostic')
    trips(id, () => checkStreamDropEpisode({ ...once, failbackPolicy: false }), 'diagnostic')
  })

  it('stays silent on a real burst, overlapping drops and a recovery included', () => {
    silent(() => {
      for (const failback of [
        null,
        { floorMs: 10, ceilingMs: 100, stickyConsecutiveStalls: 3, stickyCooldownMs: 200 },
      ]) {
        let now = 0
        const router = new ProviderCircuitBreakerRouter({ now: () => now, failback })
        for (let i = 0; i < 6; i += 1) {
          now += 50
          router.recordFailure('p', { kind: 'stream_drop', startedAtMs: now - 1 })
          router.recordFailure('p', { kind: 'stream_drop', startedAtMs: now - 10 })
          if (i === 3) router.recordSuccess('p', null)
        }
      }
    })
  })
})

describe('verify.leads.veto_disjoint_from_admitted', () => {
  const lead = { origin: 'http://a.test', operationKey: 'GET /x/{id}', oracle: 'bola' }
  const selection = (vulnClass: string): WireLeadSelection =>
    ({
      ...{ leads: [lead], drops: new Map(), refutingCapsules: 1 },
      wireVetoes: [{ origin: lead.origin, operationKey: lead.operationKey, vulnClass }],
    }) as unknown as WireLeadSelection

  it('trips when a claim is admitted and vetoed at once', () => {
    const id = 'verify.leads.veto_disjoint_from_admitted'
    trips(id, () => vetoDisjointSelection(selection('bola')), 'thrown')
  })

  it('lets another oracle of the operation be vetoed, and returns the selection as is', () => {
    const kept = selection('intra_tenant_rbac')
    silent(() => assert.equal(vetoDisjointSelection(kept), kept))
  })
})

describe('verify.prove.duplicate_slot_binding_loop', () => {
  const OWNER: LoopbackPersona = {
    ...{ handle: 'owner', tenant: 'tenant-a', role: 'member' },
    token: 'sess-owner-7b1d02c94e',
  }
  it('counts every refused rebind of a filled exchange', async t => {
    const origin = await startJsonFixture(t, [OWNER], () => [200, { ok: true }])
    const { host } = loopbackProveHost(t, origin, [OWNER])
    // The recorded baseline read, offered again as the probe's own `before` readback.
    const prove = (options: string) =>
      host.runProofScript({
        oracle: 'app_stated_limits',
        script: `
          const read = () => kovo.user('owner').fetch('/items/1')
          const baseline = await kovo.control('baseline', read)
          await kovo.probe(read, ${options})`,
      })
    const scope = strict()
    await withContractScope(scope, async () => {
      await prove('{}')
      assert.deepEqual(idsOf(scope), [])
      for (let i = 0; i < 3; i += 1) {
        const out = await prove('{ before: baseline }')
        assert.equal(out.reasonCode, 'sandbox_api_misuse', String(out.hint))
        assert.match(out.hint ?? '', /already holds slot \\?"baseline/)
      }
    })
    const [trip, ...others] = scope.trips()
    assert.equal(trip?.first.id, 'verify.prove.duplicate_slot_binding_loop')
    assert.deepEqual([trip?.count, others.length], [3, 0])
  })
})

it('no contract installs a promise hook, which proof realms refuse to run under', async () => {
  const active = await withContractScope(strict(), async () => {
    new WithheldPageRequests().assertAnswerable({})
    return await promiseHooksActive()
  })
  assert.equal(active, false)
})

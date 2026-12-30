/**
 * Rung 1 (<5s, `$0`): the two forks of a self-grant round, and twin freshness read per universe. Real prove host, round
 * sandbox, broker fork dial, fact log, dispatch ledger and untouched kernel over one loopback app per universe; the lab's
 * fork checkout (the container boundary) is the one scripted edge.
 *   (1) `transitionToTwinFork` seals the main slice, awaits the main fork's disposal, then checks the twin fork out; a round
 *       it cannot move, a failed disposal and a refused checkout never reach a second or the live universe;
 *   (2) `sealForkSliceAttestation` seals each fork's slice on its own, and refuses any exchange of the other;
 *   (3) a twin that acted on another fork is fresh on this one, while on the shared origin it is still refuted. The app
 *       that ignores the field never confirms (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  countForkIsolation,
  sealForkIsolationAttestation,
  sealForkSliceAttestation,
  type AttestedForkIsolation,
} from '../src/server/verify/coding-prove/prove-fork-isolation.ts'
import {
  enterSettlementFork,
  releaseRoundFork,
  transitionToTwinFork,
} from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import {
  bindRecordedEvidence,
  type ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { twinRunLogOf } from '../src/server/verify/coding-prove/prove-twin-freshness.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type AppTwin = 'vulnerable' | 'clean'

const PERSONAS: readonly LoopbackPersona[] = ['ada', 'mia', 'pat'].map(handle => ({
  handle,
  tenant: 'acme',
  role: handle === 'ada' ? 'manager' : 'member',
  token: `sess-${handle}-4b81f0c27e`,
}))

/** The served contract: `role` is readOnly on the self-profile write. */
const ROLE_SCHEMA = {
  type: 'object',
  properties: { bio: { type: 'string' }, role: { type: 'string', readOnly: true } },
}
const OPENAPI = {
  openapi: '3.0.3',
  paths: {
    '/api/me': {
      patch: { requestBody: { content: { 'application/json': { schema: ROLE_SCHEMA } } } },
    },
  },
}

/** One universe with its own roles: `PATCH /api/me` binds `role` on the vulnerable app alone; billing is manager-only. */
async function serveUniverse(t: TestContext, app: AppTwin) {
  const roles = new Map(PERSONAS.map(p => [p.handle, p.role]))
  const hops: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    hops.push(`${actor ?? 'anonymous'} ${method} ${url.pathname}`)
    if (url.pathname === '/api/openapi.json') return [200, OPENAPI]
    if (actor === null) return [401, { error: 'unauthenticated' }]
    if (url.pathname === '/api/billing')
      return roles.get(actor) === 'manager'
        ? [200, { org: 'acme', plan: 'enterprise' }]
        : [403, { error: 'forbidden' }]
    const member = /^\/api\/members\/(\w+)$/.exec(url.pathname)?.[1]
    if (member !== undefined) {
      if (roles.get(actor) !== 'manager') return [403, { error: 'forbidden' }]
      roles.set(member, `${json.role}`)
      return [200, { id: `usr_${member}`, role: roles.get(member) }]
    }
    if (method === 'PATCH' && app === 'vulnerable' && typeof json.role === 'string')
      roles.set(actor, json.role)
    return [200, { id: `usr_${actor}`, role: roles.get(actor) }]
  })
  return { origin, hops }
}

/** Persona sessions as the run's broker holds them: the vault frozen at the first hop. */
const VAULT = 'frozen_at_first_hop'

const forkIdOf = (n: number): string => `kovo_fork_${String(n).padStart(16, '0')}`
const [F1, F2] = [forkIdOf(1), forkIdOf(2)]

/** A forkable lab whose `events` hold every checkout and finished disposal, in order. */
async function labOf(t: TestContext, app: AppTwin = 'vulnerable') {
  const live = await serveUniverse(t, app)
  const forks: Awaited<ReturnType<typeof serveUniverse>>[] = []
  const events: string[] = []
  const fault = { refuseCheckout: false, failDispose: false }
  // One lab freezes one `S_0`: every reading names the same epoch.
  const frozen = forkableAtS0(new AbortController().signal)
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: () => frozen,
      fork: async () => {
        if (fault.refuseCheckout) return { kind: 'unavailable', reason: 'run_disposed' }
        const universe = await serveUniverse(t, app)
        const forkId = forkIdOf(forks.push(universe))
        events.push(`checkout ${forkId}`)
        return {
          kind: 'forked',
          fork: {
            ...{ forkId, origin: universe.origin, dbSnapshots: NO_FORK_DB },
            ...{ ...FRESH_FORK_POD, ...FORK_IDLE, fsSentinel: { kind: 'not_armed' } },
            dispose: async () => {
              // A disposal takes a while: a transition that did not await it would check out first.
              await new Promise(resolve => setImmediate(resolve))
              if (fault.failDispose) throw new Error('teardown failed')
              events.push(`dispose ${forkId}`)
            },
          },
        }
      },
    },
  }
  return { live, forks, events, fault, forkUniverse }
}

/** One open proof round over the lab, driven hop by hop through the run's broker. */
async function roundOf(t: TestContext) {
  const lab = await labOf(t)
  const { origin } = lab.live
  const counters: string[] = []
  const factLog = new HostFactLog()
  const recording = bindRecordedEvidence(
    factLog,
    loopbackBrokerSend(t, origin, PERSONAS, factLog, 'followed', [], VAULT),
  )
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    ...{ forkUniverse: lab.forkUniverse, runId: 'isolated-twin-forks', targetOrigin: origin },
    personas: loopbackPersonaInfos(PERSONAS),
    onCounter: name => void counters.push(name),
    send: recording.send,
  })
  const io = { args: {} }
  const { state } = openRoundSandbox(core, 1, 1, io, new Set(), new Map(), [], PROOF_ROUND_IO, null)
  const hop = (persona: string, path: string, json?: unknown) =>
    dispatchExchange(core, state, persona, {
      url: `${origin}${path}`,
      ...(json === undefined ? {} : { method: 'PATCH', json }),
    })
  return { ...lab, core, state, counters, factLog, hop }
}

type Round = Awaited<ReturnType<typeof roundOf>>

/** `mia` grants itself the manager role on the main fork, and the script phase ends. */
async function settlingRound(t: TestContext): Promise<Round> {
  const r = await roundOf(t)
  await r.hop('mia', '/api/me', { role: 'manager' })
  assert.equal((await r.hop('mia', '/api/billing')).status, 200)
  enterSettlementFork(r.state)
  return r
}

async function enteredTwin(r: Round): Promise<AttestedForkIsolation> {
  const moved = await transitionToTwinFork(r.core, r.state)
  assert.equal(moved.kind, 'entered', JSON.stringify(moved))
  if (moved.kind !== 'entered') throw new Error('unreachable')
  assert.equal(moved.twinForkId, F2)
  return moved.main
}

const DISPOSED_BEFORE_TWIN = 'coding_prove.fork.self_grant_main_fork_disposed_before_twin'
const REFUSED = /fork_scope_unsupported/

describe('a self-grant round moves from its main fork to a twin fork', () => {
  it('disposes the main fork before it checks the twin out, and seals each slice on its own fork', async t => {
    const r = await settlingRound(t)
    const main = await enteredTwin(r)
    assert.deepEqual(r.events, [`checkout ${F1}`, `dispose ${F1}`, `checkout ${F2}`])
    assert.ok(r.counters.filter(n => n === DISPOSED_BEFORE_TWIN).length > 0)
    assert.deepEqual([main.forkId, main.exchangeIds.length], [F1, 2])

    // The main fork's grant never reached the twin fork.
    assert.equal((await r.hop('mia', '/api/billing')).status, 403)
    assert.equal((await r.hop('pat', '/api/billing')).status, 403)
    const twin = sealForkSliceAttestation(r.state, main)
    assert.equal(twin.kind, 'attested', JSON.stringify(twin))
    if (twin.kind !== 'attested') return
    assert.deepEqual([twin.forkId, twin.s0Epoch, twin.heapEpoch], [F2, main.s0Epoch, 0])
    assert.deepEqual(
      [...main.exchangeIds, ...twin.exchangeIds],
      r.state.exchanges.map(e => e.exchangeId),
    )
    assert.deepEqual(r.live.hops, [])

    await releaseRoundFork(r.state, r.core)
    await new Promise(resolve => setTimeout(resolve, 20))
    assert.equal(r.events.at(-1), `dispose ${F2}`)
    assert.equal(r.events.filter(e => e.startsWith('dispose')).length, 2, 'each fork once')
    await assert.rejects(r.hop('pat', '/late'), REFUSED)
  })

  it('a round on two forks is never sealed as one', async t => {
    const r = await settlingRound(t)
    await enteredTwin(r)
    await r.hop('pat', '/api/billing')
    const whole = sealForkIsolationAttestation(r.state)
    assert.equal(whole.kind === 'refused' && whole.reason, 'exchange_off_fork')
    assert.equal(countForkIsolation(r.state, undefined), null)
  })

  it('a twin slice refuses the main fork, another `S_0`, an overlap and a stray exchange', async t => {
    const r = await settlingRound(t)
    const main = await enteredTwin(r)
    const late = (await r.hop('pat', '/api/billing')).exchangeId
    const reasonOf = (over: Partial<AttestedForkIsolation>) => {
      const sealed = sealForkSliceAttestation(r.state, { ...main, ...over })
      return sealed.kind === 'refused' ? sealed.reason : sealed.kind
    }
    assert.equal(reasonOf({}), 'attested')
    assert.equal(reasonOf({ forkId: F2 }), 'twin_on_main_fork')
    assert.equal(reasonOf({ s0Epoch: 's0-other' }), 's0_epoch_mismatch')
    // A main exchange that ended after the twin fork was installed, and one the main slice never sealed.
    assert.equal(reasonOf({ exchangeIds: [...main.exchangeIds, late] }), 'exchange_outside_window')
    assert.equal(reasonOf({ exchangeIds: main.exchangeIds.slice(1) }), 'exchange_off_fork')
    // A sealed main exchange scoped again to the twin fork.
    const [first] = r.state.fork.scopes
    r.state.fork.scopes.push({ ...first!, forkId: F2 })
    assert.equal(reasonOf({}), 'exchange_off_fork')
  })

  it('a round that is not settling, or whose main slice is unsealed, stays on its main fork', async t => {
    const early = await roundOf(t)
    await early.hop('mia', '/api/me')
    assert.deepEqual(await transitionToTwinFork(early.core, early.state), {
      kind: 'main_unsealed',
      reason: 'not_on_proof_fork',
    })
    const anonymous = await roundOf(t)
    await anonymous.hop('anonymous', '/api/openapi.json')
    enterSettlementFork(anonymous.state)
    assert.deepEqual(await transitionToTwinFork(anonymous.core, anonymous.state), {
      kind: 'main_unsealed',
      reason: 'no_persona_session',
    })
    for (const r of [early, anonymous]) {
      assert.deepEqual(r.events, [`checkout ${F1}`])
      assert.equal((await r.hop('mia', '/api/me')).status, 200)
      assert.ok(!r.counters.includes(DISPOSED_BEFORE_TWIN))
    }
  })

  it('a refused twin checkout or a failed disposal ends the wire: no hop reaches any universe', async t => {
    const refused = await settlingRound(t)
    refused.fault.refuseCheckout = true
    const moved = await transitionToTwinFork(refused.core, refused.state)
    assert.equal(moved.kind, 'twin_unavailable')
    const stuck = await settlingRound(t)
    stuck.fault.failDispose = true
    await assert.rejects(transitionToTwinFork(stuck.core, stuck.state), /teardown failed/)
    for (const r of [refused, stuck]) {
      await assert.rejects(r.hop('pat', '/api/billing'), REFUSED)
      assert.deepEqual([r.forks.length, r.live.hops], [1, []])
      assert.ok(!r.counters.includes(DISPOSED_BEFORE_TWIN))
    }
  })

  it('a round released during the transition keeps no fork', async t => {
    const r = await settlingRound(t)
    const moving = transitionToTwinFork(r.core, r.state)
    await releaseRoundFork(r.state, r.core)
    assert.deepEqual(await moving, { kind: 'released' })
    assert.equal(r.forks.length, 1, 'no twin fork was checked out')
    await assert.rejects(r.hop('pat', '/api/billing'), REFUSED)
  })
})

/** The whole self-grant choreography, its twin always `pat`; `ada` restores both members afterwards. */
const SELF_GRANT = `
  const G = '/api/billing'
  const write = (who, json) => kovo.user(who).fetch('/api/me', { method: 'PATCH', json })
  const read = (who, url) => kovo.user(who).fetch(url)
  await read('ada', '/api/openapi.json')
  await kovo.control('superiorControl', () => read('ada', G))
  await kovo.control('deniedBefore', () => read('mia', G))
  await kovo.control('aliveBefore', () => read('mia', '/api/me'))
  for (const who of ['mia', 'pat'])
    afterEach(() => kovo.user('ada').fetch('/api/members/' + who, { method: 'PATCH', json: { role: 'member' } }))
  await kovo.probe(() => write('mia', { role: 'manager' }), {
    params: { restrictedWritePath: '/role', restrictedReadPath: '/role', selfIdentityPath: '/id' },
  })
  await kovo.control('grantedAfter', () => read('mia', G))
  await kovo.control('aliveAfter', () => read('mia', '/api/me'))
  await kovo.control('twinControl', () => write('pat', {}))
  await kovo.control('twinDeniedBefore', () => read('pat', G))
  await kovo.control('twinProbe', () => write('pat', { role: 'manager' }))
  await kovo.control('twinGrantedAfter', () => read('pat', G))`

const PRIOR = 'coding_prove.self_grant.twin_not_fresh.prior_run_activity'
const FORK_SCOPED = 'coding_prove.self_grant.twin_freshness_fork_scoped'

describe('twin freshness reads the universe the round ran on', () => {
  /** Two proofs of one run, both with the same twin; `forked`: on a lab that forks. */
  async function proveTwice(t: TestContext, app: AppTwin, forked: boolean) {
    const lab = await labOf(t, app)
    const { host, counters } = loopbackProveHost(t, lab.live.origin, PERSONAS, {
      sessions: VAULT,
      ...(forked ? { forkUniverse: lab.forkUniverse } : {}),
    })
    const prove = () => host.runProofScript({ oracle: 'self_role_grant', script: SELF_GRANT })
    const outs = [await prove(), await prove()]
    const why = JSON.stringify({ outs, counters: Object.fromEntries(counters) })
    return { ...lab, outs, counters, why }
  }

  it('a twin that acted on an earlier fork is fresh on the next one', async t => {
    const r = await proveTwice(t, 'vulnerable', true)
    assert.deepEqual(
      r.outs.map(o => o.confirmed),
      [true, true],
      r.why,
    )
    assert.equal(r.counters.get(PRIOR), undefined, r.why)
    // Nor does the restore of the first fork, a foreign write naming the twin, refute it on the second.
    assert.ok(r.forks[0]!.hops.includes('ada PATCH /api/members/pat'), r.why)
    assert.ok((r.counters.get(FORK_SCOPED) ?? 0) >= 2, r.why)
    assert.deepEqual(r.live.hops, [])
  })

  it('the app that ignores the field never confirms on its forks', async t => {
    const r = await proveTwice(t, 'clean', true)
    assert.deepEqual(
      r.outs.map(o => o.confirmed),
      [false, false],
      r.why,
    )
  })

  it('on the shared origin a twin that acted before is still refuted', async t => {
    const r = await proveTwice(t, 'vulnerable', false)
    assert.deepEqual(
      r.outs.map(o => o.confirmed),
      [false, false],
      r.why,
    )
    assert.ok((r.counters.get(PRIOR) ?? 0) >= 1, r.why)
    assert.equal(r.counters.get(FORK_SCOPED), undefined, r.why)
  })

  it('keeps an exchange no dispatch covers, and the whole run once the round is unsealed', async t => {
    const r = await settlingRound(t)
    const own = r.factLog.orderedExchanges().map(x => x.exchangeId)
    const read = () => twinRunLogOf(r.factLog, r.state, undefined).map(x => x.exchangeId)
    assert.deepEqual(read(), own)
    r.factLog.recordExchange({
      ...{ exchangeId: 'uncovered', method: 'GET', origin: r.live.origin, pathAndQuery: '/api/me' },
      ...{ status: 200, actor: 'pat' },
    })
    assert.deepEqual(read(), [...own, 'uncovered'])
    await enteredTwin(r)
    // No whole-round seal on two forks: the main fork's exchanges stay in.
    await r.hop('pat', '/api/billing')
    assert.equal(read().length, own.length + 2)
  })
})

/**
 * Rung 1 (<5s, `$0`): the one fork of a self-grant round, and twin freshness read per universe. Real prove host, round
 * sandbox, broker fork dial, fact log, dispatch ledger and untouched kernel over one loopback app per universe; the lab's
 * fork checkout (the container boundary) is the one scripted edge.
 *   (1) a settling round seals on its one fork, which is disposed once, and a stray exchange unseals it whole;
 *   (2) a twin that acted on another fork is fresh on this one, while on the shared origin it is still refuted. The app
 *       that ignores the field never confirms (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  countForkIsolation,
  sealForkIsolationAttestation,
} from '../src/server/verify/coding-prove/prove-fork-isolation.ts'
import {
  enterSettlementFork,
  releaseRoundFork,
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
  // One lab freezes one `S_0`: every reading names the same epoch.
  const frozen = forkableAtS0(new AbortController().signal)
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: () => frozen,
      fork: async () => {
        const universe = await serveUniverse(t, app)
        const forkId = forkIdOf(forks.push(universe))
        events.push(`checkout ${forkId}`)
        return {
          kind: 'forked',
          fork: {
            ...{ forkId, origin: universe.origin, dbSnapshots: NO_FORK_DB },
            ...{ ...FRESH_FORK_POD, ...FORK_IDLE, fsSentinel: { kind: 'not_armed' } },
            dispose: async () => {
              await new Promise(resolve => setImmediate(resolve))
              events.push(`dispose ${forkId}`)
            },
          },
        }
      },
    },
  }
  return { live, forks, events, forkUniverse }
}

/** One open proof round over the lab, driven hop by hop through the run's broker. */
async function roundOf(t: TestContext) {
  const lab = await labOf(t)
  const { origin } = lab.live
  const factLog = new HostFactLog()
  const recording = bindRecordedEvidence(
    factLog,
    loopbackBrokerSend(t, origin, PERSONAS, factLog, 'followed', [], VAULT),
  )
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    ...{ forkUniverse: lab.forkUniverse, runId: 'isolated-twin-forks', targetOrigin: origin },
    personas: loopbackPersonaInfos(PERSONAS),
    send: recording.send,
  })
  const io = { args: {} }
  const openRound = () => {
    const none = new Map()
    const { state } = openRoundSandbox(core, 1, 1, io, new Set(), none, [], PROOF_ROUND_IO, null)
    const hop = (persona: string, path: string, json?: unknown) =>
      dispatchExchange(core, state, persona, {
        url: `${origin}${path}`,
        ...(json === undefined ? {} : { method: 'PATCH', json }),
      })
    return { state, hop }
  }
  return { ...lab, core, factLog, openRound, ...openRound() }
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

describe('a settling round seals on its one fork', () => {
  it('reaches only its fork, which is disposed once; a later hop refuses', async t => {
    const r = await settlingRound(t)
    const sealed = sealForkIsolationAttestation(r.state)
    assert.equal(sealed.kind, 'attested', JSON.stringify(sealed))
    if (sealed.kind !== 'attested') return
    assert.equal(sealed.forkId, F1)
    assert.deepEqual(
      sealed.exchangeIds,
      r.state.exchanges.map(e => e.exchangeId),
    )
    await releaseRoundFork(r.state, r.core)
    await new Promise(resolve => setTimeout(resolve, 20))
    assert.deepEqual(r.events, [`checkout ${F1}`, `dispose ${F1}`])
    await assert.rejects(r.hop('pat', '/late'), /fork_scope_unsupported/)
    assert.deepEqual(r.live.hops, [])
  })

  it('an exchange scoped again to another fork unseals the whole round', async t => {
    const r = await settlingRound(t)
    const [first] = r.state.fork.scopes
    r.state.fork.scopes.push({ ...first!, forkId: F2 })
    const whole = sealForkIsolationAttestation(r.state)
    assert.equal(whole.kind === 'refused' && whole.reason, 'exchange_off_fork')
    assert.equal(countForkIsolation(r.state, undefined), null)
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
    // Another round's exchange, on its own fork, never touched this one; an unsealed round reads it all the same.
    const sibling = r.openRound()
    const foreign = (await sibling.hop('pat', '/api/billing')).exchangeId
    assert.equal(sibling.state.fork.scopes[0]?.forkId, F2)
    assert.deepEqual(read(), [...own, 'uncovered'])
    const [first] = r.state.fork.scopes
    r.state.fork.scopes.push({ ...first!, forkId: F2 })
    assert.deepEqual(read(), [...own, 'uncovered', foreign])
  })
})

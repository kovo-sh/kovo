/**
 * Rung-1 (<5s, $0) contract of `kovo.coldRestart()` (`prove-cold-restart.ts`): real prove host, round sandbox, broker fork
 * dial, fact log and untouched kernel over a 127.0.0.1 app per fork. The lab's checkout and restart (the container
 * boundary) are the scripted edge: a restart closes the app's listener and starts it again on the same port with the
 * memory a new process has.
 *   (1) an app that keeps its ended sessions in memory confirms: refused, restarted, served again;
 *   (2) clean twins reject: a stored list, an app that came back without its sign-in check, a public control;
 *   (3) fail closed: no fork, a restart that failed, a second restart, a missing arm, another oracle;
 *   (4) a template clone has no container to restart: the round is replayed once on a fork that has.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { roundSessionPlan } from '../src/server/verify/coding-prove/prove-round-session-plan.ts'
import { roundPlanHopAutoReauth } from '../src/server/verify/coding-prove/prove-session-lifecycle-custody.ts'
import { type App, type Lab, labOf, PERSONAS, serveApp } from './helpers/cold-restart-lab.ts'
import { remoteForkUniverse } from './helpers/forkable-at-s0.ts'
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'

const RESTART = 'await kovo.coldRestart()'
/** The proof; `control`: the URL bob and the anonymous user read; `restart`: what stands where the app restarts. */
interface ScriptParts {
  readonly control?: string
  readonly anon?: string
  readonly restart?: string
  readonly bobBefore?: boolean
}
const scriptOf = ({
  control = '/api/me',
  anon,
  restart = RESTART,
  bobBefore = true,
}: ScriptParts = {}) => `
const { alice, bob, anon } = kovo.users
const me = () => alice.fetch('/api/me')
const settings = () => alice.fetch('/api/settings')
await kovo.control('baselineAuthRead', me)
await kovo.control('effectBefore', settings)
await kovo.control('revocationEvent', () => alice.fetch('/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', settings)
await me()
${bobBefore ? `await kovo.control('unrevokedBefore', () => bob.fetch('${control}'))` : ''}
${restart}
await kovo.control('unrevokedAfter', () => bob.fetch('${control}'))
await kovo.control('anonControl', () => anon.fetch('${anon ?? control}'))
await kovo.control('postRevokeReplay', me)`

const PROOF = {
  ...{ oracle: 'temporal_revocation', mode: 'same_surface_reuse', timeoutMs: 4_000 },
  args: { revocationKind: 'logout' },
} as const

async function prove(t: TestContext, lab: Lab, script = scriptOf()) {
  const made = await labOf(t, lab)
  const { host, counters } = loopbackProveHost(t, made.live.origin, PERSONAS, {
    forkUniverse: made.forkUniverse,
  })
  const out = await host.runProofScript({ ...PROOF, script })
  assert.deepEqual(made.live.hops, [], 'the live target saw nothing')
  assert.equal(made.live.boots(), 1, 'the live target never restarted')
  return { ...made, out, counters, brief: JSON.stringify(out).slice(0, 2_000) }
}

describe('a revocation the app forgets when it restarts', () => {
  it('in-memory list: refused, restarted, served again: confirms in both rounds', async t => {
    const r = await prove(t, { app: 'memory' })
    assert.equal(r.out.confirmed, true, r.brief)
    assert.equal(r.out.oracle, 'temporal_revocation')
    assert.equal(r.forks.length, 2)
    for (const fork of r.forks) {
      assert.equal(fork.boots(), 2)
      const reads = fork.hops.filter(h => h.includes('alice GET /api/me'))
      assert.deepEqual(
        reads.map(h => h.split(' ').at(-1)),
        ['200', '401', '200'],
      )
    }
    assert.equal(r.counters.get('coding_prove.cold_restart.restarted'), 2)
    assert.ok(r.counters.get('coding_prove.cold_restart.auto_reauth_disabled'))
  })

  it('a template clone is outgrown: the round is replayed on a fork with its own container', async t => {
    const r = await prove(t, { app: 'memory', fresh: 'template_clone' })
    assert.equal(r.out.confirmed, true, r.brief)
    assert.deepEqual(r.needs, ['fresh_state', 'cold_restart_container', 'independent_boot'])
    assert.equal(r.forks[0]!.boots(), 1, 'the clone was never restarted')
    assert.equal(r.counters.get('coding_prove.cold_restart.outgrew_fork'), 1)
  })
})

describe('clean twins reject', () => {
  const rejects = async (t: TestContext, app: App, script: string, why: RegExp) => {
    const r = await prove(t, { app }, script)
    assert.equal(r.out.confirmed, false, r.brief)
    assert.match(r.brief, why)
    assert.equal(r.counters.get('coding_prove.cold_restart.restarted'), 1, 'the restart did run')
  }
  it('a stored list still refuses the ended session', t =>
    rejects(t, 'stored', scriptOf(), /probe_not_served/))
  it('an app that came back without its sign-in check refuses nobody', t =>
    rejects(t, 'open_after_restart', scriptOf(), /cold_restart_anon_not_refused/))
  it('unrevoked reads of a public page are no control of the protected one', t =>
    rejects(
      t,
      'memory',
      scriptOf({ control: '/health', anon: '/api/me' }),
      /cold_restart_control_surface_unbound/,
    ))
})

describe('fail closed', () => {
  it('a live target no lab forks: kovo.coldRestart() rejects and nothing restarts', async t => {
    const live = await serveApp(t, 'memory')
    const { host, counters } = loopbackProveHost(t, live.origin, PERSONAS, {
      forkUniverse: remoteForkUniverse(),
    })
    const out = await host.runProofScript({ ...PROOF, script: scriptOf() })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'fork_unavailable', JSON.stringify(out))
    assert.equal(live.boots(), 1)
    assert.equal(counters.get('coding_prove.cold_restart.no_fork'), 1)
  })

  it('a failed restart never settles, even when the script catches it', async t => {
    const failed = await prove(t, { app: 'memory', restart: 'fails' })
    assert.equal(failed.out.reasonCode, 'fork_unavailable', failed.brief)
    assert.match(failed.brief, /health.*app exited/)
    const caught = scriptOf({ restart: `try { ${RESTART} } catch {}` })
    const r = await prove(t, { app: 'memory', restart: 'fails' }, caught)
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'temporal_cold_restart_unfinished', r.brief)
  })

  it('a fork whose app shares its network says with whom, and never settles', async t => {
    const r = await prove(t, { app: 'memory', restart: 'shared_network' })
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'fork_unavailable', r.brief)
    assert.match(r.brief, /auth-proxy, cache would lose the network shared with its app/)
    assert.equal(r.forks[0]!.boots(), 1)
  })

  it('a second restart, or a round that lacks an arm, is refused by name', async t => {
    const twice = await prove(t, { app: 'memory' }, scriptOf({ restart: `${RESTART}\n${RESTART}` }))
    assert.equal(twice.out.reasonCode, 'sandbox_api_misuse', twice.brief)
    assert.equal(twice.forks[0]!.boots(), 2)
    const lacking = await prove(t, { app: 'memory' }, scriptOf({ bobBefore: false }))
    assert.equal(lacking.out.reasonCode, 'missing_temporal_revocation_arms', lacking.brief)
    assert.match(lacking.brief, /lacks unrevokedBefore/)
  })

  it('a proof of another oracle cannot restart its fork', async t => {
    const { live, forks, forkUniverse } = await labOf(t, { app: 'memory' })
    const { host } = loopbackProveHost(t, live.origin, PERSONAS, { forkUniverse })
    const script = `await kovo.users.alice.fetch('/api/me')\n${RESTART}`
    const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.equal(forks[0]!.boots(), 1)
  })

  it('after a restart no persona is signed in again, whatever else the round recorded', () => {
    const plan = roundSessionPlan('w1', 1, 1, PROOF)
    const facts = { exchanges: [], forkedIds: new Set<string>(), freshSessions: new Set<string>() }
    const kindOf = (coldRestarted: boolean) =>
      roundPlanHopAutoReauth(plan, { persona: 'bob', onFork: true }, { ...facts, coldRestarted })
        .kind
    assert.deepEqual([kindOf(false), kindOf(true)], ['broker', 'disabled'])
  })
})

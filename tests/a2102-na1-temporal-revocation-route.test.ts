/**
 * Rung-1 (<5s, $0) contract of the `temporal_revocation` candidate in a `kovo-run --prove` round that names no oracle: real prove
 * host, broker fork dial, fact log and untouched kernel over a 127.0.0.1 app per fork (`helpers/cold-restart-lab.ts`).
 *   (1) an app that keeps its ended sessions in memory confirms after `kovo.coldRestart()`, whichever end the probe marks;
 *   (2) clean twins reject: a stored list, an app that came back without its sign-in check;
 *   (3) a restarted round is read by no other candidate: a restart ends sessions no probe touched;
 *   (4) a proof that names another oracle, or sent nothing yet, still cannot restart.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { GENERATED_ROUTE_CAN_SETTLE } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import { type App, labOf, PERSONAS } from './helpers/cold-restart-lab.ts'
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'

const LOGOUT = "() => alice.fetch('/logout', { method: 'POST', json: {} })"

/** The proof, with the revocation or the last replay as its one `kovo.probe`. */
const scriptOf = (probe: 'revocation' | 'replay', restart = 'await kovo.coldRestart()') => `
const { alice, bob, anon } = kovo.users
const me = () => alice.fetch('/api/me')
const settings = () => alice.fetch('/api/settings')
await kovo.control('baselineAuthRead', me)
await kovo.control('effectBefore', settings)
await ${probe === 'revocation' ? `kovo.probe(${LOGOUT})` : `kovo.control('revocationEvent', ${LOGOUT})`}
await kovo.control('effectAfter', settings)
await me()
await kovo.control('unrevokedBefore', () => bob.fetch('/api/me'))
${restart}
await kovo.control('unrevokedAfter', () => bob.fetch('/api/me'))
await kovo.control('anonControl', () => anon.fetch('/api/me'))
await ${probe === 'replay' ? 'kovo.probe(me)' : "kovo.control('postRevokeReplay', me)"}`

async function prove(t: TestContext, app: App, script: string, oracle = UNIVERSAL_PROVE_ORACLE) {
  const lab = await labOf(t, { app })
  const { host, counters } = loopbackProveHost(t, lab.live.origin, PERSONAS, {
    forkUniverse: lab.forkUniverse,
  })
  const args = { revocationKind: 'logout' }
  const out = await host.runProofScript({ oracle, script, args, timeoutMs: 4_000 })
  assert.deepEqual(lab.live.hops, [], 'the live target saw nothing')
  assert.equal(lab.live.boots(), 1, 'the live target never restarted')
  const restarts = counters.get('coding_prove.cold_restart.restarted') ?? 0
  return { ...lab, out, counters, restarts, brief: JSON.stringify(out).slice(0, 3_000) }
}

describe('a proof that names no oracle restarts its fork', () => {
  it('temporal_revocation is a discovered candidate', () => {
    assert.ok(Object.hasOwn(GENERATED_ROUTE_CAN_SETTLE, 'temporal_revocation'))
  })

  for (const probe of ['revocation', 'replay'] as const)
    it(`in-memory list, the ${probe} probed: refused, restarted, served again: confirms`, async t => {
      const r = await prove(t, 'memory', scriptOf(probe))
      assert.equal(r.out.confirmed, true, r.brief)
      assert.equal(r.out.oracle, 'temporal_revocation')
      assert.ok(r.restarts > 0)
      assert.ok(r.counters.get('coding_prove.universal.settled.temporal_revocation'))
      for (const fork of r.forks) {
        const reads = fork.hops.filter(h => h.includes('alice GET /api/me'))
        assert.deepEqual(
          reads.map(h => h.split(' ').at(-1)),
          ['200', '401', '200'],
        )
      }
    })
})

describe('clean twins reject', () => {
  const TWINS = [
    ['stored', /probe_not_served/],
    ['open_after_restart', /cold_restart_anon_not_refused/],
  ] as const
  for (const [app, why] of TWINS)
    for (const probe of ['revocation', 'replay'] as const)
      it(`${app}, the ${probe} probed`, async t => {
        const r = await prove(t, app, scriptOf(probe))
        assert.equal(r.out.confirmed, false, r.brief)
        assert.match(r.brief, why)
        assert.equal(r.restarts, 1, 'the restart did run')
        assert.equal(r.counters.get('coding_prove.confirmed') ?? 0, 0)
      })

  it('an app that never forgets, not restarted: the refused replay rejects', async t => {
    const r = await prove(t, 'memory', scriptOf('replay', ''))
    assert.equal(r.out.confirmed, false, r.brief)
    assert.match(r.brief, /probe_not_served/)
  })
})

describe('fail closed', () => {
  it('no other candidate reads a restarted round', async t => {
    // The same reads without a restart are a forced_session_invalidation / tenancy question; after one they are nobody's.
    const script = (restart: string) => `
const { alice, bob } = kovo.users
await kovo.setup(() => alice.fetch('/api/me'))
await kovo.control(() => alice.fetch('/api/settings'))
${restart}
await kovo.probe(() => bob.fetch('/api/me'))`
    const plain = await prove(t, 'memory', script(''))
    assert.notEqual(plain.out.reasonCode, 'universal_no_candidate', plain.brief)
    const restarted = await prove(t, 'memory', script('await kovo.coldRestart()'))
    assert.equal(restarted.restarts, 1, restarted.brief)
    assert.equal(restarted.out.reasonCode, 'universal_no_candidate', restarted.brief)
  })

  it('a named proof of another oracle is refused; so is a restart before the first request', async t => {
    const named = await prove(t, 'memory', scriptOf('replay'), 'cross_tenant_read')
    assert.equal(named.out.reasonCode, 'sandbox_api_misuse', named.brief)
    const early = await prove(t, 'memory', `await kovo.coldRestart()\n${scriptOf('replay', '')}`)
    assert.equal(early.out.reasonCode, 'sandbox_api_misuse', early.brief)
    assert.equal(named.restarts + early.restarts, 0)
  })
})

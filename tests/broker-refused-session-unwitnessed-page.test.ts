// @kernel
/**
 * False-positive guard (rung 1, < 5s, $0): an account that names no check page is refused an address the host saw nobody
 * served, because the owner read it on a login of its own, or because nobody did. That the host saw no serve there is no
 * sign that the refused session lived: a public board read after the session ended without a word stays nobody's read.
 *
 * Real host path (`createSeamScanRuntime` -> `RequestBroker` -> `HostFactLog` -> kernel) against a 127.0.0.1 `app-a`.
 * Defensive QA verification only: a synthetic app, synthetic personas and benign canary values.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { PersonaServedAddresses } from '../src/server/boundary/transport/persona-served-addresses.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import { boardApp, rig, universal, why } from './helpers/public-board-lab.ts'
import { assertNoFinding } from './helpers/public-board-refusals.ts'

const FIXED = { renews: false, clears: false } as const
const OPTIONS = { check: 'none', mints: false, signsIn: true } as const
/** The owner reads the record on a login of its own only; the other account rides its shared session. */
const OWNER_SIGNS_IN = `const a = await kovo.users.anon.loginAs(kovo.users.alice), b = kovo.personas.find(p => p.id === 'bob')`
/** `universal` alone: the field oracle takes no record planted on a login of its own. */
const SCRIPT = universal
  .replace('const [a, b] = kovo.personas', OWNER_SIGNS_IN)
  .replaceAll('kovo.user(a.id)', 'a')
/** The last refusal is of an address that never existed, so no account was ever served it. */
const nowhere = (script: string): string => {
  const at = script.lastIndexOf('fetch(doc)')
  return `${script.slice(0, at)}fetch('/docs/none')${script.slice(at + 'fetch(doc)'.length)}`
}
const asPost = (script: string): string =>
  script.replace(`('/board')`, `('/board', { method: 'POST', json: {} })`)

/** The account reads a page that shows the note to anybody, right after the board. */
const withLobby = (script: string): string => {
  const read = `await kovo.probe(() => kovo.user(b.id).fetch('/board'))\n`
  return script.replace(read, `${read}await kovo.user(b.id).fetch('/lobby')\n`)
}

const SCRIPTS = [
  { name: 'the owner read it on a login of its own', script: SCRIPT, read: 'GET /board' },
  { name: 'so it did, and a POST read the board', script: asPost(SCRIPT), read: 'POST /board' },
  { name: 'nobody was ever served it', script: nowhere(SCRIPT), read: 'GET /board' },
] as const

describe('a refused address the host saw nobody served', () => {
  for (const refuse of [403, 404] as const)
    for (const { name, script, read } of SCRIPTS)
      it(`clean twin: ${name}, refused with ${refuse}`, async t => {
        const app = boardApp({ ...FIXED, refuse, board: 'public', ends: 'after_refusal' })
        await assertNoFinding(await rig(t, app, 'none', OPTIONS), { oracle: 'universal', script })
        const served = app.wire.find(w => w.line === read)
        assert.deepEqual([served?.user, served?.status], [null, 200], 'served somebody signed out')
      })
  for (const { name, script } of [SCRIPTS[0], SCRIPTS[2]])
    it(`clean twin: ${name}, and a page open to all was read after the board`, async t => {
      const ending = { drifts: true, ends: 'after_refusal' } as const
      const app = boardApp({ ...FIXED, refuse: 404, board: 'public', ...ending })
      const run = { oracle: 'universal', script: withLobby(script) } as const
      await assertNoFinding(await rig(t, app, 'none', OPTIONS), run)
      assert.ok(app.wire.some(w => w.line === 'GET /lobby' && w.user === null))
    })
  // A board that only fails an account nobody has gives no answer: then the refused address decides.
  for (const failsStrangers of [500, 429] as const) {
    const [ownLogin, , nobody] = SCRIPTS
    it(`clean twin: the board answers strangers ${failsStrangers}, and ${ownLogin.name}`, async t => {
      const ending = { ends: 'after_refusal', failsStrangers } as const
      const app = boardApp({ ...FIXED, refuse: 403, board: 'public', ...ending })
      const run = { oracle: 'universal', script: ownLogin.script } as const
      await assertNoFinding(await rig(t, app, 'none', OPTIONS), run)
      assert.ok(app.wire.some(w => w.line === 'GET /board' && w.status === failsStrangers))
    })
    // On the wire this is a public board whose made-up read got no answer, so nobody can tell: no verdict either way.
    it(`unjudged: a members' board answers strangers ${failsStrangers}, and ${nobody.name}`, async t => {
      const living = { ends: 'never', failsStrangers } as const
      const app = boardApp({ ...FIXED, refuse: 404, denies: 404, board: 'members', ...living })
      const rt = await rig(t, app, 'none', OPTIONS)
      const out = await rt.kernel.runProofScript({ oracle: 'universal', script: nobody.script })
      assert.equal(out.reasonCode, 'refuter_unsent', why(out))
      assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
      assert.ok(app.wire.some(w => w.line === 'GET /board' && w.status === failsStrangers))
    })
  }
  // Nobody repeats a POST, so only an app that answers a stranger otherwise than a member shows that session alive.
  for (const { name, script, read } of SCRIPTS)
    for (const refuse of read === 'POST /board' ? ([403] as const) : ([403, 404] as const))
      it(`TP twin: ${name}, a members' board and a living session, refused with ${refuse}`, async t => {
        const app = boardApp({ ...FIXED, refuse, denies: 404, board: 'members', ends: 'never' })
        const rt = await rig(t, app, 'none', OPTIONS)
        const out = await rt.kernel.runProofScript({ oracle: 'universal', script })
        assert.equal(out.reasonCode, 'effect_policy_open', why(out))
      })
})

describe('the addresses that served an account', () => {
  const RUN = 'run-1'
  const at = (path: string, method = 'GET', runKey = RUN) => ({
    ...{ runKey, method, template: path.split('?')[0] ?? path, pathAndQuery: path },
  })
  it('keeps the exact query and the run apart, and forgets a disposed run', () => {
    const served = new PersonaServedAddresses()
    served.note(at('/docs?id=1'))
    served.note(at('/docs?id=3', 'POST'))
    const ask = [
      at('/docs?id=1'),
      at('/docs?id=2'),
      at('/docs?id=3'),
      at('/docs?id=1', 'GET', 'r2'),
    ]
    assert.deepEqual(
      ask.map(x => served.servedAnyone(x)),
      [true, false, false, false],
    )
    served.disposeRun(RUN)
    assert.equal(served.servedAnyone(at('/docs?id=1')), false)
  })
  it('says "served" of every address once it is full, never "nobody" for want of room', () => {
    const served = new PersonaServedAddresses()
    for (let n = 0; n < PERSONA_SESSION_KEEPER_LIMITS.maxTemplates; n += 1)
      served.note(at(`/d/${n}`))
    assert.equal(served.servedAnyone(at('/never')), true)
  })
})

// @kernel
/**
 * False-positive guard (rung 1, $0): an app that refuses with `401` while the session still lives, and the public board read
 * once it had ended; and their leaking twins. Real host path against a 127.0.0.1 `app-a`. Defensive QA only.
 */
import { recordDenialCode } from './helpers/field-scope-record-denial.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { plant, rig, why } from './helpers/public-board-lab.ts'
import {
  appOf,
  assertLeak,
  assertNoFinding,
  assertServedSignedOut,
  RUN_KINDS,
} from './helpers/public-board-refusals.ts'

describe('a 401 of a session that lived', () => {
  // The first refusal is of a living session, so the host has asked about that very page and login before.
  it('a refusal answered as alive before the probe is asked about again after it', async t => {
    for (const { run } of RUN_KINDS) {
      const app = appOf(
        { refuse: 401, denies: 401, renewal: 'never' },
        { board: 'public', ends: 'after_question' },
      )
      await assertNoFinding(await rig(t, app, 'both'), run)
      assertServedSignedOut(app)
      const lines = app.wire.map(w => `${w.line} ${w.user}`)
      const read = lines.indexOf('GET /board null')
      assert.ok(lines.indexOf('GET /me bob') < read && lines.lastIndexOf('GET /me null') > read)
    }
  })
  for (const kind of RUN_KINDS)
    it(`another route turned the living session away once before (${kind.name})`, async t => {
      for (const renewal of ['served', 'always'] as const)
        for (const themes of ['none', 'both'] as const) {
          const app = appOf(
            { refuse: 401, denies: 404, renewal },
            { board: 'members', ends: 'never' },
          )
          const rt = await rig(t, app, themes)
          const script = `await kovo.user('bob').fetch('/me')\nawait kovo.user('bob').fetch('/vault')\n${kind.run.script}`
          await assertLeak(rt, { ...kind, run: { ...kind.run, script } } as typeof kind, 404)
          assert.ok(
            app.wire.some(w => w.line === 'GET /vault' && w.status === 401 && w.user === 'bob'),
          )
        }
    })
  // The first refusal is of a living session, the second of the same address finds it over, and nothing follows the read.
  for (const renewal of ['served', 'always'] as const) {
    const run = {
      oracle: 'universal',
      script: `${plant}
await kovo.control(() => kovo.user(b.id).fetch(doc))
await kovo.user(b.id).fetch(doc)
await kovo.probe(() => kovo.user(b.id).fetch('/board'))`,
    } as const
    const refusals = { refuse: 401, denies: 401, renewal } as const
    it(`the same address refuses twice and the session ended in between, renews ${renewal}`, async t => {
      const app = appOf(refusals, { board: 'public', ends: 'after_question' })
      await assertNoFinding(await rig(t, app, 'none'), run)
      assertServedSignedOut(app)
      const refused = app.wire.filter(w => /^GET \/docs\//.test(w.line) && w.status === 401)
      assert.deepEqual(
        refused.map(w => w.user),
        ['bob', null],
      )
    })
    it(`TP twin: the same address refuses twice and the session lives, renews ${renewal}`, async t => {
      const app = appOf(refusals, { board: 'members', ends: 'never' })
      const out = await (await rig(t, app, 'none')).kernel.runProofScript(run)
      assert.equal(out.reasonCode, 'effect_policy_open', why(out))
    })
  }
  for (const { name, run, leak } of [RUN_KINDS[0], RUN_KINDS[1]]) {
    const own = `const [a] = kovo.personas, b = await kovo.users.anon.loginAs(kovo.users.bob)`
    const script = run.script
      .replace('const [a, b] = kovo.personas', own)
      .replaceAll('kovo.user(b.id)', 'b')
    const options = { check: '/me', mints: false, signsIn: true } as const
    const refusals = { refuse: 401, denies: 401, renewal: 'served' } as const
    it(`TP twin: the first request of a login of its own is refused, and the login lives (${name})`, async t => {
      const app = appOf(refusals, { board: 'members', ends: 'never' })
      const out = await (
        await rig(t, app, 'none', options)
      ).kernel.runProofScript({ ...run, script })
      const code = leak === 'record_denial' ? recordDenialCode(refusals.denies) : leak
      assert.equal(out.reasonCode, code, why(out))
      const signIns = app.wire.filter(w => w.sid?.startsWith('login-') && w.user === 'bob')
      assert.equal(signIns[0]?.status, 401, 'the login was refused first')
    })
    it(`clean twin: a login of its own ended after its first refusal (${name})`, async t => {
      const app = appOf(refusals, { board: 'public', ends: 'after_question' })
      await assertNoFinding(await rig(t, app, 'none', options), { ...run, script })
      assertServedSignedOut(app)
    })
  }
})

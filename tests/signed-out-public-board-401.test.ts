// @kernel
/**
 * False-positive guard (rung 1, $0): a public board read on an account's session that had ended, in an app that refuses
 * such a session with `401`; and its leaking twins. Real host path against a 127.0.0.1 `app-a`. Defensive QA only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { rig } from './helpers/public-board-lab.ts'
import {
  appOf,
  assertLeak,
  assertNoFinding,
  assertServedSignedOut,
  describeRefusal,
  RUN_KINDS,
} from './helpers/public-board-refusals.ts'

describeRefusal(401)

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
          await assertLeak(rt, { ...kind, run: { ...kind.run, script } } as typeof kind)
          assert.ok(
            app.wire.some(w => w.line === 'GET /vault' && w.status === 401 && w.user === 'bob'),
          )
        }
    })
})

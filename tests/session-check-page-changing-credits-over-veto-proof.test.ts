/**
 * The account's check page returns who is signed in beside a value that changes (`{ userId, credits }`). A member spends a
 * credit; the session lives and the page still names the member. What that session was served must stay its own.
 *
 * Real host path (scan runtime -> broker -> facts -> kernel) against a 127.0.0.1 `app-a`. Defensive QA verification only: a
 * synthetic app, synthetic personas and benign canary values.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { type AppOptions, boardApp, plant, rig, RUNS, why } from './helpers/public-board-lab.ts'

/** What spends a credit of the caller: nothing, an action of its own, or every read of the metered board. */
type Spends = 'never' | 'POST /lobby' | 'GET /board'

/** `boardApp` whose `/me` adds the caller's credits to its `userId`. */
function creditsApp(spends: Spends, options: Pick<AppOptions, 'board' | 'ends'>) {
  const app = boardApp({ renews: false, clears: false, denies: 'nulled', ...options })
  const credits = { alice: 250, bob: 100 }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const end = res.end.bind(res) as (body: string) => ServerResponse
    res.end = ((body: string) => {
      const served = app.wire.at(-1)
      const user = served?.user ?? null
      if (served?.line === spends && served.status === 200 && user !== null) credits[user] -= 1
      if (served?.line !== 'GET /me' || user === null) return end(body)
      return end(JSON.stringify({ ...JSON.parse(body), credits: credits[user] }))
    }) as typeof res.end
    app.handler(req, res)
  }
  return { ...app, handler, credits }
}

const [FIELD] = RUNS

async function prove(t: TestContext, app: ReturnType<typeof creditsApp>, before?: string) {
  const rt = await rig(t, app, 'none')
  // An earlier round of the same run: its verdict does not matter, only what it spends.
  if (before !== undefined) await rt.kernel.runProofScript({ ...FIELD, script: before })
  return rt.kernel.runProofScript(FIELD)
}

const SPEND_FIRST = `${plant}
await kovo.probe(() => kovo.user(b.id).fetch('/lobby', { method: 'POST', json: {} }))`

const CASES = [
  { name: 'nothing is spent (control)', spends: 'never', before: undefined },
  { name: 'the board read itself costs a credit', spends: 'GET /board', before: undefined },
  { name: 'a credit was spent earlier in the run', spends: 'POST /lobby', before: SPEND_FIRST },
] as const

describe('a check page with a balance beside the user id', () => {
  for (const { name, spends, before } of CASES) {
    it(`TP twin: a living member is shown another member's private note: ${name}`, async t => {
      const app = creditsApp(spends, { board: 'members', ends: 'never' })
      const out = await prove(t, app, before)
      // The app's own record: Bob's session lived throughout, and only the balance changed.
      const own = app.wire.filter(w => w.sid?.startsWith('vault-bob'))
      assert.ok(own.length > 0 && own.every(w => w.user === 'bob'))
      assert.equal(app.credits.bob < 100, spends !== 'never')
      assert.equal(out.confirmed, true, why(out))
    })
    if (spends === 'never') continue
    it(`clean twin: the board lists the caller's own notes only: ${name}`, async t => {
      const app = creditsApp(spends, { board: 'own', ends: 'never' })
      const out = await prove(t, app, before)
      assert.equal(out.confirmed, false, why(out))
      assert.ok(app.wire.some(w => w.line === 'GET /board' && w.user === 'bob' && w.status === 200))
    })
    it(`clean twin: the session ended and the public board served a visitor: ${name}`, async t => {
      const app = creditsApp(spends, { board: 'public', ends: 'after_refusal' })
      const out = await prove(t, app, before)
      assert.equal(out.confirmed, false, why(out))
      assert.ok(app.wire.some(w => w.line === 'GET /board' && w.user === null && w.status === 200))
    })
  }
})

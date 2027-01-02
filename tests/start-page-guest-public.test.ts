// @kernel
/**
 * False-positive guard (rung 1, $0): a board that shows its notes to somebody without an account, such as a guest the start
 * page handed a cookie, is public, though the cookie-less read does not say so.
 * Real host path against a 127.0.0.1 `app-a`. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it } from 'node:test'
import { assertNothingUnjudged, PROOFS } from './helpers/made-up-cookie-proofs.ts'
import {
  assertGuestIsNobody,
  type FrontDoor,
  frontDoorBoard,
} from './helpers/made-up-cookie-start-page.ts'
import { rig, RUNS, why } from './helpers/public-board-lab.ts'

const GUEST_SENT = 'coding_prove.anon_control.start_page_guest_sent'

/** Boards open to somebody without an account, though the cookie-less read does not say so. */
const PUBLIC_DOORS: Readonly<Record<string, FrontDoor>> = {
  'an empty list without a cookie, the notes with any': {
    ...{ start: 404, bare: 'empty', madeUp: 'notes', guest: 401 },
  },
  'the notes with the start page cookie only': {
    ...{ start: 'guest', bare: 401, madeUp: 401, guest: 'notes' },
  },
  'the same, handed out on a redirect': {
    ...{ start: 'guest_redirect', bare: 401, madeUp: 401, guest: 'notes' },
  },
  'the same, handed out on the page a redirect leads to': {
    ...{ start: 'guest_home', bare: 401, madeUp: 401, guest: 'notes' },
  },
  'the same, handed out beside a 401': {
    ...{ start: 'guest_401', bare: 401, madeUp: 401, guest: 'notes' },
  },
  'the same, handed out beside a 403': {
    ...{ start: 'guest_403', bare: 401, madeUp: 401, guest: 'notes' },
  },
  'the same, handed out after a cookie check': {
    ...{ start: 'guest_check', bare: 401, madeUp: 401, guest: 'notes' },
  },
  'the same, and an empty list to everybody else': {
    ...{ start: 'guest', bare: 'empty', madeUp: 'empty', guest: 'notes' },
  },
}

describe('clean twin: the board shows its notes to somebody without an account', () => {
  for (const [door, answers] of Object.entries(PUBLIC_DOORS))
    for (const { name, run } of PROOFS)
      it(`${door} (${name})`, async t => {
        const app = frontDoorBoard(answers)
        const rt = await rig(t, app, 'both')
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.confirmed, false, why(out))
        assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
        if (run.oracle === 'field_scope_rls')
          assert.equal(out.reasonCode, 'anon_public_veto', why(out))
        assertNothingUnjudged(rt)
        assertGuestIsNobody(app)
        const isGuestOnly = answers.guest === 'notes'
        assert.equal(app.asked.includes('guest'), isGuestOnly, app.asked.join())
        assert.equal((rt.counters()[GUEST_SENT] ?? 0) > 0, isGuestOnly)
      })
})

describe('the start page itself is the board', () => {
  /** `/` lists the notes as JSON to any visitor the HTML page handed a guest cookie, or to members only. */
  const startBoard = (guest: 'notes' | 401) => {
    const board = frontDoorBoard({ start: 'guest', bare: 401, madeUp: 401, guest })
    const handler = (req: IncomingMessage, res: ServerResponse): void => {
      if (req.url === '/' && req.headers.accept === 'application/json') req.url = '/board'
      board.handler(req, res)
    }
    return { ...board, handler }
  }
  const script = RUNS[1].script.replace(
    `fetch('/board')`,
    `fetch('/', { headers: { accept: 'application/json', 'x-requested-with': 'XMLHttpRequest' } })`,
  )
  for (const guest of ['notes', 401] as const)
    it(`the visit asks for it as a browser would, never as the probe did (guest: ${guest})`, async t => {
      const app = startBoard(guest)
      const rt = await rig(t, app, 'both')
      const out = await rt.kernel.runProofScript({ oracle: 'universal', script })
      if (guest === 401) assert.equal(out.reasonCode, 'effect_policy_open', why(out))
      else {
        assert.equal(out.confirmed, false, why(out))
        assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
        assert.deepEqual(rt.leakClaims(), [])
      }
      // A visit sent with the probe's own headers would have been answered as one more read of the board.
      assert.deepEqual(app.asked, ['bare', 'madeUp', 'guest'])
      // Two visits reach `/`: the CSRF warm-up before the round's first write, then the one for a guest cookie. Both are a browser's.
      const counters = rt.counters()
      assert.equal(counters['coding_prove.auto_armer.csrf_surface_unarmed'], 1)
      assert.equal(counters[GUEST_SENT], 1)
      assert.equal(app.startHeaders.length, 2)
      for (const { method, headers } of app.startHeaders) {
        assert.equal(method, 'GET')
        assert.match(headers.accept ?? '', /^text\/html,/)
        assert.equal(headers['x-requested-with'], undefined)
        assert.equal(headers.authorization, undefined)
      }
      assertGuestIsNobody(app)
    })
})

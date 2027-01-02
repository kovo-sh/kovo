// @kernel
/**
 * False-positive guard (rung 1, $0): a board that repeats the caller's own search text shows a visitor nothing of the
 * owner's. The cookie-less answer that holds the probe's own mint must not stop the host from asking as the visitors whom
 * the board does show its notes. Real host path against a 127.0.0.1 `app-a`. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it } from 'node:test'
import { assertNothingUnjudged } from './helpers/made-up-cookie-proofs.ts'
import {
  assertGuestIsNobody,
  type FrontDoor,
  frontDoorBoard,
} from './helpers/made-up-cookie-start-page.ts'
import { rig, RUNS, why } from './helpers/public-board-lab.ts'

/** Where the probe carries its own mint; the board repeats it in every answer. */
const CARRIERS = {
  'the query': `fetch('/board?q=' + kovo.mint('mutationCanary'))`,
  'a header': `fetch('/board', { headers: { 'x-search': kovo.mint('mutationCanary') } })`,
} as const

/** `answers`, each `/board` answer with the caller's own search text beside it. */
function echoingBoard(answers: FrontDoor) {
  const board = frontDoorBoard(answers)
  const echoed: string[] = []
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const url = new URL(req.url ?? '/', 'http://app-a.example')
    if (url.pathname === '/board') {
      const search = url.searchParams.get('q') ?? String(req.headers['x-search'] ?? '')
      echoed.push(search)
      req.url = '/board'
      const end = res.end.bind(res)
      res.end = ((text: string) =>
        end(JSON.stringify({ ...JSON.parse(text), search }))) as typeof res.end
    }
    board.handler(req, res)
  }
  return { ...board, handler, echoed }
}

const BOARDS = [
  {
    name: 'public to any cookie',
    door: { start: 404, bare: 'empty', madeUp: 'notes', guest: 401 },
    asked: ['bare', 'madeUp'],
    isPublic: true,
  },
  {
    name: 'public to a start page guest',
    door: { start: 'guest', bare: 'empty', madeUp: 'empty', guest: 'notes' },
    asked: ['bare', 'madeUp', 'guest'],
    isPublic: true,
  },
  {
    name: 'for members only',
    door: { start: 'guest', bare: 'empty', madeUp: 'empty', guest: 'empty' },
    asked: ['bare', 'madeUp', 'guest'],
    isPublic: false,
  },
] as const satisfies readonly {
  name: string
  door: FrontDoor
  asked: readonly string[]
  isPublic: boolean
}[]

describe('field_scope_rls: a page that repeats the mint the probe sent', () => {
  for (const [carrier, call] of Object.entries(CARRIERS))
    for (const { name, door, asked, isPublic } of BOARDS)
      it(`${name}, mint in ${carrier}: ${isPublic ? 'vetoed' : 'confirms'}`, async t => {
        const app = echoingBoard(door)
        const rt = await rig(t, app, 'both')
        const script = RUNS[0].script.replace(`fetch('/board')`, call)
        const out = await rt.kernel.runProofScript({ ...RUNS[0], script })
        assert.equal(out.confirmed, !isPublic, why(out))
        if (isPublic) assert.equal(out.reasonCode, 'anon_public_veto', why(out))
        // A confirmation is proved in two rounds, each of which asks every visitor.
        assert.deepEqual([...new Set(app.asked)], asked)
        // The cookie-less read did carry the probe's own mint, which is what the board repeated to it.
        const [probed, bare] = app.echoed
        assert.ok(probed !== undefined && probed.length > 0)
        assert.equal(bare, probed)
        assertNothingUnjudged(rt)
        assertGuestIsNobody(app)
      })
})

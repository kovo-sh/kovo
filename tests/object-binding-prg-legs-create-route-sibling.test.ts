/**
 * Rung 1 (real entrypoint, unmocked loopback, <5s): the PRG `listsSibling` veto skips ONE reference at the node's id
 * slot, the create's own route (`POST /admin/entries/add/` → the page's nav link `/admin/entries/add/`). A character
 * class never separates a route word from a record: a digit-id board page whose only sibling is a letter-only minted
 * token (`/admin/entries/<letters>/change/`) still lists a sibling and never anchors the canary
 * (`victim_object_binding_missing`), while the change page linking only the create route still confirms.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const SID = { 'sid-ada-2b8f61d0c4': 'ada', 'sid-bo-91e3a75f02': 'bo' } as const
const ORG: Readonly<Record<string, string>> = { ada: 'acme', bo: 'beta' }
const personas = Object.fromEntries(
  Object.entries(SID).map(([sid, who]) => [
    who,
    { cookies: { sid }, tenant: ORG[who], role: 'member' },
  ]),
)
/** Letter-only hex tokens (each a legal minted id that `isStaticWord` also accepts). */
const LETTER_IDS = ['edfacbdaeb', 'fabedcadbe', 'cadbefeacd'] as const

/** `nav`: the create redirects to the record's own change page (linking only the nav create route); `letter-board`:
 * every create lands on a shared digit-id board page linking each record's change page, the created record's id a
 * letter-only token; `word-board`: the same board, the sibling linked at a static word that is not the create route. */
type Twin = 'nav' | 'letter-board' | 'word-board'

async function startAdmin(t: TestContext, twin: Twin) {
  let seq = 0
  const pageOf = (id: string): string => `/admin/entries/${id}/change/`
  const entries = new Map<string, { id: string; body: string }>()
  const board = { id: '41', body: 'notice board' }
  entries.set(board.id, board)
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const sid = /sid=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1] ?? ''
      const url = new URL(req.url ?? '/', 'http://loopback')
      const reply = (status: number, body: string, headers: Record<string, string> = {}) => {
        res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
        res.end(body)
      }
      if (!(sid in SID)) return reply(401, '<p>Sign in</p>')
      const nav =
        '<nav><a href="/admin/">Home</a> <a href="/admin/entries/add/">Add entry</a></nav>'
      if (req.method === 'POST' && url.pathname === '/admin/entries/add/') {
        const id =
          twin === 'nav'
            ? String(42 + seq++)
            : twin === 'word-board'
              ? 'archive'
              : LETTER_IDS[seq++]!
        entries.set(id, { id, body: new URLSearchParams(raw).get('body') ?? '' })
        return reply(302, '', { location: pageOf(twin === 'nav' ? id : board.id) })
      }
      const e = [...entries.values()].find(x => pageOf(x.id) === url.pathname)
      if (req.method !== 'GET' || !e) return reply(404, '<h1>Not Found</h1>')
      const list =
        e.id === board.id
          ? [...entries.values()]
              .map(x => `<li><a href="${pageOf(x.id)}">${x.body}</a></li>`)
              .join('')
          : ''
      return reply(
        200,
        `${nav}<form id="entry-${e.id}"><textarea>${e.body}</textarea></form><ul>${list}</ul>`,
      )
    })
  })
  return { origin: listener.origin }
}

const script = `
const [ada, bo] = ['ada', 'bo'].map(h => kovo.user(h));
const c = kovo.mint('victimCanary');
const entry = await bo.fetch('/admin/entries/add/', { method: 'POST', redirect: 'manual',
  body: new URLSearchParams({ body: c }) });
kovo.bind({ victimSetup: entry });
const url = new URL(entry.headers.get('location'), kovo.origin).pathname;
await kovo.prove({ probe: () => ada.fetch(url) });
`

async function run(t: TestContext, twin: Twin) {
  const app = await startAdmin(t, twin)
  const rt = await createSeamScanRuntime({ target: app.origin, personas })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
}

describe('PRG listsSibling: only the create route is skipped at the id slot', () => {
  it('confirming pin: a change page linking only the create route binds and confirms', async t => {
    const out = await run(t, 'nav')
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${String(out.hint ?? '')}`)
  })
  for (const twin of ['letter-board', 'word-board'] as const) {
    it(`negative control (${twin}): a digit-id board listing a letter-only sibling never binds`, async t => {
      const out = await run(t, twin)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'victim_object_binding_missing')
    })
  }
})

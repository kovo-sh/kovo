/**
 * Rung 1 (real entrypoint, unmocked loopback, <5s): the PRG `siblingSlotValues` veto exempts NO reference at the node's id
 * slot. A character class never separates a route word from a record (a letter-only minted token, a slug), and the path a
 * create was submitted to is attested only as where the canary was sent: a record path accepts POSTs, so a board page
 * listing the canary under a link to the create's own target (`POST /admin/entries/<letters>` -> `302` board) is
 * wire-identical to a change page whose nav links the create route (`POST /admin/entries/add/`). Both reject
 * (`victim_object_binding_missing`); a change page whose nav sits off the id slot still confirms.
 *
 * P38 two-create differential injectivity witness: with a SECOND owner create of the same route (its own host-minted
 * `victimCanary`) landing on a fresh id, and owner reads of both pages after it, a page whose slot references are
 * id-independent chrome (the `/admin/entries/add/` nav, beside a numeric or a letter-only id) binds and confirms, while
 * every board shape (one shared board id, the create-target append) still rejects.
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

/** `off-slot`: the create (`POST /admin/new-entry/`) redirects to the record's own change page, whose nav links only
 * routes outside `/admin/entries/*`; `nav`: the same page, its nav linking the create route `/admin/entries/add/` at the
 * id slot; `letter-board`: every create lands on a shared digit-id board page linking each record's change page, the
 * created record's id a letter-only token; `word-board`: the same board, the sibling linked at a static word;
 * `create-target`: the create is an append submitted to an existing letter-only record's own path, landing on the board
 * that lists the canary under a link to exactly that path. */
type Twin = 'off-slot' | 'nav' | 'letter-board' | 'word-board' | 'create-target' | 'letter-nav'
const TARGET = 'fdbecaefdb'
const createPath = (twin: Twin): string =>
  twin === 'off-slot'
    ? '/admin/new-entry/'
    : twin === 'create-target'
      ? `/admin/entries/${TARGET}`
      : twin === 'letter-nav'
        ? '/admin/entries'
        : '/admin/entries/add/'
const own = (twin: Twin): boolean => twin === 'off-slot' || twin === 'nav' || twin === 'letter-nav'

async function startAdmin(t: TestContext, twin: Twin) {
  let seq = 0
  const pageOf = (id: string): string =>
    (twin === 'create-target' && id === TARGET) || twin === 'letter-nav'
      ? `/admin/entries/${id}`
      : `/admin/entries/${id}/change/`
  const entries = new Map<string, { id: string; body: string }>()
  const board = { id: '41', body: 'notice board' }
  entries.set(board.id, board)
  if (twin === 'create-target') entries.set(TARGET, { id: TARGET, body: 'pinned entry' })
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
      const add = twin === 'nav' || twin === 'letter-nav' ? '/admin/entries/add/' : '/admin/new-entry/'
      const nav = `<nav><a href="/admin/">Home</a> <a href="${add}">Add entry</a></nav>`
      if (req.method === 'POST' && url.pathname === createPath(twin)) {
        const body = new URLSearchParams(raw).get('body') ?? ''
        if (twin === 'create-target') {
          entries.get(TARGET)!.body += ` ${body}`
          return reply(302, '', { location: pageOf(board.id) })
        }
        const id =
          own(twin) && twin !== 'letter-nav'
            ? String(42 + seq++)
            : twin === 'word-board'
            ? 'archive'
            : LETTER_IDS[seq++]!
        entries.set(id, { id, body })
        return reply(302, '', { location: pageOf(own(twin) ? id : board.id) })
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

/** `witness`: after the victim create, the owner creates a second entry on the same route with its own minted canary
 * and reads each landing page twice (the first render after a create may be a flash slot). */
const script = (twin: Twin, witness: boolean): string => `
const [ada, bo] = ['ada', 'bo'].map(h => kovo.user(h));
const create = body => bo.fetch(${JSON.stringify(createPath(twin))}, { method: 'POST', redirect: 'manual',
  body: new URLSearchParams({ body }) });
const c = kovo.mint('victimCanary');
const entry = await create(c);
kovo.bind({ victimSetup: entry });
const url = new URL(entry.headers.get('location'), kovo.origin).pathname;
${
  witness
    ? `const second = await create(kovo.mint('victimCanary'));
const url2 = new URL(second.headers.get('location'), kovo.origin).pathname;
for (const u of [url2, url2, url, url]) await bo.fetch(u);`
    : ''
}
await kovo.prove({ probe: () => ada.fetch(url) });
`

async function run(t: TestContext, twin: Twin, witness = false) {
  const app = await startAdmin(t, twin)
  const rt = await createSeamScanRuntime({ target: app.origin, personas })
  t.after(() => rt.dispose())
  const proof = { oracle: 'tenancy_canary', mode: 'read', script: script(twin, witness) } as const
  return rt.kernel.runProofScript(proof)
}

describe('PRG siblingSlotValues: no reference at the id slot is exempt as a route', () => {
  it('confirming pin: a change page whose nav sits off the id slot binds and confirms', async t => {
    const out = await run(t, 'off-slot')
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${String(out.hint ?? '')}`)
  })
  for (const twin of ['create-target', 'nav', 'letter-nav', 'letter-board', 'word-board'] as const) {
    it(`negative control (${twin}): a page linking another reference at the id slot never binds`, async t => {
      const out = await run(t, twin)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'victim_object_binding_missing')
    })
  }
})

describe('PRG two-create differential injectivity witness (P38)', () => {
  for (const twin of ['nav', 'letter-nav'] as const) {
    it(`confirming TP (${twin}): id-independent nav chrome at the id slot binds with the witness`, async t => {
      const out = await run(t, twin, true)
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${String(out.hint ?? '')}`)
    })
  }
  for (const twin of ['create-target', 'letter-board', 'word-board'] as const) {
    it(`negative control (${twin}): a board page never binds, even beside a second create`, async t => {
      const out = await run(t, twin, true)
      assert.equal(out.confirmed, false)
    })
  }
})

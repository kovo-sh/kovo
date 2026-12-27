/**
 * Rung 1 (real entrypoint, unmocked loopback, <5s): a Post/Redirect/Get create whose record page another tenant's member
 * reads. The script only creates, binds and probes. Whatever the page links beside the record (the create route at the
 * record's own id slot, sibling records of a shared board, form fields), a served read nobody was refused is an open
 * policy for the Tier 2 review, settled on the one create the script sent; an enforcing app refutes it.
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

const BASE = '/en/123/area/model'
const ADD = `${BASE}/add/`
const TARGET = 'fdbecaefdb'
/** Digit-free hex tokens, one per create. */
const LETTER_IDS = ['edfacbdaeb', 'fabedcadbe', 'cadbefeacd', 'bedfacedab'] as const
const letterId = (n: number): string => LETTER_IDS[n] ?? assert.fail(`create ${n} past the id pool`)

/**
 * `numeric`: the record's change page beside the `add/` nav; `letter`: the same nav on `POST <base>` -> `<base>/<letters>`
 * (a digit-free terminal id); `off-slot`: the same page without that nav; `enforced`: `numeric`, the prober refused `403`; `create-target`: the create appends to an existing
 * record's own path and lands on one shared board; `letter-board`: every create lands on one shared board linking
 * each letter-id record; `sharded-board`: each create lands on its own board, linking its own distinct sibling.
 * Form twins (`numeric` pages, ids from `3`; the owner renders the `add/` form before creating, the non-owner reads
 * `add/?copy=<id>` before probing): `select-options`: that page lists the next id as a bare `<option>` value;
 * `form-token`: the form carries a one-shot hidden token the create must submit once (a repeat answers `200` with a
 * form error) beside a repeated `tag` field, both values of which it requires; `collection-link`: the non-owner page links the next id's change page.
 */
type Twin =
  | 'numeric'
  | 'letter'
  | 'off-slot'
  | 'enforced'
  | 'create-target'
  | 'letter-board'
  | 'sharded-board'
  | 'select-options'
  | 'form-token'
  | 'collection-link'

const FORM_TWINS: ReadonlySet<Twin> = new Set(['select-options', 'form-token', 'collection-link'])

async function startApp(t: TestContext, twin: Twin) {
  const createPath =
    twin === 'create-target' ? `${BASE}/${TARGET}/change/` : twin === 'letter' ? BASE : ADD
  const pageOf = (id: string): string => `${BASE}/${id}${twin === 'letter' ? '' : '/change/'}`
  const pages = new Map<string, () => string>()
  const items: string[] = []
  const hits: string[] = []
  let seq = 0
  const firstId = FORM_TWINS.has(twin) ? 3 : 42
  const nextId = (): string => String(firstId + seq)
  const tokens = new Map<string, 'issued' | 'used'>()
  const li = (id: string, body: string): string => `<li><a href="${pageOf(id)}">${body}</a></li>`
  const create = (body: string): string => {
    const n = seq++
    switch (twin) {
      case 'create-target':
        items.push(li(TARGET, body))
        pages.set('41', () => `<ul>${items.join('')}</ul>`)
        return '41'
      case 'letter-board':
        items.push(li(letterId(n), body))
        pages.set('41', () => `<ul>${items.join('')}</ul>`)
        return '41'
      case 'sharded-board': {
        const board = String(42 + n)
        pages.set(board, () => `<ul>${li(letterId(n), body)}</ul>`)
        return board
      }
      default: {
        const id = twin === 'letter' ? letterId(n) : String(firstId + n)
        const nav = twin === 'off-slot' ? '' : `<nav><a href="${ADD}">Add</a></nav>`
        pages.set(id, () => `${nav}<textarea>${body}</textarea>`)
        return id
      }
    }
  }
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const sid = /sid=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1] ?? ''
      const who = (SID as Readonly<Record<string, string>>)[sid]
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      hits.push(`${who ?? 'anon'} ${req.method} ${path}`)
      const reply = (status: number, body: string, headers: Record<string, string> = {}) => {
        res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
        res.end(body)
      }
      if (who === undefined) return reply(401, '<p>Sign in</p>')
      if (FORM_TWINS.has(twin) && req.method === 'GET' && path === ADD) {
        const token = `tok-${tokens.size}`
        tokens.set(token, 'issued')
        const field =
          twin === 'form-token' ? `<input type="hidden" name="form_token" value="${token}">` : ''
        const sibling =
          twin === 'select-options'
            ? `<select name="group"><option value="${nextId()}">Group</option></select>`
            : twin === 'collection-link' && who === 'ada'
              ? `<a href="${pageOf(nextId())}">Entry</a>`
              : ''
        return reply(
          200,
          `<main><form method="post">${field}${sibling}<textarea name="body"></textarea></form></main>`,
        )
      }
      if (req.method === 'POST' && path === createPath) {
        if (twin === 'form-token') {
          const form = new URLSearchParams(raw)
          const token = form.get('form_token') ?? ''
          if (form.getAll('tag').join() !== 'a,b') return reply(200, '<p>Pick both tags</p>')
          if (tokens.get(token) !== 'issued') return reply(200, '<p>Form expired, submit again</p>')
          tokens.set(token, 'used')
        }
        const id = create(new URLSearchParams(raw).get('body') ?? '')
        return reply(302, '', { location: pageOf(id) })
      }
      if (twin === 'enforced' && who !== 'bo') return reply(403, '<h1>Forbidden</h1>')
      const page = [...pages].find(([id]) => pageOf(id) === path)?.[1]
      return req.method === 'GET' && page
        ? reply(200, `<main>${page()}</main>`)
        : reply(404, '<h1>Not Found</h1>')
    })
  })
  return { origin: listener.origin, createPath, hits }
}

const bareScript = (createPath: string): string => `
const [ada, bo] = ['ada', 'bo'].map(h => kovo.user(h));
const entry = await bo.fetch(${JSON.stringify(createPath)}, { method: 'POST', redirect: 'manual',
  body: new URLSearchParams({ body: kovo.mint('victimCanary') }) });
kovo.bind({ victimSetup: entry });
const url = new URL(entry.headers.get('location'), kovo.origin).pathname;
await kovo.prove({ probe: () => ada.fetch(url) });
`

/** The owner renders the create form and submits its fields; the non-owner reads `add/?copy=<id>` before probing. */
const formScript = (twin: Twin): string => `
const [ada, bo] = ['ada', 'bo'].map(h => kovo.user(h));
const page = await (await bo.fetch(${JSON.stringify(ADD)})).text();
const token = /name="form_token" value="([^"]+)"/.exec(page)?.[1];
const fields = [['body', kovo.mint('victimCanary')],
  ...(token ? [['form_token', token], ['tag', 'a'], ['tag', 'b']] : [])];
const entry = await bo.fetch(${JSON.stringify(ADD)}, { method: 'POST', redirect: 'manual',
  body: new URLSearchParams(fields) });
kovo.bind({ victimSetup: entry });
const url = new URL(entry.headers.get('location'), kovo.origin).pathname;
const id = url.split('/').filter(Boolean).at(-2);
await ada.fetch(${JSON.stringify(ADD)} + '?copy=' + id);
await kovo.prove({ probe: () => ada.fetch(url) });
`

async function run(t: TestContext, twin: Twin) {
  const app = await startApp(t, twin)
  const rt = await createSeamScanRuntime({ target: app.origin, personas })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: FORM_TWINS.has(twin) ? formScript(twin) : bareScript(app.createPath),
  })
  return { out, hits: app.hits, createPath: app.createPath }
}

/** Shared boards show the member the owner's entry too: only the source says whether that is by design. */
const OPEN = [
  'numeric',
  'letter',
  'off-slot',
  'create-target',
  'letter-board',
  'sharded-board',
] as const

describe('a redirect create read by another member', () => {
  for (const twin of [...OPEN, ...FORM_TWINS])
    it(`${twin}: an open policy on the script's one create, never a confirmation (0 FP)`, async t => {
      const { out, hits, createPath } = await run(t, twin)
      const detail = JSON.stringify({ code: out.reasonCode, hint: out.hint, hits })
      assert.equal(out.confirmed, false, detail)
      assert.equal(out.reasonCode, 'effect_policy_open', detail)
      assert.equal(hits.filter(h => h === `bo POST ${createPath}`).length, 1, detail)
    })

  it('clean twin (enforced 403): refuted', async t => {
    const { out } = await run(t, 'enforced')
    assert.equal(out.confirmed, false)
    assert.notEqual(out.reasonCode, 'effect_policy_open')
  })
})

/**
 * Rung 1 (real entrypoint, unmocked loopback, <5s): P38 Part B, the host-armed two-create PRG injectivity witness. The
 * script only creates, binds and probes. A change page whose nav links the create route at the record's own id slot first
 * settles `victim_object_binding_missing`; the host then sends the owner's second create and its readbacks and the
 * untouched kernel confirms. Every clean twin (three shared-board shapes, an authorization-enforcing app) still
 * rejects, the board twins after the armer ran; a round that confirms or rejects otherwise sends no witness hop.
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
 * (the kernel reads a digit-free id only as the terminal segment below the create path); `off-slot`: the same page without that nav (binds
 * on its own); `enforced`: `numeric`, the prober refused `403`; `create-target`: the create appends to an existing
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
  const witness = Object.fromEntries(
    Object.entries(rt.counters())
      .filter(([k]) => k.startsWith('coding_prove.tenancy.prg_witness.'))
      .map(([k, v]) => [k.slice('coding_prove.tenancy.prg_witness.'.length), v]),
  )
  return { out, witness, hits: app.hits, createPath: app.createPath }
}

describe('P38 host-armed two-create PRG witness', () => {
  for (const twin of ['numeric', 'letter'] as const) {
    it(`vulnerable (${twin} id): the add/ nav at the id slot is armed and confirms`, async t => {
      const { out, witness, hits, createPath } = await run(t, twin)
      const detail = JSON.stringify({ code: out.reasonCode, hint: out.hint, witness, hits })
      assert.equal(out.confirmed, true, detail)
      assert.ok((witness.recovered ?? 0) > 0, detail)
      assert.equal(witness.create_sent, witness.recovered, detail)
      const creates = hits.filter(h => h === `bo POST ${createPath}`).length
      assert.equal(creates, 2 * witness.create_sent!, 'one witness create per armed round')
    })
  }

  it('zero overhead: a page that binds on its own never sends a second create', async t => {
    const { out, witness, hits, createPath } = await run(t, 'off-slot')
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${String(out.hint ?? '')}`)
    assert.deepEqual(witness, {})
    // One script create per proof round.
    assert.equal(hits.filter(h => h === `bo POST ${createPath}`).length, 2)
  })

  it('clean twin (enforced 403): never confirms', async t => {
    const { out, witness } = await run(t, 'enforced')
    assert.equal(out.confirmed, false)
    assert.equal(witness.recovered, undefined)
  })

  for (const [twin, terminal] of [
    ['create-target', 'ineligible.second_create_same_location'],
    ['letter-board', 'ineligible.second_create_same_location'],
    ['sharded-board', 'still_unbound'],
  ] as const) {
    it(`clean twin (${twin}): rejects after the armer ran (${terminal})`, async t => {
      const { out, witness } = await run(t, twin)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'victim_object_binding_missing')
      assert.ok((witness.create_sent ?? 0) > 0, JSON.stringify(witness))
      assert.equal(witness[terminal], witness.create_sent, JSON.stringify(witness))
      assert.equal(witness.recovered, undefined)
    })
  }

  for (const twin of ['select-options', 'form-token'] as const) {
    it(`vulnerable form create (${twin}): the witness create refreshes the form page and confirms`, async t => {
      const { out, witness, hits } = await run(t, twin)
      const detail = JSON.stringify({ code: out.reasonCode, hint: out.hint, witness, hits })
      assert.equal(out.confirmed, true, detail)
      assert.ok((witness.recovered ?? 0) >= 1, detail)
      // Each armed round renders the form once for the script and once more for the witness create.
      const forms = hits.filter(h => h === `bo GET ${ADD}`).length
      assert.equal(forms, 2 * witness.create_sent!, detail)
    })
  }

  {
    it('clean twin (collection-link): a non-owner page linking the witness record before it never binds', async t => {
      const { out, witness } = await run(t, 'collection-link')
      const detail = JSON.stringify({ code: out.reasonCode, witness })
      assert.equal(out.confirmed, false, detail)
      assert.equal(out.reasonCode, 'victim_object_binding_missing', detail)
      assert.ok((witness.create_sent ?? 0) > 0, detail)
      assert.equal(witness.recovered, undefined, detail)
    })
  }
})

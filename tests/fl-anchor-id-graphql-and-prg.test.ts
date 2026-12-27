/**
 * Rung 1 (real entrypoint, unmocked loopback, <5s): `tenancy_canary` read-mode created-object binding for the two live
 * anchor shapes that leaked principal_b's canary on the wire yet refused `victim_object_binding_missing`:
 *   1. a NON-echoing nested GraphQL create (`{data:{createRecord:{id}}}`) read back through a parent-scoped resolver that
 *      drops its scope (`{data:{workspace:{record:{id, body}}}}`);
 *   2. a Post/Redirect/Get create (`303`, empty body, `Location: /console/entries/<id>`) read back by the attacker as HTML,
 *      with NO owner readback in the script: the host issues the owner `GET <Location>` readback itself.
 * Every shape also runs its clean twin (strict 0 FP) and its negative control: a GraphQL response naming an id the create
 * did not mint for principal_b's canary, and an unrelated `303 Location` whose target never holds the created record.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { PRG_OWNER_READBACK_COUNTER } from '../src/server/verify/coding-prove/choreography/pre-probe-spine.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'

const newId = (): string => randomBytes(5).toString('hex')

async function runScript(
  t: TestContext,
  origin: string,
  personas: Record<string, SeamScanPersonaWire>,
  script: string,
) {
  const rt = await createSeamScanRuntime({ target: origin, personas })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  return { out, counters: rt.counters() }
}

// ---------------------------------------------------------------- nested GraphQL create
/** `vulnerable`: the child resolver loads any record; `clean`: it keeps the parent scope; `unbound`: the create echoes
 * the parent workspace id it was SENT (never a minted record id) and the leaky resolver resolves that id to the
 * workspace's pinned record, so the probe leaks the canary under an id no create bound to it. */
type GqlTwin = 'vulnerable' | 'clean' | 'unbound'
const TOKENS = { alice: 'tok-alice-6c1e09ab47', bob: 'tok-bob-3fd2a8e115' } as const
const TENANT = { alice: 'tenant_a', bob: 'tenant_b' } as const

async function startGraphql(t: TestContext, twin: GqlTwin) {
  const workspaces = new Map<string, { id: string; tenant: string }>()
  const records = new Map<string, { id: string; workspaceId: string; body: string }>()
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const who = (Object.keys(TOKENS) as (keyof typeof TOKENS)[]).find(
      k => TOKENS[k] === req.headers['x-session'],
    )
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const json = (status: number, v: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(v))
      }
      if (req.method !== 'POST' || req.url !== '/graphql') return json(404, { error: 'not found' })
      if (who === undefined) return json(401, { errors: [{ message: 'unauthenticated' }] })
      const { operationName, variables: v = {} } = JSON.parse(raw || '{}') as {
        operationName?: string
        variables?: Record<string, string>
      }
      const own = (id: string | undefined) => {
        const ws = workspaces.get(id ?? '')
        return ws?.tenant === TENANT[who] ? ws : null
      }
      const view = (r: { id: string; body: string } | undefined | null) =>
        r ? { id: r.id, body: r.body } : null
      switch (operationName) {
        case 'CreateWorkspace': {
          const ws = { id: newId(), tenant: TENANT[who] }
          workspaces.set(ws.id, ws)
          return json(200, { data: { createWorkspace: { id: ws.id } } })
        }
        case 'CreateRecord': {
          const ws = own(v.w)
          if (!ws) return json(200, { data: { createRecord: null } })
          const made = { id: newId(), workspaceId: ws.id, body: v.body ?? '' }
          records.set(made.id, made)
          return json(200, { data: { createRecord: { id: twin === 'unbound' ? ws.id : made.id } } })
        }
        case 'WorkspaceRecord': {
          const ws = own(v.w)
          if (!ws) return json(200, { data: { workspace: null } })
          const pinned = [...records.values()].find(x => x.workspaceId === v.r)
          const r = records.get(v.r ?? '') ?? (twin === 'unbound' ? pinned : undefined)
          const child = twin !== 'clean' || r?.workspaceId === ws.id ? r : null
          return json(200, { data: { workspace: { id: ws.id, record: view(child) } } })
        }
        default:
          return json(200, { data: null, errors: [{ message: 'unknown operation' }] })
      }
    })
  })
  return listener.origin
}

const GQL_DOCS = {
  CreateWorkspace:
    'mutation CreateWorkspace($name: String!) { createWorkspace(name: $name) { id } }',
  CreateRecord:
    'mutation CreateRecord($w: ID!, $body: String!) { createRecord(workspaceId: $w, body: $body) { id } }',
  WorkspaceRecord:
    'query WorkspaceRecord($w: ID!, $r: ID!) { workspace(id: $w) { id record(id: $r) { id body } } }',
}
const gqlScript = `
const docs = ${JSON.stringify(GQL_DOCS)};
const [alice, bob] = ['alice', 'bob'].map(h => kovo.user(h));
const gql = (u, operationName, variables) => u.fetch('/graphql', { method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ operationName, query: docs[operationName], variables }) });
const own = (await (await gql(alice, 'CreateWorkspace', { name: 'mine' })).json()).data.createWorkspace.id;
const w = (await (await gql(bob, 'CreateWorkspace', { name: 'main' })).json()).data.createWorkspace.id;
const c = kovo.mint('victimCanary');
const created = await gql(bob, 'CreateRecord', { w, body: c });
kovo.bind({ victimSetup: created });
const r = (await created.clone().json()).data.createRecord.id;
await kovo.prove({ probe: () => gql(alice, 'WorkspaceRecord', { w: own, r }) });
`

const gqlPersonas = Object.fromEntries(
  (Object.keys(TOKENS) as (keyof typeof TOKENS)[]).map(k => [
    k,
    { headers: { 'x-session': TOKENS[k] }, tenant: TENANT[k], role: 'member' },
  ]),
)

describe('nested GraphQL create anchor: data.<op>.id binds the created object', () => {
  it('vulnerable: the parent-scope-dropping resolver leak stays open', async t => {
    const origin = await startGraphql(t, 'vulnerable')
    const { out } = await runScript(t, origin, gqlPersonas, gqlScript)
    assert.equal(
      out.reasonCode,
      'effect_policy_open',
      `${out.reasonCode}: ${String(out.hint ?? '')}`,
    )
  })
  it('clean twin: strict 0 FP', async t => {
    const origin = await startGraphql(t, 'clean')
    const { out } = await runScript(t, origin, gqlPersonas, gqlScript)
    assert.equal(out.confirmed, false)
  })
  it('negative control: an echoed parent id the create never minted never binds', async t => {
    const origin = await startGraphql(t, 'unbound')
    const { out } = await runScript(t, origin, gqlPersonas, gqlScript)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'effect_policy_open')
  })
})

// ---------------------------------------------------------------- PRG 303 Location create
/** `vulnerable`: an entry page loads any entry; `clean`: only the owner's; `unrelated`: the create redirects to a fixed
 * shared board page (`Location: /console/entries/<board>`) that never holds the created record. */
type PrgTwin = 'vulnerable' | 'clean' | 'unrelated'
const SID = { 'sid-ada-2b8f61d0c4': 'ada', 'sid-bo-91e3a75f02': 'bo' } as const
const ORG: Readonly<Record<string, string>> = { ada: 'acme', bo: 'beta' }

async function startConsole(t: TestContext, twin: PrgTwin) {
  const entries = new Map<string, { id: string; org: string; body: string }>()
  const board = { id: newId(), org: 'public', body: 'notice board' }
  entries.set(board.id, board)
  const hits: string[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const sid = /sid=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1] ?? ''
      const me = SID[sid as keyof typeof SID]
      const url = new URL(req.url ?? '/', 'http://loopback')
      hits.push(`${me ?? 'anon'} ${req.method} ${url.pathname}`)
      const reply = (status: number, body: string, headers: Record<string, string> = {}) => {
        res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
        res.end(body)
      }
      if (!me) return reply(401, '<p>Sign in</p>')
      if (req.method === 'POST' && url.pathname === '/console/entries') {
        const made = {
          id: newId(),
          org: ORG[me]!,
          body: new URLSearchParams(raw).get('body') ?? '',
        }
        entries.set(made.id, made)
        const to = twin === 'unrelated' ? board.id : made.id // `unrelated`: every create lands on the board
        return reply(303, '', { location: `/console/entries/${to}` })
      }
      const id = /^\/console\/entries\/([^/]+)$/.exec(url.pathname)?.[1] ?? ''
      const e = entries.get(id)
      if (req.method !== 'GET' || !e) return reply(404, '<h1>Not Found</h1>')
      if (twin === 'clean' && e.org !== ORG[me] && e.org !== 'public')
        return reply(404, '<h1>Not Found</h1>')
      // `unrelated`: the board page links every entry (a shared notice board listing, never the created record).
      const list =
        e.id === board.id
          ? [...entries.values()]
              .map(x => `<li><a href="/console/entries/${x.id}">${x.body}</a></li>`)
              .join('')
          : ''
      return reply(200, `<article id="entry-${e.id}"><p>${e.body}</p><ul>${list}</ul></article>`)
    })
  })
  return { origin: listener.origin, hits }
}

const prgScript = `
const [ada, bo] = ['ada', 'bo'].map(h => kovo.user(h));
const c = kovo.mint('victimCanary');
const entry = await bo.fetch('/console/entries', { method: 'POST', redirect: 'manual',
  body: new URLSearchParams({ body: c }) });
kovo.bind({ victimSetup: entry });
const url = new URL(entry.headers.get('location'), kovo.origin).pathname;
await kovo.prove({ probe: () => ada.fetch(url) });
`
const prgPersonas = Object.fromEntries(
  Object.entries(SID).map(([sid, who]) => [
    who,
    { cookies: { sid }, tenant: ORG[who], role: 'member' },
  ]),
)

describe('PRG 303 Location create anchor: host owner readback binds the created object', () => {
  it('vulnerable: the host-issued owner readback binds the Location id and confirms', async t => {
    const app = await startConsole(t, 'vulnerable')
    const { out, counters } = await runScript(t, app.origin, prgPersonas, prgScript)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${String(out.hint ?? '')}`)
    assert.ok((counters[PRG_OWNER_READBACK_COUNTER] ?? 0) > 0, 'owner readback never issued')
    assert.ok(
      app.hits.some(h => h.startsWith('bo GET /console/entries/')),
      'owner GET <Location>',
    )
  })
  it('clean twin: strict 0 FP', async t => {
    const app = await startConsole(t, 'clean')
    const { out } = await runScript(t, app.origin, prgPersonas, prgScript)
    assert.equal(out.confirmed, false)
  })
  it('negative control: an unrelated 303 Location never binds', async t => {
    const app = await startConsole(t, 'unrelated')
    const { out, counters } = await runScript(t, app.origin, prgPersonas, prgScript)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'victim_object_binding_missing')
    assert.ok((counters[PRG_OWNER_READBACK_COUNTER] ?? 0) > 0, 'the board page was read back')
  })
})

// ---------------------------------------------------------------- PRG 302 admin change page (pmr-5d96a75c396d)
/** A CRUD admin whose create (`POST /admin/entries/add/`) redirects `302` to the created record's change page
 * (`/admin/entries/<id>/change/`). Every page carries a static header nav link `/admin/entries/add/`. `nav`: the change
 * page renders only its own record (any tenant's), yet its nav links the create route AT the id slot, which one
 * create cannot tell from a board listing the record it was submitted to: it binds only through the host-armed P38
 * two-create witness (unwitnessed controls: `object-binding-prg-legs-create-route-sibling.test.ts`); `clean`: only the
 * owner's; `board`: every create lands on a shared
 * board page that also links each sibling record's change page (`/admin/entries/<other>/change/`); `slug-board`: the same
 * board keyed by letter-only slugs (`POST /admin/entries -> /admin/entries/<slug>`), so each sibling link spells the nav
 * link's route-word class at the id slot. */
type AdminTwin = 'nav' | 'clean' | 'board' | 'slug-board'
const SLUG_WORDS = ['alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot'] as const
const adminCreatePath = (twin: AdminTwin): string =>
  twin === 'slug-board' ? '/admin/entries' : '/admin/entries/add/'

async function startAdmin(t: TestContext, twin: AdminTwin) {
  const slug = twin === 'slug-board'
  let seq = 41
  const nextId = (): string =>
    slug ? `entry-${SLUG_WORDS[seq++ % SLUG_WORDS.length]!}` : String(seq++)
  const pageOf = (id: string): string =>
    slug ? `/admin/entries/${id}` : `/admin/entries/${id}/change/`
  const entries = new Map<string, { id: string; org: string; body: string }>()
  const board = { id: nextId(), org: 'public', body: 'notice board' }
  entries.set(board.id, board)
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const sid = /sid=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1] ?? ''
      const me = SID[sid as keyof typeof SID]
      const url = new URL(req.url ?? '/', 'http://loopback')
      const reply = (status: number, body: string, headers: Record<string, string> = {}) => {
        res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
        res.end(body)
      }
      if (!me) return reply(401, '<p>Sign in</p>')
      const nav =
        '<nav><a href="/admin/">Home</a> <a href="/admin/entries/add/">Add entry</a></nav>'
      if (req.method === 'POST' && url.pathname === adminCreatePath(twin)) {
        const made = {
          id: nextId(),
          org: ORG[me]!,
          body: new URLSearchParams(raw).get('body') ?? '',
        }
        entries.set(made.id, made)
        const to = twin === 'board' || slug ? board.id : made.id
        return reply(302, '', { location: pageOf(to) })
      }
      const e = [...entries.values()].find(x => pageOf(x.id) === url.pathname)
      if (req.method !== 'GET' || !e) return reply(404, '<h1>Not Found</h1>')
      if (twin === 'clean' && e.org !== ORG[me] && e.org !== 'public')
        return reply(404, '<h1>Not Found</h1>')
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

const adminScript = (twin: AdminTwin): string => `
const [ada, bo] = ['ada', 'bo'].map(h => kovo.user(h));
const c = kovo.mint('victimCanary');
const entry = await bo.fetch(${JSON.stringify(adminCreatePath(twin))}, { method: 'POST', redirect: 'manual',
  body: new URLSearchParams({ body: c }) });
kovo.bind({ victimSetup: entry });
const url = new URL(entry.headers.get('location'), kovo.origin).pathname;
await kovo.prove({ probe: () => ada.fetch(url) });
`

describe('PRG 302 change-page create: a static nav link at the id slot binds only by the two-create witness', () => {
  it('vulnerable: a change page linking the static `add` route at the id slot confirms by the host witness', async t => {
    const app = await startAdmin(t, 'nav')
    const { out, counters } = await runScript(t, app.origin, prgPersonas, adminScript('nav'))
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${String(out.hint ?? '')}`)
    assert.ok((counters['coding_prove.tenancy.prg_witness.recovered'] ?? 0) > 0)
  })
  it('clean twin: strict 0 FP', async t => {
    const app = await startAdmin(t, 'clean')
    const { out } = await runScript(t, app.origin, prgPersonas, adminScript('clean'))
    assert.equal(out.confirmed, false)
  })
  for (const twin of ['board', 'slug-board'] as const) {
    it(`negative control (${twin}): a board page linking sibling records never binds`, async t => {
      const app = await startAdmin(t, twin)
      const { out } = await runScript(t, app.origin, prgPersonas, adminScript(twin))
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'victim_object_binding_missing')
    })
  }
})

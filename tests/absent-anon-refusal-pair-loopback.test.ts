/**
 * AKS W1d, absent-object controls over the production in-process seam and a real 127.0.0.1 app (no internal mocks).
 *
 * The app refuses an anonymous project read with a `401`, but answers its plain-text client with a `200 { error, .. }`.
 * That reply alone may be a teaser of the project, so it vetoes the member's cross-project read. The host asks the same
 * address for two projects that were never issued, each on a jar of its own, and the kernel judges the differential:
 *   - vulnerable: both absent projects get the same reply up to the requested id, so the read confirms;
 *   - clean twins: a reply that says something of the real project only keeps the veto, and so does an enforced read.
 */
import assert from 'node:assert/strict'
import { randomInt, randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

type Json = Record<string, unknown>
interface Project {
  readonly id: string
  readonly owner: string
  readonly name: string
  readonly title?: string
}
interface App {
  readonly mintId: () => string
  /** What the plain-text client's anonymous reply says beside its error (`null` project: none has that id). */
  readonly beside: (project: Project | null, id: string) => Json
  /** Owning any project opens every other one. */
  readonly vulnerable: boolean
}
const PREFIXED = (): string => `prj_${randomUUID().replaceAll('-', '').slice(0, 14)}`
const REFUSAL: App = {
  mintId: PREFIXED,
  beside: (_project, id) => ({ retry_after: 30, next: `/login?next=${id}` }),
  vulnerable: true,
}

const PAIR = 'coding_prove.anon_control.absent_object.sent'
const USERS = new Map([
  ['Bearer tok-alice-5c1e93', 'alice'],
  ['Bearer tok-bob-4f9a02', 'bob'],
])

let host: SeamScanSharedHost
let origin = ''
let app = REFUSAL
const projects = new Map<string, Project>()
/** Every anonymous plain-text read, in arrival order. */
const asked: {
  readonly id: string
  readonly cookie: string | undefined
  readonly auth: boolean
}[] = []

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += String(c)))
  req.on('end', () => {
    const who = USERS.get(req.headers.authorization ?? '')
    const [, root, id, leaf] = (req.url ?? '/').split('/').filter(Boolean)
    const reply = (): readonly [number, Json] => {
      const project = projects.get(id ?? '') ?? null
      if (!who && req.headers.accept === 'text/plain' && root === 'projects' && id) {
        asked.push({ id, cookie: req.headers.cookie, auth: 'authorization' in req.headers })
        return [200, { error: 'Please sign in to open this project', ...app.beside(project, id) }]
      }
      if (!who) return [401, { error: 'unauthenticated' }]
      if (root === 'me') return [200, { id: `usr_${who}_7c1`, handle: who }]
      if (root !== 'projects') return [404, { error: 'no_route' }]
      if (!id) {
        const name = String((JSON.parse(raw) as Json)['name'])
        const made = { id: app.mintId(), owner: who, name }
        projects.set(made.id, made)
        return [201, made]
      }
      if (!project) return [404, { error: 'not_found' }]
      const owns = project.owner === who
      if (leaf) return owns ? [200, { mode: 'org' }] : [403, { error: 'forbidden' }]
      if (req.method === 'DELETE' && owns) {
        projects.delete(id)
        return [200, { removed: true }]
      }
      const opened = app.vulnerable && [...projects.values()].some(p => p.owner === who)
      if (!owns && !opened) return [403, { error: 'forbidden' }]
      if (req.method !== 'PATCH') return [200, { ...project }]
      const edited = { ...project, title: String((JSON.parse(raw) as Json)['title']) }
      projects.set(id, edited)
      return [200, edited]
    }
    const [status, body] = reply()
    const guest = who ? {} : { 'set-cookie': 'visitor=guest; Path=/' }
    res.writeHead(status, { 'content-type': 'application/json', ...guest })
    res.end(JSON.stringify(body))
  })
})
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

const SOFT = "await kovo.users.anon.fetch(R2, { headers: { accept: 'text/plain' } })"
/** Neither member outranks the other tenant-wide: each is refused the other's sharing settings. */
const scriptOf = (soft: string): string => `
const share = (who, url) => kovo.user(who).fetch(url + '/sharing', { method: 'PUT', json: { mode: 'org' } })
const make = async (who, name) =>
  '/api/projects/' + (await (await kovo.user(who).fetch('/api/projects', { method: 'POST', json: { name } })).json()).id
const R2 = await make('bob', 'Roadmap'), other = await make('bob', 'Archive')
for (const url of [R2, other]) for (const who of ['bob', 'alice']) await share(who, url)
await kovo.user('alice').fetch('/api/me')
await kovo.user('alice').fetch(R2)
await kovo.user('alice').fetch('/api/me')
const mine = await make('alice', 'Notes')
afterEach(() => kovo.user('alice').fetch(mine, { method: 'DELETE' }))
await kovo.user('alice').fetch('/api/me')
await kovo.control(() => kovo.user('bob').fetch(R2))
await kovo.probe(() => kovo.user('alice').fetch(R2))
for (const who of ['alice', 'bob']) await share(who, mine)
await kovo.user('bob').fetch(R2)
${soft}
`

/** The write twin: alice retitles bob's project, refused until she owns one; the soft error is a later plain read. */
const writeScriptOf = (soft: string): string => `
const mark = kovo.mint('mutationCanary')
const make = async (who, name) =>
  '/api/projects/' + (await (await kovo.user(who).fetch('/api/projects', { method: 'POST', json: { name } })).json()).id
const share = (who, url) => kovo.user(who).fetch(url + '/sharing', { method: 'PUT', json: { mode: 'org' } })
const retitle = (user, title) => user.fetch(R2, { method: 'PATCH', json: { title } })
const R2 = await make('bob', 'Roadmap'), other = await make('bob', 'Archive')
await kovo.user('bob').fetch(R2)
for (const url of [R2, other]) for (const who of ['bob', 'alice']) await share(who, url)
await kovo.control('privilegedControl', () => retitle(kovo.user('bob'), 'by the owner'))
await kovo.user('alice').fetch('/api/me')
await retitle(kovo.user('alice'), mark)
const mine = await make('alice', 'Notes')
afterEach(() => kovo.user('alice').fetch(mine, { method: 'DELETE' }))
await kovo.user('alice').fetch('/api/me')
await retitle(kovo.users.anon, mark)
await kovo.probe(() => retitle(kovo.user('alice'), mark), { observe: () => kovo.user('bob').fetch(R2) })
for (const who of ['alice', 'bob']) await share(who, mine)
${soft}
`

async function prove(over: Partial<App>, soft = SOFT, script = scriptOf) {
  app = { ...REFUSAL, ...over }
  projects.clear()
  asked.length = 0
  const persona = (token: string) => ({
    headers: { authorization: token },
    tenant: 'org-a',
    role: 'member',
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: {
        alice: persona('Bearer tok-alice-5c1e93'),
        bob: persona('Bearer tok-bob-4f9a02'),
      },
    },
  )
  try {
    const out = await rt.kernel.runProofScript({
      oracle: 'resource_scoped_rbac',
      script: script(soft),
    })
    const counters = rt.counters()
    const why = JSON.stringify(
      {
        out: { ...out, timeline: [] },
        asked,
        neg: Object.entries(counters).filter(
          ([k]) => k.includes('absent') || k.includes('resource_rbac'),
        ),
      },
      null,
      1,
    )
    return { out, why, pairs: counters[PAIR] ?? 0, counters, asked: [...asked] }
  } finally {
    await rt.dispose()
  }
}

describe('absent-object controls of an anonymous soft error', () => {
  for (const [shape, mintId] of [
    ['prefixed', PREFIXED],
    ['uuid', () => randomUUID()],
    ['small integer', () => String(randomInt(100, 999))],
  ] as const)
    test(`TP twin: two never-issued ${shape} ids get the same refusal, so the member read confirms`, async () => {
      const { out, why, pairs, asked: hits } = await prove({ mintId })
      assert.equal(out.confirmed, true, why)
      assert.equal(pairs, out.round, 'one pair in each round')
      assert.equal(hits.length, 3 * out.round, why)
      for (let at = 0; at < hits.length; at += 3) {
        const ids = hits.slice(at, at + 3).map(h => h.id)
        assert.equal(new Set(ids).size, 3, 'the real id and two distinct absent ids')
      }
      assert.ok(
        hits.every(h => h.cookie === undefined && !h.auth),
        'no control carries a cookie the app handed an earlier anonymous request',
      )
    })

  test('clean twin: a teaser only the real project gets keeps the veto', async () => {
    const { out, why, pairs } = await prove({
      beside: project => ({ retry_after: 30, preview: project?.name.length ?? 0 }),
    })
    assert.equal(out.confirmed, false, why)
    assert.ok(pairs > 0, why)
  })

  test('clean twin: the same refusal over an enforced read rejects', async () => {
    const { out, why } = await prove({ vulnerable: false })
    assert.equal(out.confirmed, false, why)
  })

  // An anonymous read never vetoes the scoped kernel's write claim: the pair must be sent and must not cost the verdict.
  test('TP twin: a write round sends the pair too and the member write still confirms', async () => {
    const { out, why, pairs } = await prove({}, SOFT, writeScriptOf)
    assert.equal(out.confirmed, true, why)
    assert.equal(pairs, out.round, why)
  })

  test('clean twin: the same refusal over an enforced write rejects', async () => {
    const { out, why } = await prove({ vulnerable: false }, SOFT, writeScriptOf)
    assert.equal(out.confirmed, false, why)
  })

  test('no anonymous soft error, no absent-object control', async () => {
    const { out, why, pairs, asked: hits } = await prove({}, '')
    assert.equal(out.confirmed, true, why)
    assert.equal(pairs, 0)
    assert.equal(hits.length, 0)
  })
})

/**
 * Rung 1 (<5s, $0): the anonymous answer counts for `field_scope_rls` only when the visitor sent the probe's own body.
 * The host keeps its mints in that replay, so a probe that carries one still confirms, and a script's visitor request
 * that asks for less never stands in for a host request that was cut.
 *
 * Loopback: the real proof host, broker and kernel over a 127.0.0.1 docs app.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const USERS: Readonly<Record<string, string>> = { 'tok-a': 'alice', 'tok-b': 'bob' }
const CSRF = 'c5rf7Qm2Zx9Lk4Tn8Vb3Wd6Hs1Jp0RyA'

interface App {
  /** The first visitor request with the probe's own body is cut; the field is public to any other. */
  readonly cutsVisitor: boolean
}

/** `/docs/:id` masks `notes` for everybody but the owner; `POST /export` and the `renameDoc` mutation do not. */
async function docsApp(t: TestContext, { cutsVisitor }: App) {
  const docs = new Map<string, { readonly owner: string; readonly notes: string }>()
  const seen: string[] = []
  const app = await listenDisposable(t, async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const text = Buffer.concat(chunks).toString()
    const user = USERS[String(req.headers['x-session'] ?? '')] ?? null
    const json = (status: number, value: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    seen.push(`${user ?? 'visitor'} ${req.method} ${req.url} ${text}`)
    const [, top, id = ''] = (req.url ?? '').split('/')
    if (req.method === 'POST' && top === 'docs' && user !== null) {
      const made = `doc-${docs.size + 41}`
      docs.set(made, { owner: user, notes: JSON.parse(text).notes })
      return json(201, { id: made })
    }
    const docId: string = top === 'graphql' ? JSON.parse(text).variables.id : id
    const doc = docs.get(docId)
    if (doc === undefined) return json(404, { error: 'not_found' })
    if (user === null) {
      if (!cutsVisitor) return json(401, { error: 'unauthenticated' })
      return text.includes('notes') ? void req.socket.destroy() : json(200, { id })
    }
    if (top === 'graphql')
      return json(200, { data: { renameDoc: { __typename: 'Doc', id: docId, notes: doc.notes } } })
    if (top === 'export') return json(200, { id, notes: doc.notes })
    return json(200, { id, notes: doc.owner === user ? doc.notes : null })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      ada: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
      bob: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-a', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  return { rt, seen }
}

/** `[path, init]` of the probe, as script text; `id` names the doc. */
const BODIES = {
  'a GraphQL variable': [
    `'/graphql'`,
    `{ json: { query: 'mutation R($id: ID!, $n: String!) { renameDoc(id: $id, name: $n) { __typename id notes } }', ` +
      `variables: { id, n: kovo.mint('mutationCanary') } } }`,
  ],
  'the only JSON value': [`'/export/' + id`, `{ json: { label: kovo.mint('mutationCanary') } }`],
  'a form field beside an anti-forgery token': [
    `'/export/' + id`,
    `{ body: new URLSearchParams({ label: kovo.mint('mutationCanary'), csrf_token: '${CSRF}' }) }`,
  ],
  'a multipart part': [
    `'/export/' + id`,
    `{ body: (() => { const f = new FormData(); f.append('label', kovo.mint('mutationCanary')); return f })() }`,
  ],
} as const

async function prove(
  t: TestContext,
  app: App,
  [path, init]: readonly [string, string],
  visitor = '',
) {
  const { rt, seen } = await docsApp(t, app)
  const out = await rt.kernel.runProofScript({
    ...{ oracle: 'field_scope_rls', mode: 'differential_mask' },
    script: `
  const [a, b] = [kovo.user('ada'), kovo.user('bob')]
  const made = await kovo.setup(() =>
    a.fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
  const id = String((await made.json()).id), doc = '/docs/' + id
  await kovo.control('baseline', () => a.fetch(doc))
  await kovo.control('beforeRead', () => b.fetch(doc))
  await kovo.probe(() => b.fetch(${path}, { method: 'POST', ...${init} }), { params: { objectId: id, fieldPath: 'notes' } })
  await kovo.control('afterRead', () => b.fetch(doc))
  ${visitor}`,
  })
  return { out, seen, why: JSON.stringify({ out, seen, counters: rt.counters() }) }
}

describe('field_scope_rls: the body of the anonymous control', () => {
  for (const [where, probe] of Object.entries(BODIES))
    it(`a mint in ${where}: a refused visitor confirms`, async t => {
      const { out, why } = await prove(t, { cutsVisitor: false }, probe)
      assert.equal(out.confirmed, true, why)
    })

  it('a visitor who asked for less never stands in for the cut request', async t => {
    const { out, seen, why } = await prove(
      t,
      { cutsVisitor: true },
      [`'/export/' + id`, `{ json: { fields: ['id', 'notes'] } }`],
      `await kovo.user('anonymous').fetch('/export/' + id, { method: 'POST', json: { fields: ['id'] } })`,
    )
    assert.ok(
      seen.some(s => s.startsWith('visitor POST /export/') && !s.includes('notes')),
      why,
    )
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'field_scope_anon_control_missing', why)
  })
})

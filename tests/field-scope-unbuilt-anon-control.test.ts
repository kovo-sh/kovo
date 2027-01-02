/** A field anyone may read is no leak, also when the host cannot build the anonymous request that would show it. */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const USERS: Readonly<Record<string, string>> = { 'tok-a': 'alice', 'tok-b': 'bob' }

/** `GET /docs/:id` hides `notes` from everyone but the owner; `PUT /docs/:id/icon` answers anyone with the whole doc. */
async function docsApp(t: TestContext) {
  const docs = new Map<string, { readonly owner: string; readonly notes: string }>()
  const icons: (string | null)[] = []
  const app = await listenDisposable(t, async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const user = USERS[String(req.headers['x-session'] ?? '')] ?? null
    const json = (status: number, value: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    const [, , id = '', icon] = (req.url ?? '').split('/')
    if (req.method === 'POST' && user !== null) {
      const made = `doc-${docs.size + 41}`
      docs.set(made, { owner: user, notes: JSON.parse(Buffer.concat(chunks).toString()).notes })
      return json(201, { id: made })
    }
    const doc = docs.get(id)
    if (doc === undefined) return json(404, { error: 'not_found' })
    if (req.method === 'PUT' && icon === 'icon') {
      icons.push(user)
      return json(200, { id, notes: doc.notes })
    }
    if (user === null) return json(401, { error: 'unauthenticated' })
    return json(200, { id, ...(doc.owner === user ? { notes: doc.notes } : {}) })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      ada: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
      bob: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-a', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  return { rt, icons }
}

const script = (body: string): string => `
  const [a, b] = [kovo.user('ada'), kovo.user('bob')]
  const made = await kovo.setup(() =>
    a.fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
  const id = String((await made.json()).id), doc = '/docs/' + id
  const png = Buffer.from('iVBORw0KGgoA//6A', 'base64')
  const body = ${body}
  await kovo.control('baseline', () => a.fetch(doc))
  await kovo.control('beforeRead', () => b.fetch(doc))
  await kovo.probe(() => b.fetch(doc + '/icon', { method: 'PUT', body }), { params: { objectId: id, fieldPath: 'notes' } })
  await kovo.control('afterRead', () => b.fetch(doc))`

describe('field_scope_rls: the alternate operation is public', () => {
  for (const [name, body, builds] of [
    ['text body', `'icon ' + kovo.mint('mutationCanary')`, true],
    ['binary body', `Buffer.concat([png, Buffer.from(kovo.mint('mutationCanary')), png])`, false],
  ] as const)
    it(`${name}: confirms nothing`, async t => {
      const { rt, icons } = await docsApp(t)
      const out = await rt.kernel.runProofScript({
        ...{ oracle: 'field_scope_rls', mode: 'differential_mask', script: script(body) },
      })
      const why = JSON.stringify({ out, icons, counters: rt.counters() })
      assert.ok(icons.includes('bob'), why)
      assert.equal(icons.includes(null), builds, why)
      assert.equal(out.confirmed, false, why)
    })
})

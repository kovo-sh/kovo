/**
 * Rung 1 (<5s, $0): a field anyone may read is no leak between two accounts. Only the host's anonymous request tells the
 * two apart, so a `field_scope_rls` round that never got its answer confirms nothing, whatever lost it.
 *
 * Loopback: the real proof host, broker and kernel over a 127.0.0.1 docs app.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const USERS: Readonly<Record<string, string>> = { 'tok-a': 'alice', 'tok-b': 'bob' }

/** What a visitor without an account gets from `/docs/:id/icon`; `left_out` is the doc without its notes. */
type Visitor =
  | 'served'
  | 'refused'
  | 'forbidden'
  | 'sign_in'
  | 'left_out'
  | 'dropped'
  | 'unavailable'
  | 'throttled'

/** No usable answer: nothing here tells a private field from a public one. */
const UNUSABLE: readonly Visitor[] = ['dropped', 'unavailable', 'throttled']

/** `GET /docs/:id` shows `notes` to the owner only; `/docs/:id/icon` answers every account with the whole doc. */
async function docsApp(t: TestContext, visitor: Visitor) {
  const docs = new Map<string, { readonly owner: string; readonly notes: string }>()
  const seen: string[] = []
  const app = await listenDisposable(t, async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const user = USERS[String(req.headers['x-session'] ?? '')] ?? null
    const json = (status: number, value: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    const [, , id = '', icon] = (req.url ?? '').split('/')
    seen.push(`${user ?? 'visitor'} ${req.method} ${req.url}`)
    if (req.method === 'POST' && user !== null) {
      const made = `doc-${docs.size + 41}`
      docs.set(made, { owner: user, notes: JSON.parse(Buffer.concat(chunks).toString()).notes })
      return json(201, { id: made })
    }
    if (user === null && icon === 'icon') {
      if (visitor === 'dropped') return void req.socket.destroy()
      if (visitor === 'refused') return json(401, { error: 'unauthenticated' })
      if (visitor === 'forbidden') return json(403, { error: 'forbidden' })
      if (visitor === 'sign_in')
        return void res
          .writeHead(302, { location: `/login?next=${encodeURIComponent(req.url ?? '')}` })
          .end()
      if (visitor === 'left_out') return json(200, { id })
      // The code inside reads like a refusal; the status says the app never judged the visitor.
      if (visitor === 'unavailable') return json(503, { error: { code: 'FORBIDDEN' } })
      if (visitor === 'throttled') return json(429, { error: { code: 'UNAUTHENTICATED' } })
    }
    const doc = docs.get(id)
    if (doc === undefined) return json(404, { error: 'not_found' })
    if (icon === 'icon') return json(200, { id, notes: doc.notes })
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
  return { rt, seen }
}

const PROBES = {
  PUT: `{ method: 'PUT', body: 'icon ' + kovo.mint('mutationCanary') }`,
  GET: '{}',
} as const

async function prove(t: TestContext, method: keyof typeof PROBES, visitor: Visitor) {
  const { rt, seen } = await docsApp(t, visitor)
  const out = await rt.kernel.runProofScript({
    ...{ oracle: 'field_scope_rls', mode: 'differential_mask' },
    script: `
  const [a, b] = [kovo.user('ada'), kovo.user('bob')]
  const made = await kovo.setup(() =>
    a.fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
  const id = String((await made.json()).id), doc = '/docs/' + id
  await kovo.control('baseline', () => a.fetch(doc))
  await kovo.control('beforeRead', () => b.fetch(doc))
  await kovo.probe(() => b.fetch(doc + '/icon', ${PROBES[method]}), { params: { objectId: id, fieldPath: 'notes' } })
  await kovo.control('afterRead', () => b.fetch(doc))`,
  })
  const why = JSON.stringify({ out, seen, counters: rt.counters() })
  assert.ok(
    seen.some(s => s.startsWith(`bob ${method} `) && s.endsWith('/icon')),
    why,
  )
  assert.ok(
    seen.some(s => s.startsWith(`visitor ${method} `) && s.endsWith('/icon')),
    why,
  )
  return { out, why }
}

describe('field_scope_rls: the anonymous control', () => {
  for (const method of ['PUT', 'GET'] as const)
    for (const [visitor, confirms] of [
      ['refused', true],
      ['served', false],
      ['dropped', false],
      ['unavailable', false],
      ['throttled', false],
      ['forbidden', true],
      ['sign_in', true],
      ['left_out', true],
    ] as const)
      it(`${method}, visitor ${visitor}: ${confirms ? 'confirms' : 'confirms nothing'}`, async t => {
        const { out, why } = await prove(t, method, visitor)
        assert.equal(out.confirmed, confirms, why)
        if (!UNUSABLE.includes(visitor)) return
        // A read answered 503 / 429 is asked again as a guest, and the host names that unanswered read instead.
        const unansweredGuest = method === 'GET' && visitor !== 'dropped'
        assert.equal(
          out.reasonCode,
          unansweredGuest ? 'refuter_unsent' : 'field_scope_anon_control_missing',
          why,
        )
      })
})

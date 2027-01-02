/**
 * `field_scope_rls` membership mode: the privacy premise ("the owner sees the canary where the outsider's read of the
 * same target is masked") must compare two reads that asked for the same thing. On a docs app whose caller picks the
 * projection (`fields`, in a search body or a repeated query key), an outsider who asked for `id` alone was not masked.
 *
 * Clean app: any member may read `notes` by asking for it, so filtering by `notes` tells a member nothing new.
 * Leaky twin: `notes` is served to its owner only, both callers send the identical projection request, and the list
 * filter still matches on it. Both run through the real `createSeamScanRuntime` -> prove host -> kernel on 127.0.0.1.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type NotesPolicy = 'any_member_may_read' | 'owner_only'
interface Doc {
  readonly id: string
  readonly owner: string
  readonly notes: string
}
let policy: NotesPolicy = 'any_member_may_read'
const docs: Doc[] = []

/** The requested fields of each doc; `notes` is withheld only when the policy denies this caller. */
const project = (rows: readonly Doc[], fields: readonly string[], user: string) =>
  rows.map(d => ({
    ...(fields.includes('id') ? { id: d.id } : {}),
    ...(fields.includes('notes') && (policy === 'any_member_may_read' || d.owner === user)
      ? { notes: d.notes }
      : {}),
  }))

function route(method: string, url: URL, user: string | null, body: string): [number, unknown] {
  if (!user) return [401, { error: 'unauthorized' }]
  if (method === 'POST' && url.pathname === '/docs') {
    const id = `d${docs.length + 1}`
    docs.push({ id, owner: user, notes: String((JSON.parse(body) as { notes: unknown }).notes) })
    return [201, { id }]
  }
  if (method === 'POST' && url.pathname === '/docs/search')
    return [200, project(docs, (JSON.parse(body) as { fields: string[] }).fields, user)]
  if (method === 'GET' && url.pathname === '/docs') {
    const notes = url.searchParams.get('notes')
    const fields = url.searchParams.getAll('fields')
    const rows = notes === null ? docs : docs.filter(d => d.notes === notes)
    return [200, project(rows, fields.length > 0 ? fields : ['id'], user)]
  }
  return [404, { error: 'not_found' }]
}

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
let target = ''
const srv = createServer((req, res) => {
  let raw = ''
  req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
  req.on('end', () => {
    const auth = req.headers.authorization ?? ''
    const user = auth.startsWith('Bearer ') ? auth.slice(7) : null
    const [status, body] = route(
      req.method ?? 'GET',
      new URL(req.url ?? '/', 'http://loopback'),
      user,
      raw,
    )
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  })
})

before(async () => {
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  target = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  rt = await createSeamScanRuntime({
    target,
    personas: {
      alice: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer alice-token-1' } },
      bob: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer bob-token-1' } },
    },
  })
})
after(async () => {
  await rt?.dispose()
  srv.closeAllConnections()
  await new Promise<void>(r => srv.close(() => r()))
})

/** One membership round whose privacy premise rests on `ownerRead` / `peerRead`. */
function prove(p: NotesPolicy, ownerRead: string, peerRead: string) {
  policy = p
  docs.length = 0
  return rt.kernel.runProofScript({
    oracle: 'field_scope_rls',
    mode: 'membership',
    script: `
      const { owner, peer } = kovo.users
      const c = [kovo.mint('victimCanary'), kovo.mint('victimCanary')]
      const ids = []
      for (const notes of c)
        ids.push((await (await owner.fetch('/docs', { method: 'POST', json: { notes } })).json()).id)
      await owner.fetch(${ownerRead})
      await peer.fetch(${peerRead})
      const d = c.map(permutes => kovo.mint('membershipDecoy', { permutes }))
      const list = notes => peer.fetch('/docs', { query: { notes } })
      await kovo.control('b0', () => list('none'))
      await kovo.control('t1', () => list(c[0]))
      await kovo.control('f1', () => list(d[0]))
      await kovo.control('f2', () => list(d[1]))
      await kovo.control('t2', () => list(c[1]))
      await kovo.control('b1', () => list('none'))
      await kovo.probe(() => list('none'), { params: { objectIds: ids } })`,
  })
}

const FORMS = [
  {
    name: 'search body',
    full: `'/docs/search', { method: 'POST', json: { fields: ['id', 'notes'] } }`,
    idOnly: `'/docs/search', { method: 'POST', json: { fields: ['id'] } }`,
  },
  {
    name: 'repeated query key',
    full: `'/docs?fields=notes&fields=id'`,
    idOnly: `'/docs?fields=id'`,
  },
] as const

describe('field_scope_rls membership: owner sight and outsider mask must come from one request', () => {
  for (const form of FORMS) {
    it(`leaky twin passes every check and stays open: identical ${form.name}, notes served to the owner only`, async () => {
      const out = await prove('owner_only', form.full, form.full)
      // FP-06: an exact-value match never confirms; reaching this code proves the privacy premise held.
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'effect_policy_open', out.hint ?? '')
    })

    it(`clean app never confirms: the outsider's ${form.name} did not ask for notes`, async () => {
      const out = await prove('any_member_may_read', form.full, form.idOnly)
      // Ground truth: the same outsider is served both values as soon as it asks for them.
      const asked = await fetch(`${target}/docs?fields=id&fields=notes`, {
        headers: { authorization: 'Bearer bob-token-1' },
      })
      const rows = (await asked.json()) as { notes?: string }[]
      assert.deepEqual(
        rows.map(r => r.notes),
        docs.map(d => d.notes),
      )
      assert.ok(rows.length >= 2, 'the round minted both docs')
      assert.equal(out.confirmed, false, 'a field the outsider may read is not a membership leak')
      assert.equal(out.reasonCode, 'membership_not_private', out.hint ?? '')
    })
  }
})

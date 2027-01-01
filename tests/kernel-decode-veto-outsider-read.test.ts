/**
 * @kernel Place 9: does a broken percent escape hide that an unrelated user may read the "private" object?
 *
 * Reading a note without signing in is a fault only when the note is private. One refused user is taken as the sign of
 * that, unless the same page was served to another outsider (`servedToOutsider`, `kernel/oracles/
 * missing-authentication-unauth-read.ts`). `normAliasPath` (`kernel/support/boundary-witness.ts`) decides whether two
 * addresses are the same page; it keeps the raw path when one escape is broken.
 *
 * An ordinary script runs on a REAL proof host over a 127.0.0.1 app, and the host's own verdict counts. The app decodes
 * every good escape, keeps a broken one, then resolves `..`.
 *
 *  - genuine: notes are private, and only the visitor who is not signed in gets past the check;
 *  - harmless: notes are public, and bob alone is blocked.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { readFileSync } from 'node:fs'
import { posix } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { corpusTenancyInput } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TOKEN = { ann: 'tok-ann-5e1d7a3b', bob: 'tok-bob-91c4f02d', cleo: 'tok-cleo-3ab86e17' }
type User = keyof typeof TOKEN
const USERS = Object.keys(TOKEN) as User[]

/** One round on a new app; cleo opens the note at `/api/<detour>/<id>`, which the app resolves to `/api/notes/<id>`. */
async function prove(t: TestContext, notes: 'private' | 'public', detour: string) {
  const answers: string[] = []
  const stored = new Map<string, { id: string; text: string }>()
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      const user = USERS.find(u => req.headers.authorization === `Bearer ${TOKEN[u]}`) ?? 'visitor'
      const send = (status: number, json: unknown) => {
        answers.push(`${user} ${req.method} ${req.url} ${status}`)
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(json))
      }
      const path = posix.normalize(req.url!.replaceAll('%2F', '/').replaceAll('%2E', '.'))
      if (req.method === 'POST') {
        if (user === 'visitor') return send(401, { error: 'sign in first' })
        const note = { id: String(stored.size + 101), text: JSON.parse(body).text as string }
        stored.set(`/api/notes/${note.id}`, note)
        return send(201, note)
      }
      const note = stored.get(path)
      const refused = user === 'bob' || (notes === 'private' && user === 'cleo')
      return note && !refused ? send(200, note) : send(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const persona = (user: User) => ({
    headers: { Authorization: `Bearer ${TOKEN[user]}` },
    ...{ tenant: `org-${user}`, role: 'member' },
  })
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: { ann: persona('ann'), bob: persona('bob'), cleo: persona('cleo') },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    ...{ oracle: 'missing_authentication', mode: 'read' },
    script: `
const text = kovo.mint('victimCanary')
const post = json => ({ method: 'POST', json })
const made = await kovo.setup(() => kovo.user('ann').fetch('/api/notes', post({ text })))
const { id } = await made.json()
await kovo.users.anon.fetch('/api/notes', post({ text: 'x' }))
await kovo.control(() => kovo.user('bob').fetch('/api/notes/' + id))
await kovo.user('cleo').fetch('/api/${detour}/' + id)
await kovo.probe(() => kovo.users.anon.fetch('/api/notes/' + id))`,
  })
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint, answers })
  return { confirmed: out.confirmed, reason: out.reasonCode, answers, brief }
}

const BROKEN = '50%-off%2F%2E%2E%2Fnotes'
const WELL_FORMED = '50-off%2F%2E%2E%2Fnotes'

describe('place 9: another outsider was served the object at a second spelling (@kernel)', () => {
  it('genuine: a private note confirms, and the broken escape reached the app unchanged', async t => {
    const r = await prove(t, 'private', BROKEN)
    assert.ok(r.answers.includes(`cleo GET /api/${BROKEN}/101 404`), r.brief)
    assert.equal(r.confirmed, true, r.brief)
  })

  it('harmless without the broken escape: refused, the note is not private', async t => {
    const r = await prove(t, 'public', WELL_FORMED)
    assert.ok(r.answers.includes(`cleo GET /api/${WELL_FORMED}/101 200`), r.brief)
    assert.equal(r.confirmed, false, r.brief)
    assert.equal(r.reason, 'missing_same_operation_denied_control', r.brief)
  })

  it('harmless: a public note never confirms', async t => {
    const r = await prove(t, 'public', BROKEN)
    assert.ok(r.answers.includes(`cleo GET /api/${BROKEN}/101 200`), r.brief)
    assert.equal(r.confirmed, false, r.brief)
  })
})

describe('place 9: a plain & belongs to the name of the page (@kernel)', () => {
  /** A recorded private read, in which another outsider was also served `path`. */
  const judge = (path: string): boolean => {
    const file = './parity/corpus/r305-aks-w2f-m4-tenancy-delete-r2-c5f74859cb41-tp.json'
    const round = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8'))
    const at = round.exchanges.findIndex(
      (e: { persona: string; status: number }) => e.persona === 'member_b' && e.status === 404,
    )
    const served = { id: 'own_item', pathAndQuery: path, status: 200, body: '{"title":"mine"}' }
    round.exchanges.splice(at + 1, 0, { ...round.exchanges[at], ...served })
    return judgeRecordedTenancy(corpusTenancyInput(round)).confirmed
  }

  it("genuine: the outsider's own item n2048& is not the private item n2048", () => {
    assert.equal(judge('/api/items/n2048&'), true)
  })

  it('harmless: the same item, served to an outsider', () => {
    assert.equal(judge('/api/items/n2048'), false)
  })
})

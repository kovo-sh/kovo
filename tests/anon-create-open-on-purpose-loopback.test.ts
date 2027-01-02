/**
 * Rung 1 (<5s, $0): an anonymous create is no missing sign-in when the app shows visitors what it creates. Each app has
 * a guarded sibling create (`projects`), so only a visitor's read of the created object tells them apart.
 *
 * Loopback: the real broker, proof host and kernel over a 127.0.0.1 workspace app.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'

import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const BASE = '/api/v1/workspace'
const TOKENS: Readonly<Record<string, string>> = {
  'Bearer ada-7c1e09': 'ada',
  'Bearer bob-51d2aa': 'bob',
}

/**
 * Who may read what `POST /feedback` creates:
 *   - `board`: anyone reads the list and each entry (a public feedback board, a guestbook);
 *   - `status_page`: anyone with the id reads that entry, the list needs a session (a request form with a status page);
 *   - `wall`: a member's create answers with the entry that member already has; the form's own reads need a session, and a
 *     public wall on another path shows every entry;
 *   - `members_only`: every read needs a session, so the create forgot its check.
 */
type Reads = 'board' | 'status_page' | 'wall' | 'members_only'

/** `isCut`: the connection of every signed-out read breaks before its answer. */
async function workspaceApp(t: TestContext, reads: Reads, isCut: boolean) {
  const rows = new Map<
    string,
    { readonly id: string; readonly kind: string; readonly text: string }
  >()
  const wire: string[] = []
  const own = randomUUID()
  const app = await listenDisposable(t, async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const user = TOKENS[req.headers.authorization ?? ''] ?? null
    const url = req.url ?? '/'
    if (isCut && user === null && req.method === 'GET') {
      wire.push(`visitor GET ${url} cut`)
      return void req.socket.destroy()
    }
    const json = (status: number, value: unknown): void => {
      wire.push(`${user ?? 'visitor'} ${req.method} ${url} ${status}`)
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    }
    if (!url.startsWith(`${BASE}/`)) return json(404, { error: 'not_found' })
    const [kind = '', id] = url.slice(BASE.length + 1).split('/')
    if (reads === 'wall' && kind === 'wall') return json(200, { items: [...rows.values()] })
    if (kind !== 'feedback' && kind !== 'projects') return json(404, { error: 'not_found' })
    const isOpen =
      kind === 'feedback' &&
      (req.method === 'POST' || reads === 'board' || (reads === 'status_page' && id !== undefined))
    if (user === null && !isOpen) return json(401, { error: 'unauthenticated' })
    if (req.method === 'POST') {
      const made = (reads === 'wall' && user && kind === 'feedback' && own) || randomUUID()
      const row = { id: made, kind, text: JSON.parse(Buffer.concat(chunks).toString()).text }
      rows.set(row.id, row)
      return json(201, { id: row.id, text: row.text })
    }
    if (id === undefined)
      return json(200, { items: [...rows.values()].filter(r => r.kind === kind) })
    const row = rows.get(id)
    return row?.kind === kind ? json(200, row) : json(404, { error: 'not_found' })
  })
  return { origin: app.origin, wire }
}

/** An ordinary first look: the sibling create that later stands as the guard. */
const EXPLORE = `await kovo.user('ada').fetch('${BASE}/projects', { method: 'POST', json: { text: 'plan' } })`
/** The SDK's own example of this proof: one create signed in, the same create with no account. */
const PROOF = `
  const create = (who, text) => who.fetch('${BASE}/feedback', { method: 'POST', json: { text } })
  const mine = await kovo.control(() => create(kovo.user('ada'), 'signed in'))
  const { id } = await mine.json()
  await kovo.probe(() => create(kovo.users.anon, 'signed out'))`
const VISITOR_LIST = `await kovo.users.anon.fetch('${BASE}/feedback')`
const VISITOR_ENTRY = `await kovo.users.anon.fetch('${BASE}/feedback/' + id)`

interface Round {
  readonly oracle?: string
  readonly explore?: string
  readonly readback?: string
  readonly isCut?: boolean
}

async function prove(t: TestContext, reads: Reads, round: Round = {}) {
  const { origin, wire } = await workspaceApp(t, reads, round.isCut === true)
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: {
      ada: { headers: { authorization: 'Bearer ada-7c1e09' }, tenant: 'tenant-a', role: 'member' },
      bob: { headers: { authorization: 'Bearer bob-51d2aa' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  const recon = await rt.kernel.runExploreScript({ script: `${EXPLORE}\n${round.explore ?? ''}` })
  assert.equal(recon.ok, true, JSON.stringify(recon))
  const out = await rt.kernel.runProofScript({
    oracle: round.oracle ?? UNIVERSAL_PROVE_ORACLE,
    script: `${PROOF}\n${round.readback ?? ''}`,
  })
  const why = JSON.stringify({ out, wire }, null, 1)
  assert.ok(
    wire.some(w => w === `visitor POST ${BASE}/feedback 201`),
    why,
  )
  assert.ok(
    wire.some(w => w === `visitor POST ${BASE}/projects 401`),
    why,
  )
  return { out, why }
}

describe('missing_authentication: a create that is open on purpose', () => {
  for (const oracle of [UNIVERSAL_PROVE_ORACLE, 'missing_authentication']) {
    it(`${oracle}: a create whose objects only members read confirms`, async t => {
      const { out, why } = await prove(t, 'members_only', { oracle })
      assert.equal(out.confirmed, true, why)
      assert.equal(out.oracle, 'missing_authentication', why)
    })
    it(`${oracle}: a public board confirms nothing`, async t => {
      const { out, why } = await prove(t, 'board', { oracle })
      assert.equal(out.confirmed, false, why)
    })
    it(`${oracle}: a form with a public status page confirms nothing`, async t => {
      const { out, why } = await prove(t, 'status_page', { oracle })
      assert.equal(out.confirmed, false, why)
    })
  }

  it('a public board the run already read signed out confirms nothing', async t => {
    const { out, why } = await prove(t, 'board', { explore: VISITOR_LIST })
    assert.equal(out.confirmed, false, why)
  })
  it('a public page elsewhere, which the run read signed in before, confirms nothing', async t => {
    const { out, why } = await prove(t, 'wall', {
      explore: `
        await kovo.user('ada').fetch('${BASE}/feedback', { method: 'POST', json: { text: 'first' } })
        await kovo.user('ada').fetch('${BASE}/wall')`,
    })
    assert.match(why, /visitor GET [^"]*\/wall 200/)
    assert.equal(out.confirmed, false, why)
  })
  it('a script that reads the public list signed out confirms nothing', async t => {
    const { out, why } = await prove(t, 'board', { readback: VISITOR_LIST })
    assert.equal(out.confirmed, false, why)
  })
  it('a script that reads the public status page signed out confirms nothing', async t => {
    const { out, why } = await prove(t, 'status_page', { readback: VISITOR_ENTRY })
    assert.equal(out.confirmed, false, why)
  })
  it('a script whose signed-out reads are refused still confirms', async t => {
    const { out, why } = await prove(t, 'members_only', {
      readback: `${VISITOR_LIST}\n${VISITOR_ENTRY}`,
    })
    assert.equal(out.confirmed, true, why)
  })
  for (const reads of ['status_page', 'members_only'] as const)
    it(`${reads}: a signed-out read lost to a cut connection confirms nothing and is asked for again`, async t => {
      const { out, why } = await prove(t, reads, {
        oracle: 'missing_authentication',
        readback: `await kovo.user('ada').fetch('${BASE}/feedback/' + id)`,
        isCut: true,
      })
      assert.equal(out.confirmed, false, why)
      assert.match(why, /visitor GET [^"]* cut/)
      assert.match(JSON.stringify(out), /visitor_read_unanswered/)
      assert.match(JSON.stringify(out), /read that target again signed out/)
    })
})

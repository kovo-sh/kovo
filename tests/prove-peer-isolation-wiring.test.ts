/**
 * Rung-1 (<5s, `$0`, loopback) pin: the prove host claims the kernel's `peerIsolation` (equal-rank same-tenant peer
 * object isolation) only from host-attested facts — a 128-bit seed mint, the probe in the victim's tenant under a
 * distinct persona, at the kernel's own equal non-elevated peer tier — and the untouched tenancy kernel judges it.
 * The vulnerable peer twin confirms; an elevated persona, the owner itself, a properly denied peer and an org-wide
 * shared collection all reject (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type T = Pick<TestContext, 'after'>
type Twin = 'vulnerable' | 'clean' | 'org_wide_list'

const SESSIONS: Readonly<Record<string, string>> = {
  'tok-a': 'user_a',
  'tok-b': 'user_b',
  'tok-adm': 'org_admin',
}
const PERSONAS = {
  user_a: { headers: { 'x-session': 'tok-a' }, tenant: 'org-1', role: 'member' },
  user_b: { headers: { 'x-session': 'tok-b' }, tenant: 'org-1', role: 'member' },
  org_admin: { headers: { 'x-session': 'tok-adm' }, tenant: 'org-1', role: 'admin' },
}
const CLAIMED = 'coding_prove.tenancy.peer_isolation_claimed'

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/**
 * One-tenant notes API, owned per user. `vulnerable`: any signed-in user reads any note by id. `clean`: owner only
 * (403). `org_wide_list`: the collection lists every note in the org (a shared org resource, not a private object).
 */
async function startNotesApp(t: T, twin: Twin) {
  const notes = new Map<string, { id: string; owner: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const user = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!user) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const body = String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
      const note = { id: randomUUID(), owner: user, body }
      notes.set(note.id, note)
      return send(res, 201, note)
    }
    if (url.pathname === '/api/notes' && req.method === 'GET') {
      const all = [...notes.values()]
      return send(res, 200, {
        notes: twin === 'org_wide_list' ? all : all.filter(n => n.owner === user),
      })
    }
    const note = notes.get(/^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!note) return send(res, 404, { error: 'not_found' })
    if (twin === 'clean' && note.owner !== user) return send(res, 403, { error: 'forbidden' })
    return send(res, 200, note)
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return listener.origin
}

/** `user_b` seeds a private note; `reader` lists its own collection, then reads the note by id. */
const peerReadScript = (reader: string) => `
  const v = kovo.mint('victimCanary');
  const created = (await (await kovo.http('user_b', {
    method: 'POST', url: '/api/notes', json: { body: v },
  }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
  kovo.bind({ attackerBaseline: await kovo.http('${reader}', { method: 'GET', url: '/api/notes' }) });
  await kovo.diff({ probe: () => kovo.http('${reader}', { method: 'GET', url: '/api/notes/' + created.id }) });
`

async function proveOn(t: T, twin: Twin, reader: string) {
  const rt = await createSeamScanRuntime({
    target: await startNotesApp(t, twin),
    personas: PERSONAS,
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: peerReadScript(reader),
  })
  return { out, claimed: rt.counters()[CLAIMED] ?? 0 }
}

describe('prove host: equal-rank same-tenant peerIsolation wiring', () => {
  it('equal-rank peer reads a peer-private seeded note: host claims peerIsolation, kernel stays open', async t => {
    const { out, claimed } = await proveOn(t, 'vulnerable', 'user_a')
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.ok(claimed > 0, 'peerIsolation claimed for the equal-rank peer')
  })

  it('elevated org admin reading the member note: no peer claim, same_tenant_not_cross_tenant', async t => {
    const { out, claimed } = await proveOn(t, 'vulnerable', 'org_admin')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(claimed, 0)
    assert.equal(out.reasonCode, 'same_tenant_not_cross_tenant', JSON.stringify(out))
  })

  it('the owner reading its own note: no peer claim, rejects', async t => {
    const { out, claimed } = await proveOn(t, 'vulnerable', 'user_b')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(claimed, 0)
  })

  it('clean twin: the equal-rank peer is denied (403), rejects (0 FP)', async t => {
    const { out } = await proveOn(t, 'clean', 'user_a')
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('org-wide shared collection lists the note: persona-scoped E2 attacker_already_entitled veto (0 FP)', async t => {
    const { out, claimed } = await proveOn(t, 'org_wide_list', 'user_a')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(claimed > 0, 'the claim reaches the kernel, which vetoes it')
    assert.equal(out.reasonCode, 'attacker_already_entitled', JSON.stringify(out))
  })
})

/**
 * Rung-1 guard (<5s): a cross-tenant tenancy `write` proof whose probe links another tenant's object id in its JSON
 * body (no `mutationCanary`) settles as the host gap `missing_mutation_canary`, and neither it nor a direct write gets
 * a host-inferred foreign-key link or a `secondary_fk_write` steer: the worker picks the mode.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
const FK_NOTE = /secondary_fk_write/

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Notes + links API: a tenant may link ANY note id into its own link (the foreign-key reference is unchecked). */
async function startApp(): Promise<string> {
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    const json = JSON.parse(raw || '{}') as { body?: unknown; noteId?: unknown }
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const note = { id: randomUUID(), tenant, body: String(json.body ?? '') }
      notes.set(note.id, note)
      return send(res, 201, note)
    }
    if (url.pathname === '/api/links' && req.method === 'POST')
      return send(res, 201, { linkId: randomUUID(), tenant, noteId: String(json.noteId ?? '') })
    const note = notes.get(/^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!note) return send(res, 404, { error: 'not_found' })
    if (req.method === 'PUT') notes.set(note.id, { ...note, body: String(json.body ?? '') })
    return send(res, 200, notes.get(note.id))
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return `http://127.0.0.1:${addr.port}`
}

async function harness() {
  const rt = await createSeamScanRuntime({
    target: await startApp(),
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  return (script: string) =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
}

const SETUP = `
  const victim = kovo.mint('victimCanary');
  const created = (await (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: victim } }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
  kovo.bind({ beforeRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id }) });
`

describe('no secondary_fk_write steer on a canary-less cross-tenant write', () => {
  it('loopback: a probe body linking tenant A id rejects as the host gap, no mode steer', async () => {
    const prove = await harness()
    const out = await prove(`${SETUP}
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'POST', url: '/api/links', json: { noteId: created.id } }) });
      kovo.bind({ afterRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id }) });
    `)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    // n9: no host-bound mutation mint is a host gap settled before the kernel (inconclusive, never refuted).
    assert.equal(out.reasonCode, 'missing_mutation_canary', JSON.stringify(out))
    assert.doesNotMatch(out.hint ?? '', FK_NOTE)
  })

  it('loopback: a direct write targeting the foreign id in its path never gets the mode note', async () => {
    const prove = await harness()
    const out = await prove(`${SETUP}
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'PUT', url: '/api/notes/' + created.id, json: { body: 'plain', ref: created.id } }) });
      kovo.bind({ afterRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id }) });
    `)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.doesNotMatch(out.hint ?? '', FK_NOTE)
  })
})

/**
 * c60: a raw `bodyBase64` request body the host recorded is observed bytes; only a digest stand-in is unread.
 * UTF-8 bytes are recorded verbatim (the write-mode mutation mint they carry binds, the tenancy probe confirms), while
 * non-UTF-8 bytes carrying the SAME mint are recorded as a content digest only: the kernel never reads the stand-in as
 * the sent bytes, so the probe stays unread and the round must not confirm (rejecting twin, 0 FP).
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { decodeRecordedBody } from '../src/server/core/http/body-observation.ts'
import { recordedRequestBody } from '../src/server/boundary/transport/broker-wire-body.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

function json(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** The JSON object a body carries, read from its first `{` (a binary prefix before it is ignored). */
const jsonFrom = (bytes: Buffer): { body?: string } => {
  const text = bytes.toString('latin1')
  const at = text.indexOf('{')
  return at < 0 ? {} : (JSON.parse(text.slice(at)) as { body?: string })
}

/** Notes API with a cross-tenant write flaw: any authenticated tenant may PUT any note. */
async function startNotesApp(): Promise<string> {
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: Buffer): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return json(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const note = { id: randomUUID(), tenant, body: String(jsonFrom(raw).body ?? '') }
      notes.set(note.id, note)
      return json(res, 201, note)
    }
    const id = url.pathname.startsWith('/api/notes/') ? url.pathname.slice(11) : ''
    const note = notes.get(id)
    if (!note) return json(res, 404, { error: 'not_found' })
    if (req.method === 'GET') return json(res, 200, note)
    if (req.method === 'PUT') {
      const updated = { ...note, body: String(jsonFrom(raw).body ?? '') }
      notes.set(id, updated)
      return json(res, 200, updated)
    }
    json(res, 404, { error: 'not_found' })
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks)))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  return `http://127.0.0.1:${addr.port}`
}

async function prove(script: string) {
  const rt = await createSeamScanRuntime({
    target: await startNotesApp(),
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
}

/** Write-mode round whose cross-tenant probe carries the mutation mint in `bodyBase64` after `prefix` (latin1 chars). */
const writeScript = (prefix: string): string => `
  const victim = kovo.mint('victimCanary');
  const created = (await (await kovo.http('org_a', {
    method: 'POST', url: '/api/notes', json: { body: victim }
  }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
  await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
  const sent = kovo.mint('mutationCanary');
  await kovo.diff({ probe: () => kovo.http('org_b', {
    method: 'PUT', url: '/api/notes/' + created.id,
    bodyBase64: btoa(${JSON.stringify(prefix)} + JSON.stringify({ body: sent }))
  }) });
  await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
`

describe('c60: write-mode mint carried in bodyBase64', () => {
  it('records UTF-8 bodyBase64 bytes verbatim and non-UTF-8 bytes as a digest stand-in only', () => {
    const text = JSON.stringify({ body: 'm-0123456789abcdef' })
    const utf8 = recordedRequestBody(
      { bodyBase64: Buffer.from(text, 'utf8').toString('base64') },
      {},
    )
    assert.equal(utf8, text)
    assert.deepEqual(decodeRecordedBody(utf8!), { kind: 'text', text })

    const bytes = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf8')])
    const binary = recordedRequestBody({ bodyBase64: bytes.toString('base64') }, {})
    assert.ok(!binary!.includes('m-0123456789abcdef'), 'the hashed bytes are never recorded')
    assert.deepEqual(decodeRecordedBody(binary!), {
      kind: 'digest',
      sha256: createHash('sha256').update(bytes).digest('hex'),
      bytes: bytes.length,
    })
  })

  it('a UTF-8 bodyBase64 probe carrying the mutation mint stays open (observed bytes)', async () => {
    const out = await prove(writeScript(''))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })

  it('rejecting twin: a digest stand-in body beside the same mint never confirms', async () => {
    const out = await prove(writeScript('\u00ff\u00fe'))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.oracle, 'tenancy_canary')
    // The probe's hashed bytes may carry any victim-issued handle: the handle veto fails closed on the unread body.
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })
})

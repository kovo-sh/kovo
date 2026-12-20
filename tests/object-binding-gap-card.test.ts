/**
 * OB-W2B Rung-1 guard (<5s, $0, 127.0.0.1 loopback): a `victim_object_binding_missing` tenancy rejection speaks
 * through ONE path, its typed `object_binding_gap` witness:
 *   1. a live round whose probe addresses the created object's `key` (not the `id` the create returned) rejects with the
 *      kernel verdict intact (0 FP), carries the typed witness (anchor id shape, candidate vs sent ids), and its `hint`
 *      no longer repeats the facts as the deleted `victim_object_binding_facts:` prose note;
 *   2. the rendered verdict projects that typed fact verbatim (`why: fact object_binding_gap key=value ...`), with no
 *      `/kovo-sdk/errors` card or `docs:` pointer.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { proveReq } from './helpers/prove-render-req.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Items API whose create answers `{ id, key }` only (never echoes the body); reads address the item by `key`. */
async function startItemsApp(): Promise<string> {
  const items = new Map<string, { id: string; key: string; tenant: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 403, { error: 'forbidden' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/items' && req.method === 'POST') {
      const body = String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
      const created = { id: randomUUID(), key: `k${randomUUID().slice(0, 8)}`, tenant, body }
      items.set(created.key, created)
      return send(res, 201, { id: created.id, key: created.key })
    }
    const item = items.get(url.pathname.split('/')[2] ?? '')
    return item ? send(res, 200, item) : send(res, 404, { error: 'not_found' })
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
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

const SCRIPT = `
  const c = kovo.mint('victimCanary');
  const res = await kovo.http('org_a', { method: 'POST', url: '/items', json: { body: c } }); kovo.bind({ victimSetup: res });
  const created = await res.json();
  await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/items/' + created.key }) });
`

/** The live rejection of a probe that addressed the created object's `key`, never the `id` the create returned. */
async function liveBindingMissing(): Promise<ProofScriptOutcome> {
  const rt = await createSeamScanRuntime({
    target: await startItemsApp(),
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script: SCRIPT })
}

const factOf = (out: ProofScriptOutcome): Readonly<Record<string, unknown>> => {
  const w = out.rejectionFacts?.witness as
    | { readonly kind: string; readonly fact?: Readonly<Record<string, unknown>> }
    | null
    | undefined
  assert.equal(w?.kind, 'typed_fact', JSON.stringify(out.rejectionFacts))
  return w!.fact!
}

describe('victim_object_binding_missing: one typed witness, projected verbatim', () => {
  it('rejects (kernel verdict intact) with the typed object_binding_gap witness and no prose note', async () => {
    const out = await liveBindingMissing()
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'victim_object_binding_missing', JSON.stringify(out))
    const fact = factOf(out)
    assert.equal(fact['kind'], 'object_binding_gap')
    assert.deepEqual(fact['anchorRootIds'], ['id:string(36):self'])
    const candidates = fact['candidateIds'] as readonly string[]
    const observed = fact['observedIds'] as readonly string[]
    assert.equal(candidates.length, 1, JSON.stringify(fact))
    assert.equal(observed.length, 1, JSON.stringify(fact))
    assert.notEqual(
      candidates[0],
      observed[0],
      'the probe sent an id the create never returned as its id',
    )
    assert.doesNotMatch(
      out.hint ?? '',
      /victim_object_binding_facts|adoptShadowedByMint|probeSegMatch/,
    )
  })

  it('renders the typed fact verbatim on the why: line, with no error card or docs pointer', async () => {
    const out = await liveBindingMissing()
    const r = renderProveRun(proveReq('tenancy_canary'), out, new KovoRunRecipeCards())
    const lines = r.text.split('\n')
    const why = lines.find(l => l.startsWith('why: fact object_binding_gap '))
    assert.ok(why, r.text)
    assert.ok(why.includes('anchorRootIds=["id:string(36):self"]'), why)
    assert.equal(
      lines.some(l => l.startsWith('docs: ')),
      false,
      r.text,
    )
    assert.equal(r.text.includes('/kovo-sdk/errors/'), false, r.text)
  })
})

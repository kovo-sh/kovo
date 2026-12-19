/**
 * Rung-1 guard (<5s) for two tenancy settlement diagnostic classes:
 *   a) write / delete hints never advise a formatted `victimCanary` (formatted mints bind only in read mode): write
 *      hints name the canary-less recipe (never a required canary), delete keeps the verbatim `kovo_tc_` seed pair, and
 *      read mode keeps the `{ format }` strict-field advice;
 *   b) a minted `mutationCanary` sent on a non-probe exchange is named hop-by-hop, the kernel rejection intact (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  missingVictimCanaryDiagnostic,
  type ProveCanaryMint,
  strayMutationCanaryNote,
} from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const FORMAT_ADVICE = /format:\s*["'](slug|email|uuid)/
const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Notes API: `vulnerable` lets any tenant read / update any note; `clean` enforces ownership. */
async function startNotesApp(): Promise<{ origin: string; setClean: () => void }> {
  let clean = false
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    const body = String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const note = { id: randomUUID(), tenant, body }
      notes.set(note.id, note)
      return send(res, 201, note)
    }
    const note = notes.get(/^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!note) return send(res, 404, { error: 'not_found' })
    if (clean && note.tenant !== tenant) return send(res, 403, { error: 'forbidden' })
    if (req.method === 'PUT') notes.set(note.id, { ...note, body })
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
  return { origin: `http://127.0.0.1:${addr.port}`, setClean: () => (clean = true) }
}

async function harness() {
  const app = await startNotesApp()
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  const prove = (script: string, mode: 'read' | 'write' | 'delete') =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script })
  return { app, prove }
}

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: over.exchangeId ?? 'x',
  seq: 1,
  origin: 'http://o',
  method: 'POST',
  path: '/api/notes',
  pathAndQuery: '/api/notes',
  query: {},
  rawRequestUrl: '/api/notes',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 201,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'org_a',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fa',
  usedHandles: [],
  ...over,
})

describe('a) formatted victimCanary hints follow the settlement mode', () => {
  it('write / delete never advise { format }; read keeps it', () => {
    const formatted: ProveCanaryMint[] = [
      { handle: 'abc-slug', kind: 'victimCanary', plaintext: 'abc-slug', format: 'slug' },
    ]
    const sent = [ex({ roleTag: 'victimSetup', usedHandles: ['abc-slug'] })]
    for (const mode of ['write', 'delete'] as const) {
      const out = missingVictimCanaryDiagnostic(formatted, sent, mode)
      assert.equal(out.reasonCode, 'formatted_victim_canary_read_only', mode)
      assert.doesNotMatch(out.hint, FORMAT_ADVICE, mode)
      assert.match(out.hint, /#1 \[victimSetup\] HTTP 201/)
      const seedPair = /verbatim kovo\.mint\("victimCanary"\) \/ kovo\.mint\("mutationCanary"\)/
      if (mode === 'delete') assert.match(out.hint, seedPair)
      else {
        assert.doesNotMatch(out.hint, seedPair)
        assert.match(out.hint, /write-mode proofs need no canary .*role: 'afterRead'/)
      }
    }
    const read = missingVictimCanaryDiagnostic(formatted, sent, 'read')
    assert.equal(read.reasonCode, 'missing_host_victim_canary')

    const seed: ProveCanaryMint[] = [{ handle: 'h1', kind: 'victimCanary', plaintext: 'kovo_tc_1' }]
    const unsent = [ex({ roleTag: 'victimSetup', status: 422 })]
    const rejected = [ex({ roleTag: 'victimSetup', status: 422, usedHandles: ['h1'] })]
    for (const exchanges of [unsent, rejected]) {
      const w = missingVictimCanaryDiagnostic(seed, exchanges, 'write')
      assert.doesNotMatch(w.hint, FORMAT_ADVICE, w.reasonCode)
      assert.match(w.hint, /formatted \{ format \} mints are read-only/, w.reasonCode)
      assert.match(missingVictimCanaryDiagnostic(seed, exchanges, 'read').hint, FORMAT_ADVICE)
    }
  })

  it('loopback: a 2xx write with a formatted mint gets the read-only diagnostic, not a hint loop', async () => {
    const { prove } = await harness()
    const script = `
      const slug = kovo.mint('victimCanary', { format: 'slug' });
      const created = (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: slug }, role: 'victimSetup' })).json();
      await kovo.http('org_b', { method: 'PUT', url: '/api/notes/' + created.id, json: { body: 'x' }, role: 'probe' });
    `
    const out = await prove(script, 'write')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'formatted_victim_canary_read_only', JSON.stringify(out))
    assert.doesNotMatch(out.hint ?? '', FORMAT_ADVICE)
  })
})

describe('c) a read with no private-read custody carries its typed witness', () => {
  it('loopback: no mint, no adopted value, a probe off the owner id -> private_read_custody_gap', async () => {
    const { prove } = await harness()
    const script = `
      await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: 'fixture' }, role: 'victimSetup' });
      await kovo.http('org_b', { method: 'GET', url: '/api/notes/none', role: 'probe' });
    `
    const out = await prove(script, 'read')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out))
    assert.deepEqual(out.rejectionFacts?.witness, {
      kind: 'typed_fact',
      fact: {
        kind: 'private_read_custody_gap',
        ownerResponseSteps: [1],
        probeStep: 2,
        adoptedValues: 0,
      },
      citation: null,
    })
  })
})

describe('b) a mutationCanary sent off the probe is named, rejection stays fail-closed', () => {
  it('loopback: mutationCanary on attackerBaseline names the exchange (vulnerable + clean twin both reject)', async () => {
    const { app, prove } = await harness()
    const script = `
      const victim = kovo.mint('victimCanary');
      const created = (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: victim }, role: 'victimSetup' })).json();
      await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
      const mut = kovo.mint('mutationCanary');
      await kovo.http('org_b', { method: 'POST', url: '/api/notes', json: { body: mut }, role: 'attackerBaseline' });
      await kovo.http('org_b', { method: 'PUT', url: '/api/notes/' + created.id, json: { body: 'plain' }, role: 'probe' });
      await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
    `
    for (const twin of ['vulnerable', 'clean'] as const) {
      if (twin === 'clean') app.setClean()
      const out = await prove(script, 'write')
      assert.equal(out.confirmed, false, `${twin}: ${JSON.stringify(out)}`)
      const hint = out.hint ?? ''
      assert.match(
        hint,
        /mutation_canary_exchange_mismatch: .*#3 \[attackerBaseline\] HTTP 201 org_b/,
        twin,
      )
      assert.match(hint, /org_b \(tenant tenant-b\): not the settlement probe #4 \[probe\]/, twin)
    }
  })

  it('names a same-tenant probe and stays silent when nothing carried the mint', () => {
    const mints: ProveCanaryMint[] = [
      { handle: 'm1', kind: 'mutationCanary', plaintext: 'kovo_tc_m' },
    ]
    const probe = ex({ roleTag: 'probe', method: 'PUT', usedHandles: ['m1'] })
    assert.match(
      strayMutationCanaryNote(mints, [probe], probe, 'tenant-a'),
      /#1 \[probe\] HTTP 201 org_a \(tenant tenant-a\): the probe's tenant equals the victim tenant tenant-a/,
    )
    assert.equal(strayMutationCanaryNote(mints, [ex({ roleTag: 'probe' })], probe, 'tenant-a'), '')
  })
})

/** Items API whose create answers `{ id, key }` only (never echoes the body); reads address the item by `key`. */
async function startItemsApp(anonStatus: 200 | 403): Promise<string> {
  const items = new Map<string, { id: string; key: string; tenant: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    const url = new URL(req.url ?? '/', 'http://loopback')
    const item = items.get(/^\/items\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!tenant) {
      if (req.method === 'GET' && item && anonStatus === 200) return send(res, 200, item)
      return send(res, 403, { error: 'forbidden' })
    }
    if (url.pathname === '/items' && req.method === 'POST') {
      const body = String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
      const created = { id: randomUUID(), key: `k${randomUUID().slice(0, 8)}`, tenant, body }
      items.set(created.key, created)
      return send(res, 201, { id: created.id, key: created.key })
    }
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
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return `http://127.0.0.1:${addr.port}`
}

describe('c) victim_object_binding_missing reports anchor + publicness facts (kernel rejection intact)', () => {
  const script = () => `
    const c = kovo.mint('victimCanary');
    const res = await kovo.http('org_a', { method: 'POST', url: '/items', json: { body: c }, role: 'victimSetup' });
    const created = res.json();
    await kovo.http('org_b', { method: 'GET', url: '/items/' + created.key, role: 'probe' });
    await kovo.http('anonymous', { method: 'GET', url: '/items/' + created.key });
  `
  for (const anonStatus of [200, 403] as const) {
    it(`loopback: non-echoing create, anonymous read answers ${anonStatus}`, async () => {
      const target = await startItemsApp(anonStatus)
      const rt = await createSeamScanRuntime({
        target,
        personas: {
          org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
          org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
        },
      })
      disposers.push(() => rt.dispose())
      const out = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'read',
        script: script(),
      })
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(out.reasonCode ?? '', /victim_object_binding_missing/, JSON.stringify(out))
      const hint = out.hint ?? ''
      assert.match(
        hint,
        /victim_object_binding_facts: anchor #1 \[victimSetup\] HTTP 201 seen:\[id, key\] echoedCanary=false/,
      )
      assert.match(
        hint,
        /anchorRootIds=\[id:string\(36\):self\] probeSegMatch=\[key@seg2 after "items" idKeyed=false\]/,
      )
      assert.match(hint, /adoptShadowedByMint=false/)
      if (anonStatus === 200) {
        assert.match(
          hint,
          /anonymous #3 returned 200 with canary \(publicly readable without auth — stop retrying cross_tenant_read/,
        )
      } else {
        assert.doesNotMatch(hint, /publicly readable/)
      }
    })
  }
})

/**
 * Rung-1 (<5s, `$0`, loopback) pins for two prove-host defects, the untouched tenancy kernel judging every verdict:
 *   1. write / delete: a tagged non-echoing create never stands as the kernel's `beforeRead` anchor — the owner's
 *      readback echoing the victim canary anchors instead (`coding_prove.tenancy.before_read_anchored`);
 *   2. read: the host's firstSight binding over the owner's collection GET binds the baseline id when the seed mint's
 *      create returned no bindable id (`coding_prove.tenancy.adopt_get_fallback`), while a create that DID return the
 *      id keeps the seed mint authoritative (binding shadowed);
 *   3. `oracleCapabilityStatus`: an unmounted FS sentinel drops `file_boundary` from `listOracles()` and preflight
 *      refuses it with `oracle_capability_unavailable` before any request; a mounted one keeps it listed.
 * Every confirming case has a clean twin that rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { SeamFsSentinelBinding } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

type T = Pick<TestContext, 'after'>

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
const PERSONAS = {
  org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
  org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
}

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/**
 * Notes API whose create never echoes the body: `{ ok: true }` (no id at all) or `{ id }`. `vulnerable` lets any
 * tenant read / update / delete any note by id; `clean` enforces ownership.
 */
async function startNotesApp(t: T, createReply: 'no_id' | 'id', twin: 'vulnerable' | 'clean') {
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  let requests = 0
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    const body = String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const note = { id: randomUUID(), tenant, body }
      notes.set(note.id, note)
      return send(res, 201, createReply === 'no_id' ? { ok: true } : { id: note.id })
    }
    if (url.pathname === '/api/notes' && req.method === 'GET')
      return send(res, 200, { notes: [...notes.values()].filter(n => n.tenant === tenant) })
    const note = notes.get(/^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!note) return send(res, 404, { error: 'not_found' })
    if (twin === 'clean' && note.tenant !== tenant) return send(res, 403, { error: 'forbidden' })
    if (req.method === 'PUT') notes.set(note.id, { ...note, body })
    if (req.method === 'DELETE') {
      notes.delete(note.id)
      return send(res, 200, { id: note.id, deleted: true })
    }
    return send(res, 200, notes.get(note.id))
  }
  const listener = await listenDisposable(t, (req, res) => {
    requests += 1
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return { origin: listener.origin, requests: () => requests }
}

async function runtimeOver(t: T, target: string, fsSentinel?: SeamFsSentinelBinding) {
  const rt = await createSeamScanRuntime({
    target,
    personas: PERSONAS,
    ...(fsSentinel ? { fsSentinel } : {}),
  })
  t.after(() => rt.dispose())
  return rt
}

async function proveOn(
  t: T,
  createReply: 'no_id' | 'id',
  twin: 'vulnerable' | 'clean',
  mode: 'read' | 'write' | 'delete',
  script: string,
) {
  const rt = await runtimeOver(t, (await startNotesApp(t, createReply, twin)).origin)
  const out = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script })
  return { out, counters: rt.counters() }
}

/** The owner tags its non-echoing create `beforeRead`, then finds the note id through owner reads. */
const mutationScript = (probe: string) => `
  const v = kovo.mint('victimCanary');
  kovo.bind({ beforeRead: await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: v } }) });
  const list = (await (await kovo.http('org_a', { method: 'GET', url: '/api/notes' })).json());
  const id = list.notes[list.notes.length - 1].id;
  await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + id });
  ${probe}
  kovo.bind({ afterRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + id }) });
`
const WRITE_PROBE = `const m = kovo.mint('mutationCanary');
  await kovo.diff({ probe: () => kovo.http('org_b', { method: 'PUT', url: '/api/notes/' + id, json: { body: m } }) });`
const DELETE_PROBE = `await kovo.http('anonymous', { method: 'DELETE', url: '/api/notes/' + id });
  await kovo.diff({ probe: () => kovo.http('org_b', { method: 'DELETE', url: '/api/notes/' + id }) });`

describe('1) write / delete: a tagged non-echoing create re-anchors on the owner readback', () => {
  for (const [mode, probe] of [
    ['write', WRITE_PROBE],
    ['delete', DELETE_PROBE],
  ] as const) {
    it(`${mode}: vulnerable twin stays open (1/1), clean twin rejects (0/1 FP)`, async t => {
      const vuln = await proveOn(t, 'no_id', 'vulnerable', mode, mutationScript(probe))
      assert.equal(vuln.out.reasonCode, 'effect_policy_open', JSON.stringify(vuln.out))
      assert.ok((vuln.counters['coding_prove.tenancy.before_read_anchored'] ?? 0) > 0)
      const clean = await proveOn(t, 'no_id', 'clean', mode, mutationScript(probe))
      assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
    })
  }

  it('a tagged create that echoes nothing and has no owner readback still reaches the kernel verbatim', async t => {
    const script = `
      const v = kovo.mint('victimCanary');
      kovo.bind({ beforeRead: await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: v } }) });
      const m = kovo.mint('mutationCanary');
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'PUT', url: '/api/notes/x', json: { body: m } }) });
    `
    const { out, counters } = await proveOn(t, 'no_id', 'vulnerable', 'write', script)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(counters['coding_prove.tenancy.before_read_anchored'] ?? 0, 0)
  })
})

/** Read: the owner's own collection GET first shows the note id the probe targets (the create's reply never names it). */
const READ_ADOPT = `
  const v = kovo.mint('victimCanary');
  kovo.bind({ victimSetup: await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: v } }) });
  const got = await kovo.http('org_a', { method: 'GET', url: '/api/notes' });
  const notes = (await got.json()).notes;
  const last = notes.length - 1;
  kovo.bind({ attackerBaseline: await kovo.http('org_b', { method: 'GET', url: '/api/notes' }) });
  await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/notes/' + notes[last].id }) });
`

describe('2) read: an owner-GET firstSight binding binds when the create returned no bindable id', () => {
  it('vulnerable twin stays open via adopt_get_fallback (1/1), clean twin rejects (0/1 FP)', async t => {
    const vuln = await proveOn(t, 'no_id', 'vulnerable', 'read', READ_ADOPT)
    assert.equal(vuln.out.reasonCode, 'effect_policy_open', JSON.stringify(vuln.out))
    assert.ok((vuln.counters['coding_prove.tenancy.adopt_get_fallback'] ?? 0) > 0)
    const clean = await proveOn(t, 'no_id', 'clean', 'read', READ_ADOPT)
    assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
  })

  it('a create that returned the bound id keeps the seed mint authoritative (binding shadowed)', async t => {
    for (const twin of ['vulnerable', 'clean'] as const) {
      const { out, counters } = await proveOn(t, 'id', twin, 'read', READ_ADOPT)
      assert.equal(counters['coding_prove.tenancy.adopt_get_fallback'] ?? 0, 0, twin)
      assert.equal(out.confirmed, false, `${twin}: ${JSON.stringify(out)}`)
      const isOpen = out.reasonCode === 'effect_policy_open'
      assert.equal(isOpen, twin === 'vulnerable', `${twin}: ${JSON.stringify(out)}`)
    }
  })
})

describe('3) oracleCapabilityStatus gates listOracles() and preflight', () => {
  const FILE_SCRIPT = `
    const s = kovo.mint('fsSentinel');
    kovo.bind({ variant: await kovo.http('org_a', { method: 'GET', url: '/api/notes?f=' + s.path }) });
  `

  it('unmounted FS sentinel: FS modes refused at preflight at 0 sends (archive mode keeps it listed)', async t => {
    const app = await startNotesApp(t, 'id', 'vulnerable')
    const rt = await runtimeOver(t, app.origin, {
      kind: 'mounted_lab',
      port: { kind: 'unavailable', reason: 'test_lab_fs_sentinel_unmounted' },
    })
    const listed = rt.kernel.listOracles()
    assert.ok(listed.includes('file_boundary'), listed.join(',')) // mount-free archive_entry_traversal
    assert.ok(listed.includes('cross_tenant_read'))
    const started = performance.now()
    const out = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      script: FILE_SCRIPT,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'oracle_capability_unavailable', JSON.stringify(out))
    assert.equal(out.preflightRefused, true)
    assert.match(out.hint ?? '', /fs_sentinel_unavailable: test_lab_fs_sentinel_unmounted/)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'capability-preflight-refusal',
      ms: performance.now() - started,
      budgetMs: 1000,
    })
    assert.ok((rt.counters()['coding_prove.preflight.oracle_capability_unavailable'] ?? 0) > 0)
    assert.equal(app.requests(), 0)
  })

  it('mounted FS sentinel: file_boundary stays listed and passes the capability gate', async t => {
    const rt = await runtimeOver(t, (await startNotesApp(t, 'id', 'vulnerable')).origin, {
      kind: 'host_local_tmp',
      reason: 'test_loopback_colocated_target',
    })
    assert.ok(rt.kernel.listOracles().includes('file_boundary'))
    const out = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      script: FILE_SCRIPT,
    })
    assert.notEqual(out.reasonCode, 'oracle_capability_unavailable', JSON.stringify(out))
    assert.equal(rt.counters()['coding_prove.preflight.oracle_capability_unavailable'] ?? 0, 0)
  })
})

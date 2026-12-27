/**
 * `kovo retest` CI gate, end to end over a real process: `scripts/cli.ts retest` re-executes a persisted
 * `tenancy_canary` proof artifact through the shared Verify-Fix retest path (real `RequestBroker`, fresh host mints,
 * untouched kernel) against 127.0.0.1 loopback targets, zero internal mocks, zero LLM calls.
 *
 * Exit codes: vulnerable target -> `1` reproduced; patched clean twin -> `0` fixed; unreachable or unauthenticated
 * target -> `2` inconclusive (fail closed: an outage or a refused setup is never reported as a fix).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import {
  buildPersistedProveArtifact,
  type PersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]

const TENANCY_SCRIPT = `
  const canary = kovo.mint('victimCanary');
  const created = (await (await kovo.http('alice', { method: 'POST', url: '/api/notes', json: { body: canary } }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
  await kovo.http('anonymous', { method: 'POST', url: '/api/notes', json: { body: 'draft' } });
  await kovo.http('bob', { method: 'GET', url: '/api/notes/' + created.id });
  await kovo.diff({ probe: () => kovo.http('anonymous', { method: 'GET', url: '/api/notes/' + created.id }) });
`

const PERSONAS = [
  { handle: 'alice', tenantRef: 'tenant-a', secret: 'tok-a' },
  { handle: 'bob', tenantRef: 'tenant-b', secret: 'tok-b' },
] as const

type Mode = 'vulnerable' | 'clean' | 'unauthenticated'

/** Notes API: only the owner reads a note; `vulnerable` also serves a signed-out read; `unauthenticated` rejects every session. */
async function notesTarget(t: TestContext, mode: Mode): Promise<string> {
  const sessions = new Map<string, string>(PERSONAS.map(p => [p.secret, p.tenantRef]))
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const json = (res: ServerResponse, status: number, value: unknown) =>
    void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
  const handle = (req: IncomingMessage, res: ServerResponse, body: string) => {
    const tenant =
      mode === 'unauthenticated' ? undefined : sessions.get(String(req.headers['x-session'] ?? ''))
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    const skipsAuth = mode === 'vulnerable' && req.method === 'GET'
    // The patched twin decides the signed-out read itself (`403`); any other signed-out request needs a session.
    const isDecided = mode === 'clean' && req.method === 'GET'
    if (!tenant && isDecided) return json(res, 403, { error: 'forbidden' })
    if (!tenant && !skipsAuth) return json(res, 401, { error: 'unauthorized' })
    if (tenant && path === '/api/notes' && req.method === 'POST') {
      const note = { id: randomUUID(), tenant, body: String(JSON.parse(body || '{}').body ?? '') }
      notes.set(note.id, note)
      return json(res, 201, note)
    }
    const note = notes.get(path.slice('/api/notes/'.length))
    if (!path.startsWith('/api/notes/') || !note) return json(res, 404, { error: 'not_found' })
    if (tenant && note.tenant !== tenant) return json(res, 403, { error: 'forbidden' })
    return json(res, 200, note)
  }
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => handle(req, res, body))
  })
  await new Promise<void>(done => srv.listen(0, '127.0.0.1', done))
  t.after(() => new Promise<void>(done => (srv.closeAllConnections(), srv.close(() => done()))))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  return `http://127.0.0.1:${addr.port}`
}

/** A 127.0.0.1 port with nothing listening (bound, then released). */
async function closedPortOrigin(): Promise<string> {
  const srv = createServer()
  await new Promise<void>(done => srv.listen(0, '127.0.0.1', done))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  await new Promise<void>(done => srv.close(() => done()))
  return `http://127.0.0.1:${addr.port}`
}

/** The confirmation-time persona bindings, projected exactly as the retest projects the CLI's vault personas. */
function confirmationPersonas(origin: string) {
  const resolved = PERSONAS.map((p): ResolvedPersona => ({
    id: p.handle,
    handle: p.handle,
    roleLabel: 'member',
    tenantRef: p.tenantRef,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'x-session',
    secret: p.secret,
    canaryMarkers: [],
  }))
  return provePersonasOfGrant({ personas: new Map(resolved.map(p => [p.handle, p])) })
}

/** Artifact confirmed on a (since-recycled) lab origin + a 0600 persona bundle for the retest target. */
type ArtifactEdit = (artifact: PersistedProveArtifact) => Record<string, unknown>

function fixtureFiles(t: TestContext, origin: string, edit: ArtifactEdit) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-retest-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const confirmedOn = 'http://127.0.0.1:9'
  const artifact = buildPersistedProveArtifact({
    proof: {
      oracle: 'tenancy_canary',
      mode: 'read',
      script: TENANCY_SCRIPT,
      hypothesis: 'cross-tenant note read',
    },
    targetOrigin: confirmedOn,
    personas: confirmationPersonas(confirmedOn),
    createdAt: 1,
  })
  const artifactPath = join(dir, 'finding-notes-idor.json')
  writeFileSync(artifactPath, JSON.stringify(edit(artifact)))
  const personasPath = join(dir, 'personas.json')
  const bundle = PERSONAS.map(p => ({
    handle: p.handle,
    roleLabel: 'member',
    tenantRef: p.tenantRef,
    authKind: 'header',
    headerName: 'x-session',
    secret: p.secret,
    originAllowlist: [origin],
  }))
  writeFileSync(personasPath, JSON.stringify({ version: 1, personas: bundle }), { mode: 0o600 })
  return { artifactPath, personasPath }
}

interface CliRun {
  readonly code: number | null
  readonly summary: Record<string, unknown>
  readonly stderr: string
}

/** Spawn the real `kovo retest` CLI (async, so the in-process loopback target keeps serving). */
async function runRetest(
  t: TestContext,
  origin: string,
  edit: ArtifactEdit = a => ({ ...a }),
): Promise<CliRun> {
  const { artifactPath, personasPath } = fixtureFiles(t, origin, edit)
  const args = [
    ...CLI_NODE_FLAGS,
    'scripts/cli.ts',
    'retest',
    '--artifact',
    artifactPath,
    '--origin',
    origin,
    '--personas',
    personasPath,
    '--local-lab',
    '--json',
  ]
  const res = await spawnAsync(t, process.execPath, args, {
    cwd: REPO_ROOT,
    env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' },
    signal: t.signal,
  })
  const line = res.stdout.trim().split('\n').at(-1) ?? ''
  return {
    code: res.status,
    summary: JSON.parse(line) as Record<string, unknown>,
    stderr: res.stderr,
  }
}

test('vulnerable target: the persisted proof reproduces -> exit 1', async t => {
  const run = await runRetest(t, await notesTarget(t, 'vulnerable'))
  assert.equal(run.code, 1, run.stderr)
  assert.equal(run.summary.status, 'reproduced', JSON.stringify(run.summary))
  assert.equal(run.summary.findingId, 'finding-notes-idor')
  assert.equal(run.summary.oracle, 'tenancy_canary')
  assert.equal(run.summary.reasonCode, 'prove_script_reproduced')
  assert.ok(Number(run.summary.exchangeCount) >= 2, JSON.stringify(run.summary))
})

test('patched clean twin: the kernel refutes the proof over an answering target -> exit 0', async t => {
  const run = await runRetest(t, await notesTarget(t, 'clean'))
  assert.equal(run.code, 0, run.stderr)
  assert.equal(run.summary.status, 'fixed', JSON.stringify(run.summary))
  assert.match(String(run.summary.reasonCode), /^kernel_refuted:/)
  assert.ok(Number(run.summary.exchangeCount) >= 2, JSON.stringify(run.summary))
})

test('unauthenticated target: the refused setup is glue, never a fix -> exit 2', async t => {
  const run = await runRetest(t, await notesTarget(t, 'unauthenticated'))
  assert.equal(run.code, 2, run.stderr)
  assert.equal(run.summary.status, 'inconclusive', JSON.stringify(run.summary))
  assert.equal(run.summary.reasonCode, 'retest_rejected_glue')
})

test('unreachable target: a transport failure fails closed -> exit 2', async t => {
  const run = await runRetest(t, await closedPortOrigin())
  assert.equal(run.code, 2, run.stderr)
  assert.equal(run.summary.status, 'inconclusive', JSON.stringify(run.summary))
  assert.equal(run.summary.exchangeCount, 0, JSON.stringify(run.summary))
  assert.equal(run.summary.reasonCode, 'retest_http_error')
})

test('tampered artifact: a broken script seal is refused before any hop -> exit 2', async t => {
  const origin = await notesTarget(t, 'vulnerable')
  const run = await runRetest(t, origin, artifact => ({
    ...artifact,
    scriptSource: `${artifact.scriptSource};`,
  }))
  assert.equal(run.code, 2, run.stderr)
  assert.deepEqual(run.summary, {
    findingId: 'finding-notes-idor',
    oracle: null,
    status: 'inconclusive',
    reasonCode: 'prove_artifact_script_seal_mismatch',
    exchangeCount: 0,
  })
})

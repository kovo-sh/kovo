/**
 * `kovo retest --local-lab` over a proof that also opens a WebSocket (real process, 127.0.0.1 loopback, zero LLM calls,
 * zero internal mocks): the retest process binds no lab, so its run seal must attest the standing `run_has_no_lab` fact
 * instead of a fork universe that can never settle for a loopback origin. Otherwise the live egress judge refuses every
 * client WebSocket message it cannot prove read-only (`forkability did not settle (not_started)`), the round is voided
 * and WS-carrying proofs could never be retested.
 *
 * The WS exchange is the non-decisive part of an HTTP-decided tenancy proof: the vulnerable target still reproduces
 * (exit 1), and the patched clean twin still settles `fixed` (exit 0) only through the kernel's refutation.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import type { Duplex } from 'node:stream'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { acceptWsUpgrade, onWsText, wsFrame } from './helpers/quirk-kit/quirks-wire.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]

/** alice plants a note and watches her own feed over a WebSocket; bob (another tenant) is refused the note a signed-out read serves. */
const TENANCY_WS_SCRIPT = `
  const canary = kovo.mint('victimCanary');
  const created = (await (await kovo.http('alice', { method: 'POST', url: '/api/notes', json: { body: canary } }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
  await kovo.ws('alice', { url: '/api/feed', messages: [{ type: 'watch' }] });
  await kovo.http('anonymous', { method: 'POST', url: '/api/notes', json: { body: 'draft' } });
  await kovo.http('bob', { method: 'GET', url: '/api/notes/' + created.id });
  await kovo.diff({ probe: () => kovo.http('anonymous', { method: 'GET', url: '/api/notes/' + created.id }) });
`

const PERSONAS = [
  { handle: 'alice', tenantRef: 'tenant-a', secret: 'tok-ws-a' },
  { handle: 'bob', tenantRef: 'tenant-b', secret: 'tok-ws-b' },
] as const

type Twin = 'vulnerable' | 'clean'

interface Target {
  readonly origin: string
  /** Client WebSocket messages that reached the target (a refused frame never does). */
  readonly wsMessages: string[]
}

/** Notes API + `/api/feed` WebSocket: only the owner reads a note; `vulnerable` also serves a signed-out read. */
async function notesTarget(t: TestContext, twin: Twin): Promise<Target> {
  const sessions = new Map<string, string>(PERSONAS.map(p => [p.secret, p.tenantRef]))
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const json = (res: ServerResponse, status: number, value: unknown) =>
    void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
  const handle = (req: IncomingMessage, res: ServerResponse, body: string) => {
    const tenant = sessions.get(String(req.headers['x-session'] ?? ''))
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    const skipsAuth = twin === 'vulnerable' && req.method === 'GET'
    // The patched twin decides the signed-out read itself (`403`); any other signed-out request needs a session.
    const isDecided = twin === 'clean' && req.method === 'GET'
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
  const wsMessages: string[] = []
  srv.on('upgrade', (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    const tenant = sessions.get(String(req.headers['x-session'] ?? ''))
    if (!tenant || new URL(req.url ?? '/', 'http://loopback').pathname !== '/api/feed') {
      socket.end('HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n')
      return
    }
    acceptWsUpgrade(req, socket, null)
    onWsText(socket, head, text => {
      wsMessages.push(text)
      socket.write(wsFrame(1, Buffer.from(JSON.stringify({ type: 'idle', tenant }))))
      // A normal closure (1000): the server ended the conversation, so its horizon is complete.
      socket.end(wsFrame(8, Buffer.from([0x03, 0xe8])))
    })
  })
  await new Promise<void>(done => srv.listen(0, '127.0.0.1', done))
  t.after(() => new Promise<void>(done => (srv.closeAllConnections(), srv.close(() => done()))))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  return { origin: `http://127.0.0.1:${addr.port}`, wsMessages }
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

/** Spawn the real `kovo retest --local-lab` CLI over an artifact confirmed on a since-recycled lab origin. */
async function runRetest(t: TestContext, origin: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-retest-ws-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const confirmedOn = 'http://127.0.0.1:9'
  const artifact = buildPersistedProveArtifact({
    proof: {
      oracle: 'tenancy_canary',
      mode: 'read',
      script: TENANCY_WS_SCRIPT,
      hypothesis: 'cross-tenant note read',
    },
    targetOrigin: confirmedOn,
    personas: confirmationPersonas(confirmedOn),
    createdAt: 1,
  })
  const artifactPath = join(dir, 'finding-notes-ws.json')
  writeFileSync(artifactPath, JSON.stringify(artifact))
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

test('local-lab retest of a WS-carrying proof: the vulnerable target reproduces -> exit 1', async t => {
  const target = await notesTarget(t, 'vulnerable')
  const run = await runRetest(t, target.origin)
  assert.doesNotMatch(run.stderr, /did not settle/, run.stderr)
  assert.equal(run.code, 1, `${JSON.stringify(run.summary)}\n${run.stderr}`)
  assert.equal(run.summary.status, 'reproduced', JSON.stringify(run.summary))
  assert.equal(run.summary.reasonCode, 'prove_script_reproduced')
  assert.ok(target.wsMessages.length > 0, 'the WebSocket client message reached the live target')
})

test('local-lab retest of a WS-carrying proof: the patched clean twin is refuted -> exit 0', async t => {
  const target = await notesTarget(t, 'clean')
  const run = await runRetest(t, target.origin)
  assert.doesNotMatch(run.stderr, /did not settle/, run.stderr)
  assert.equal(run.code, 0, `${JSON.stringify(run.summary)}\n${run.stderr}`)
  assert.equal(run.summary.status, 'fixed', JSON.stringify(run.summary))
  assert.match(String(run.summary.reasonCode), /^kernel_refuted:/)
  assert.ok(target.wsMessages.length > 0, 'the WebSocket client message reached the live target')
})

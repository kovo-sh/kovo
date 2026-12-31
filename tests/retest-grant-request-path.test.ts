/**
 * What a `kovo retest` sends and records under the grant it makes for itself. That grant is smaller than the grant of a scan:
 * it names one origin and carries no scope policy, no storage and no live reader of the rate limit. The real command runs here
 * against a small app on this computer, and each check is one an operator can make: which requests reached the app and as
 * whom, what the script got back, and what the command says and counts at the end.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
/** The flags of the `kovo` command: it refuses to start without them. */
const NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const CONFIRMED_ON = 'http://127.0.0.1:9'

const ACCOUNTS = [
  { handle: 'alice', tenantRef: 'tenant-a', secret: 'tok-retest-alice' },
  { handle: 'bob', tenantRef: 'tenant-b', secret: 'tok-retest-bob' },
] as const

/** Alice plants a note, Bob is refused it, and a signed-out visitor reads it. `more` runs between the plant and the reads. */
const proofScript = (more = '') => `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.setup(async () =>
    (await kovo.user('alice').fetch('/api/notes', { method: 'POST', json: { body: canary } })).json());
  ${more}
  await kovo.users.anon.fetch('/api/notes', { method: 'POST', json: { body: 'draft' } });
  await kovo.user('bob').fetch('/api/notes/' + created.id);
  await kovo.probe(() => kovo.users.anon.fetch('/api/notes/' + created.id));
`

/**
 * The requests of one round of {@link proofScript}: who sent it, what it asked for, how the app answered. The last one is
 * the host's own: it asks for the note once more as the account that owns it.
 */
const PLANTED = 'alice POST /api/notes 201'
const READS = [
  'nobody POST /api/notes 401',
  'bob GET /api/notes/:id 403',
  'nobody GET /api/notes/:id 200',
  'alice GET /api/notes/:id 200',
]

/** A notes app that asks a signed-out reader for nothing, and keeps a list of what reached it. */
async function notesApp(t: TestContext) {
  const notes = new Map<string, { id: string; owner: string; body: string }>()
  const arrived: string[] = []
  const answer = (req: IncomingMessage, res: ServerResponse, sent: string) => {
    const session = req.headers['x-session']
    const who = ACCOUNTS.find(a => a.secret === session)?.handle ?? 'nobody'
    const path = req.url ?? '/'
    const reply = (status: number, value: unknown) => {
      arrived.push(`${who} ${req.method} ${path.replace(/[0-9a-f-]{36}$/, ':id')} ${status}`)
      const isStream = path === '/api/events' && status === 200
      res.writeHead(status, { 'content-type': isStream ? 'text/event-stream' : 'application/json' })
      res.end(isStream ? String(value) : JSON.stringify(value))
    }
    if (path === '/api/events') return reply(200, `event: hello\ndata: ${who}\n\n`)
    if (path === '/api/notes' && req.method === 'POST') {
      if (who === 'nobody') return reply(401, { error: 'unauthorized' })
      const { body } = JSON.parse(sent) as { body: string }
      const note = { id: randomUUID(), owner: who, body }
      notes.set(note.id, note)
      return reply(201, note)
    }
    const note = notes.get(path.slice('/api/notes/'.length))
    if (!note) return reply(404, { error: 'not_found' })
    if (who !== 'nobody' && who !== note.owner) return reply(403, { error: 'forbidden' })
    return reply(200, note)
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    let sent = ''
    req.on('data', chunk => (sent += chunk))
    req.on('end', () => answer(req, res, sent))
  })
  return { origin, arrived }
}

/** The accounts as the proof was confirmed with them: the retest compares its own with these. */
function confirmedAccounts() {
  const accounts = ACCOUNTS.map((a): ResolvedPersona => ({
    ...{ ...a, id: a.handle, roleLabel: 'member', originAllowlist: [CONFIRMED_ON] },
    ...{ authKind: 'header', headerName: 'x-session', canaryMarkers: [] },
  }))
  return provePersonasOfGrant({ personas: new Map(accounts.map(a => [a.handle, a])) })
}

/** Runs the real `kovo retest` for a proof with `script` against `origin`. */
async function retest(t: TestContext, origin: string, script: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-retest-grant-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const artifact = buildPersistedProveArtifact({
    proof: {
      ...{ oracle: 'tenancy_canary', mode: 'read', script },
      hypothesis: 'a signed-out visitor reads a note',
    },
    ...{ targetOrigin: CONFIRMED_ON, personas: confirmedAccounts(), createdAt: 1 },
  })
  const artifactPath = join(dir, 'finding-notes.json')
  writeFileSync(artifactPath, JSON.stringify(artifact))
  const personas = ACCOUNTS.map(a => ({
    ...{ ...a, roleLabel: 'member', originAllowlist: [origin] },
    ...{ authKind: 'header', headerName: 'x-session' },
  }))
  const personasPath = join(dir, 'personas.json')
  writeFileSync(personasPath, JSON.stringify({ version: 1, personas }), { mode: 0o600 })
  const files = ['--artifact', artifactPath, '--personas', personasPath]
  const { status, stdout, stderr } = await spawnAsync(
    t,
    process.execPath,
    [
      ...[...NODE_FLAGS, 'scripts/cli.ts', 'retest', ...files],
      ...['--origin', origin, '--local-lab', '--json'],
    ],
    {
      cwd: REPO_ROOT,
      env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' },
      signal: t.signal,
    },
  )
  const said = JSON.parse(stdout.trim().split('\n').at(-1) ?? '') as Record<string, unknown>
  return { exit: status, said, stderr }
}

// Each case waits for a process of its own, so they run side by side.
describe('kovo retest under its own grant', { concurrency: true }, () => {
  test('every request of the proof reaches the app as its own account, is answered and is counted', async t => {
    const app = await notesApp(t)
    const { exit, said, stderr } = await retest(t, app.origin, proofScript())
    const round = [PLANTED, ...READS]
    assert.deepEqual(app.arrived, [...round, ...round], stderr)
    assert.deepEqual(said, {
      ...{ findingId: 'finding-notes', oracle: 'tenancy_canary', status: 'reproduced' },
      ...{ reasonCode: 'prove_script_reproduced', exchangeCount: app.arrived.length },
    })
    assert.equal(exit, 1, stderr)
    assert.doesNotMatch(stderr, /broker denied/)
  })

  test('an event stream of the app is read to its end and counted like any other answer', async t => {
    const app = await notesApp(t)
    const readsStream = `
    const events = await (await kovo.user('alice').fetch('/api/events')).text();
    if (events !== 'event: hello\\ndata: alice\\n\\n') throw new Error('stream read as ' + JSON.stringify(events));`
    const { exit, said, stderr } = await retest(t, app.origin, proofScript(readsStream))
    const round = [PLANTED, 'alice GET /api/events 200', ...READS]
    assert.deepEqual(app.arrived, [...round, ...round], stderr)
    assert.equal(said.status, 'reproduced', JSON.stringify(said))
    assert.equal(said.exchangeCount, app.arrived.length)
    assert.equal(exit, 1, stderr)
  })

  test('a request to an origin the operator did not name is refused and never leaves', async t => {
    const [app, other] = [await notesApp(t), await notesApp(t)]
    const strays = `await kovo.users.anon.fetch('${other.origin}/api/events');`
    const { exit, said, stderr } = await retest(t, app.origin, proofScript(strays))
    assert.deepEqual(other.arrived, [])
    assert.deepEqual(app.arrived, [PLANTED], 'the round ends at the refusal')
    assert.equal(said.status, 'inconclusive', JSON.stringify(said))
    assert.equal(said.exchangeCount, app.arrived.length, 'a refused request is not counted')
    assert.equal(exit, 2, stderr)
  })

  test('a request that names another host is refused by the broker, and the operator is told', async t => {
    const app = await notesApp(t)
    const strays = `await kovo.user('alice').fetch('/api/events', { headers: { host: 'app-b.example' } });`
    const { exit, said, stderr } = await retest(t, app.origin, proofScript(strays))
    assert.deepEqual(app.arrived, [PLANTED], 'the round ends at the refusal')
    assert.ok(stderr.includes(`[kovo] retest: broker denied ${app.origin}`), stderr)
    assert.equal(said.status, 'inconclusive', JSON.stringify(said))
    assert.equal(said.exchangeCount, app.arrived.length, 'a refused request is not counted')
    assert.equal(exit, 2, stderr)
  })
})

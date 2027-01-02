/**
 * What a `kovo retest` sends and records under the grant it makes for itself. That grant is smaller than the grant of a scan:
 * it names one origin and carries no scope policy, no storage and no live reader of the rate limit. The command runs here
 * against a small app on this computer, and each check is one an operator can make: which requests reached the app and as
 * whom, what the script got back, and what the command says and counts at the end. The first case starts the real `kovo`
 * process; the others call the command in this one, where the apps move the clock ({@link passTime}).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, mock, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runRetestCli } from '../scripts/lib/cli-retest.ts'
import { defaultMaxRpsPerOrigin } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { givePublicAddresses } from './helpers/public-looking-hosts.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { withEnv } from './helpers/with-env.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
/** The flags of the `kovo` command: it refuses to start without them. */
const NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const CONFIRMED_ON = 'http://127.0.0.1:9'
const SHOP = 'shop'
const OTHER = 'other'

const ACCOUNTS = [
  { handle: 'alice', tenantRef: 'tenant-a', secret: 'tok-retest-alice' },
  { handle: 'bob', tenantRef: 'tenant-b', secret: 'tok-retest-bob' },
] as const

/**
 * A retest sends at most ten requests a second to an app, and a search proof sends about ninety. The apps here let the time
 * between two such requests pass on the clocks of this process, so the command finds it has waited long enough.
 */
const BETWEEN_REQUESTS_MS = 1000 / defaultMaxRpsPerOrigin
let passedMs = 0
const passTime = () => void (passedMs += BETWEEN_REQUESTS_MS)
before(() => {
  const [wallNow, monotonicNow] = [Date.now.bind(Date), performance.now.bind(performance)]
  mock.method(Date, 'now', () => wallNow() + passedMs)
  mock.method(performance, 'now', () => monotonicNow() + passedMs)
})
after(() => mock.restoreAll())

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

/**
 * A notes app that lists what reached it in `arrived`. The `broken` one lets a signed-out visitor read every note, the
 * `fixed` one does not. A note comes as JSON or as an uploaded file, and `/api/moved` sends every request on to `movedTo`.
 */
function notesListener(kind: 'broken' | 'fixed', movedTo = CONFIRMED_ON) {
  const notes = new Map<string, { id: string; owner: string; body: string }>()
  const arrived: string[] = []
  const answer = (req: IncomingMessage, res: ServerResponse, sent: string) => {
    const session = req.headers['x-session']
    const who = ACCOUNTS.find(a => a.secret === session)?.handle ?? 'nobody'
    const path = req.url ?? '/'
    const reply = (status: number, value: unknown) => {
      arrived.push(`${who} ${req.method} ${path.replace(/[0-9a-f-]{36}$/, ':id')} ${status}`)
      const isStream = path === '/api/events' && status === 200
      res.writeHead(status, {
        'content-type': isStream ? 'text/event-stream' : 'application/json',
        ...(status === 307 ? { location: `${movedTo}/api/notes/1` } : {}),
      })
      res.end(isStream ? String(value) : JSON.stringify(value))
    }
    if (path === '/api/events') return reply(200, `event: hello\ndata: ${who}\n\n`)
    if (path === '/api/moved') return reply(307, {})
    if (path.startsWith('/api/search?')) {
      const id = new URL(path, CONFIRMED_ON).searchParams.get('id') ?? ''
      const [, left, right] = /(\d+)\s*=\s*(\d+)/.exec(id) ?? []
      if (kind === 'fixed' && id !== '1') return reply(400, { error: 'invalid_id' })
      return reply(200, { rows: left === right ? [{ id: 1, label: 'alpha' }] : [] })
    }
    if (path === '/api/notes' && req.method === 'POST') {
      if (who === 'nobody') return reply(401, { error: 'unauthorized' })
      const isUpload = req.headers['content-type']?.startsWith('multipart/form-data') === true
      const body = isUpload
        ? /\r\n\r\n(.*)\r\n--/s.exec(sent)?.[1]
        : (JSON.parse(sent) as { body: string }).body
      if (body === undefined) return reply(400, { error: 'no_body' })
      const note = { id: randomUUID(), owner: who, body }
      notes.set(note.id, note)
      return reply(201, note)
    }
    const note = notes.get(path.slice('/api/notes/'.length))
    if (!note) return reply(404, { error: 'not_found' })
    const isHole = kind === 'broken' && who === 'nobody'
    if (who !== note.owner && !isHole) return reply(403, { error: 'forbidden' })
    if (req.method === 'DELETE') notes.delete(note.id)
    return reply(200, note)
  }
  const listener = (req: IncomingMessage, res: ServerResponse) => {
    passTime()
    let sent = ''
    req.on('data', chunk => (sent += chunk))
    req.on('end', () => answer(req, res, sent))
  }
  return { listener, arrived }
}

/** The broken notes app at an origin of this computer. */
async function notesApp(t: TestContext) {
  const { listener, arrived } = notesListener('broken')
  const { origin } = await listenDisposable(t, listener)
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

/** The arguments of a `kovo retest` for a proof with `script` against `origin`, with its files in a directory of its own. */
function retestArgs(
  t: TestContext,
  origin: string,
  script: string,
  claim = { oracle: 'tenancy_canary', mode: 'read' },
): string[] {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-retest-grant-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const artifact = buildPersistedProveArtifact({
    proof: {
      ...{ ...claim, script },
      hypothesis: 'a signed-out visitor gets what is not theirs',
    },
    receipt: { round1: { queryEvidence: 'wire_windows' } },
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
  return [
    ...['--artifact', artifactPath, '--personas', personasPath],
    ...['--origin', origin, '--repo', SOURCE_REPO_DIR, '--json'],
  ]
}

const lastLine = (stdout: string) =>
  JSON.parse(stdout.trim().split('\n').at(-1) ?? '') as Record<string, unknown>

/** Runs the real `kovo retest`, in a process of its own. */
async function runCommand(t: TestContext, args: readonly string[]) {
  const { status, stdout, stderr } = await spawnAsync(
    t,
    process.execPath,
    [...NODE_FLAGS, 'scripts/cli.ts', 'retest', ...args],
    { cwd: REPO_ROOT, env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' }, signal: t.signal },
  )
  return { exit: status, said: lastLine(stdout), stderr }
}

/** The command in this process: what it says and the exit code it returns. */
async function callCommand(t: TestContext, args: readonly string[]) {
  const [out, err] = [t.mock.method(console, 'log'), t.mock.method(console, 'error')].map(m => {
    m.mock.mockImplementation(() => undefined)
    return () => m.mock.calls.map(c => c.arguments.join(' ')).join('\n')
  }) as [() => string, () => string]
  const exit = await runRetestCli(args)
  t.mock.restoreAll()
  return { exit, said: lastLine(out()), stderr: err() }
}

/** Calls the command for a proof with `script` against a lab at `origin`. */
async function retest(t: TestContext, origin: string, script: string) {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  return await callCommand(t, [...retestArgs(t, origin, script)])
}

describe('kovo retest under its own grant', () => {
  test('every request of the proof reaches the app as its own account, is answered and is counted', async t => {
    const app = await notesApp(t)
    const args = [...retestArgs(t, app.origin, proofScript())]
    const { exit, said, stderr } = await runCommand(t, args)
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

/** A signed-out visitor reads a note of Alice, who deletes it at the end of the round. */
const DELETES = proofScript(
  "afterEach(() => kovo.user('alice').fetch('/api/notes/' + created.id, { method: 'DELETE' }));",
)

/** A request whose method, in two `halves`, the script does not write out; the script goes on when it fails. */
const sends = (halves: readonly [string, string], path: string, more = '') => `
  await kovo.user('alice').fetch('${path}', { method: ${JSON.stringify(halves)}.join('')${more} }).catch(() => null);`
/** A search whose `id` runs as part of the app's query. All that the proof changes is what is `sent` before it. */
const searchesAfter = (sent: string) => `${sent}
  const pair = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  for (const [role, id] of [['baseline', pair.base], ['trueArm', pair.trueArm], ['falseArm', pair.falseArm]])
    await kovo.control(role, () => kovo.users.anon.fetch('/api/search', { query: { id } }));
`
const SEARCHES = searchesAfter(sends(['DEL', 'ETE'], '/api/notes/1'))
const SEARCH_CLAIM = { oracle: 'query_differential', mode: 'sqli_boolean' }

/** Bob may not read a note that Alice uploaded as a file, and a signed-out visitor does. */
const UPLOADS = `
  const file = value => [{ name: 'body', filename: 'note.txt', contentType: 'text/plain', value }];
  const canary = kovo.mint('victimCanary');
  const created = await kovo.setup(async () =>
    (await kovo.user('alice').fetch('/api/notes', { method: 'POST', multipart: file(canary) })).json());
  await kovo.users.anon.fetch('/api/notes', { method: 'POST', multipart: file('draft') });
  await kovo.user('bob').fetch('/api/notes/' + created.id);
  await kovo.probe(() => kovo.users.anon.fetch('/api/notes/' + created.id));
`

/** `shop` and `other` at names that have to be looked up, as containers of a lab or servers of a team have. */
async function namedApps(t: TestContext, kind: 'broken' | 'fixed') {
  const listen = async (name: string, app: ReturnType<typeof notesListener>) =>
    `http://${name}:${(await listenDisposable(t, app.listener)).port}`
  const other = notesListener(kind)
  const shop = notesListener(kind, await listen(OTHER, other))
  const origin = await listen(SHOP, shop)
  t.after(givePublicAddresses({ [SHOP]: '127.0.0.1', [OTHER]: '127.0.0.1' }))
  return { origin, shop, other }
}

const NEEDS_YES = { status: 'inconclusive', reasonCode: 'retest_needs_yes' }

describe('kovo retest of a proof that deletes or uploads', () => {
  test('at a name that has to be looked up it asks first, and nothing reaches the app', async t => {
    const { origin, shop } = await namedApps(t, 'broken')
    const { exit, said, stderr } = await callCommand(t, retestArgs(t, origin, DELETES))
    assert.equal(exit, 2, stderr)
    assert.deepEqual(said, {
      ...{ findingId: 'finding-notes', oracle: 'tenancy_canary', ...NEEDS_YES, exchangeCount: 0 },
    })
    assert.match(stderr, /http:\/\/shop:\d+ .*: POST, DELETE\. Nothing was sent\. .*--yes/)
    assert.deepEqual(shop.arrived, [])
  })

  test('with --yes a delete is repeated: the broken app is reproduced', async t => {
    const { origin, shop } = await namedApps(t, 'broken')
    const args = [...retestArgs(t, origin, DELETES), '--yes']
    const { exit, said, stderr } = await callCommand(t, args)
    assert.equal(said.status, 'reproduced', `${JSON.stringify(said)} ${stderr}`)
    assert.equal(exit, 1)
    assert.ok(shop.arrived.includes('alice DELETE /api/notes/:id 200'), shop.arrived.join('\n'))
  })

  test('with --yes an upload is repeated: the fixed app is fixed', async t => {
    const { origin, shop } = await namedApps(t, 'fixed')
    const args = [...retestArgs(t, origin, UPLOADS), '--yes']
    const { exit, said, stderr } = await callCommand(t, args)
    assert.equal(said.status, 'fixed', `${JSON.stringify(said)} ${stderr}`)
    assert.equal(exit, 0)
    assert.ok(shop.arrived.includes('alice POST /api/notes 201'), shop.arrived.join('\n'))
  })

  test('with --yes a delete is repeated: the fixed app is fixed', async t => {
    const { origin, shop } = await namedApps(t, 'fixed')
    const { exit, said } = await callCommand(t, [...retestArgs(t, origin, DELETES), '--yes'])
    assert.deepEqual([exit, said.status], [0, 'fixed'], JSON.stringify(said))
    assert.ok(shop.arrived.includes('alice DELETE /api/notes/:id 200'), shop.arrived.join('\n'))
  })

  test('with --yes an upload is repeated: the broken app is reproduced', async t => {
    const { origin } = await namedApps(t, 'broken')
    const { exit, said } = await callCommand(t, [...retestArgs(t, origin, UPLOADS), '--yes'])
    assert.deepEqual([exit, said.status], [1, 'reproduced'], JSON.stringify(said))
  })

  test('a delete that shows only on the way is not sent, and gives no verdict', async t => {
    const { origin, shop } = await namedApps(t, 'broken')
    const args = retestArgs(t, origin, SEARCHES, SEARCH_CLAIM)
    const held = await callCommand(t, args)
    assert.ok(shop.arrived.length > 0, 'the proof ran')
    assert.equal(shop.arrived.join().includes('DELETE'), false, shop.arrived.join('\n'))
    assert.deepEqual({ ...held.said, ...NEEDS_YES }, held.said)
    assert.match(held.stderr, /shop:\d+ .*: DELETE\. They were not sent\. .*--yes/)
    assert.equal(held.exit, 2)
    const allowed = await callCommand(t, [...args, '--yes'])
    assert.equal(allowed.said.status, 'reproduced', 'the proof still works in the app')
  })

  test('nor does it when the app is fixed', async t => {
    const { origin } = await namedApps(t, 'fixed')
    const args = retestArgs(t, origin, SEARCHES, SEARCH_CLAIM)
    const held = await callCommand(t, args)
    assert.deepEqual({ ...held.said, ...NEEDS_YES }, held.said)
    const allowed = await callCommand(t, [...args, '--yes'])
    assert.equal(allowed.said.status, 'fixed', JSON.stringify(allowed.said))
  })

  test('an upload and a PUT that show only on the way are held back like a delete', async t => {
    const { origin, shop } = await namedApps(t, 'broken')
    const file = `, multipart: [{ name: 'body', filename: 'a.txt', contentType: 'text/plain', value: 'a' }]`
    const upload = sends(['PO', 'ST'], '/api/notes', file)
    const put = sends(['PU', 'T'], '/api/notes/1', `, json: { body: 'a' }`)
    const args = retestArgs(t, origin, searchesAfter(upload + put), SEARCH_CLAIM)
    const { exit, said, stderr } = await callCommand(t, args)
    assert.ok(shop.arrived.length > 0, 'the proof ran')
    const others = shop.arrived.filter(line => !line.startsWith('nobody GET /api/search?'))
    assert.deepEqual(others, [], 'only the searches reached the app')
    assert.deepEqual({ ...said, ...NEEDS_YES }, said)
    assert.match(stderr, /: POST with a file upload, PUT\. They were not sent\. .*--yes/)
    assert.equal(exit, 2)
  })

  test('with --yes a redirect to another origin and a destructive request stay refused', async t => {
    const { origin, shop, other } = await namedApps(t, 'broken')
    const strays = `
      const send = (url, init) =>
        kovo.user('alice').fetch(url, init).then(res => res, () => 'refused');
      const moved = await send('/api/moved', { method: 'DELETE' });
      const followed = await send(moved.headers.get('location'), { method: 'DELETE' });
      const drop = await send('/api/notes', { method: 'POST', json: { body: 'x; DROP TABLE notes' } });
      await kovo.user('alice').fetch('/api/told/' + [followed, drop].join('-'));`
    const args = [...retestArgs(t, origin, proofScript(strays)), '--yes']
    const { exit, said } = await callCommand(t, args)
    assert.deepEqual(other.arrived, [])
    const told = [PLANTED, 'alice DELETE /api/moved 307', 'alice GET /api/told/refused-refused 404']
    const round = [...told, ...READS]
    assert.deepEqual(shop.arrived, [...round, ...round])
    assert.deepEqual([exit, said.status], [1, 'reproduced'], JSON.stringify(said))
  })

  test('without --yes an upload is named as one', async t => {
    const { origin, shop } = await namedApps(t, 'broken')
    const { exit, said, stderr } = await callCommand(t, retestArgs(t, origin, UPLOADS))
    assert.deepEqual([exit, said.reasonCode], [2, NEEDS_YES.reasonCode])
    assert.match(stderr, /: POST with a file upload\. Nothing was sent\./)
    assert.deepEqual(shop.arrived, [])
  })

  test('in a lab on this computer it does not ask', async t => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const app = notesListener('broken')
    const { origin } = await listenDisposable(t, app.listener)
    for (const proof of [DELETES, UPLOADS]) {
      const args = [...retestArgs(t, origin, proof)]
      const { exit, said, stderr } = await callCommand(t, args)
      assert.deepEqual([exit, said.status], [1, 'reproduced'], `${JSON.stringify(said)} ${stderr}`)
    }
  })

  test('it does not ask for this computer, however its address is written', async t => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(givePublicAddresses({ 'app.localhost': '127.0.0.1' }))
    const { origin } = await listenDisposable(t, notesListener('broken').listener)
    const { port } = new URL(origin)
    const six = await listenDisposable(t, notesListener('broken').listener, { host: '::1' })
    const names = ['127.1', 'localhost', 'app.localhost'].map(name => `http://${name}:${port}`)
    for (const lab of [...names, `http://[::1]:${six.port}`]) {
      const args = [...retestArgs(t, lab, DELETES)]
      const { exit, said, stderr } = await callCommand(t, args)
      assert.deepEqual([exit, said.status], [1, 'reproduced'], `${lab} ${stderr}`)
    }
  })

  test('it asks for every app that is not on this computer', async t => {
    let connections = 0
    const proxy = await listenDisposable(t, (_req, res) => res.destroy())
    proxy.server.on('connection', () => connections++)
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_EGRESS_PROXY: proxy.origin })
    t.after(givePublicAddresses({}))
    const retestAt = (origin: string) => callCommand(t, [...retestArgs(t, origin, DELETES)])
    // The last one is a container of a lab: Docker looks its name up.
    const elsewhere = ['staging', 'web.shop-1a2b3c4d.localhost']
    for (const host of elsewhere) {
      const { exit, said, stderr } = await retestAt(`http://${host}:3000`)
      assert.equal(connections, 0, `${host}: nothing was sent`)
      assert.deepEqual({ ...said, ...NEEDS_YES, exchangeCount: 0 }, said, host)
      assert.ok(stderr.includes(`http://${host}:3000 that can change or delete data`), stderr)
      assert.match(stderr, /: POST, DELETE\. Nothing was sent\. .*--yes/)
      assert.equal(exit, 2, host)
    }
    // The command takes no such address as a lab, so it ends before it could ask.
    for (const host of [
      ...['[fd00::5]', '[fe80::1]', '10.0.0.5', '172.16.0.5', '192.168.1.20'],
      ...['host.docker.internal', '127.0.0.1.example', 'localhost.example'],
    ]) {
      const { exit, said, stderr } = await retestAt(`http://${host}:3000`)
      assert.equal(connections, 0, `${host}: nothing was sent`)
      assert.deepEqual([exit, said.reasonCode], [2, 'retest_setup_error'], host)
      assert.match(stderr, /Enter an allowed local-lab HTTP\/HTTPS origin/)
    }
  })
})

describe('what kovo retest needs before it sends anything', () => {
  /** The command against an app that counts its requests, with `edit` applied to good arguments. */
  const refusedWith = async (t: TestContext, edit: (args: string[]) => string[]) => {
    const app = await notesApp(t)
    const result = await callCommand(t, edit(retestArgs(t, app.origin, proofScript())))
    assert.deepEqual(app.arrived, [])
    assert.deepEqual([result.exit, result.said.status], [2, 'inconclusive'], result.stderr)
    return { reasonCode: result.said.reasonCode, stderr: result.stderr }
  }
  const withRepo = (repo: string) => (args: string[]) =>
    args.map(arg => (arg === SOURCE_REPO_DIR ? repo : arg))

  test('a retest without --repo is refused', async t => {
    const { reasonCode, stderr } = await refusedWith(t, args =>
      args.filter(arg => arg !== '--repo' && arg !== SOURCE_REPO_DIR),
    )
    assert.equal(reasonCode, 'source_missing')
    assert.match(stderr, /pass --repo <path>/)
  })

  test('source that is missing, empty or unreadable is refused', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-retest-source-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const gone = await refusedWith(t, withRepo(join(dir, 'gone')))
    assert.equal(gone.reasonCode, 'source_unreadable')
    const empty = await refusedWith(t, withRepo(dir))
    assert.equal(empty.reasonCode, 'source_missing')
    // root lists any directory, so the unreadable case needs an ordinary user.
    if (process.getuid?.() === 0) return
    chmodSync(dir, 0o000)
    const closed = await refusedWith(t, withRepo(dir))
    chmodSync(dir, 0o700)
    assert.equal(closed.reasonCode, 'source_unreadable')
  })

  test('a public origin is refused, also with --yes', async t => {
    let connections = 0
    const proxy = await listenDisposable(t, (_req, res) => res.destroy())
    proxy.server.on('connection', () => connections++)
    using _env = withEnv({ KOVO_EGRESS_PROXY: proxy.origin })
    t.after(givePublicAddresses({ 'shop.example': '93.184.215.1' }))
    const args = [...retestArgs(t, 'https://shop.example', DELETES), '--yes']
    const { exit, said, stderr } = await callCommand(t, args)
    assert.deepEqual([exit, said.reasonCode], [2, 'retest_setup_error'])
    assert.match(stderr, /Enter an allowed local-lab HTTP\/HTTPS origin/)
    assert.equal(connections, 0)
  })
})

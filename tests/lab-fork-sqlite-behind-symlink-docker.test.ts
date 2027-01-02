/**
 * A SQLite file the app opens through an absolute symlink, forked by the production attach router on a real engine. The
 * image ships `/app/storage -> /data`, the named volume is at `/data`, and the env names `/app/storage/app.db`; or the
 * link is a file on the volume itself (`/data/current.db -> /data/v1.db`). In a fork the copied volume is at `/data`
 * again, so both links lead where they do live.
 *
 *   - Sound database: the run forks, and the fork serves every row through the same path.
 *   - Clean twin: the same layout, with the last page of the database cut off. No fork may start from it.
 *   - Controls: the same volume named without a link, sound and cut: the check itself runs, and tells the two apart.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { it } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { LAB_COLD_BOOT_DISCOVERY_MAX_MS } from '../src/server/run-safety-budgets.ts'
import {
  listSqliteFiles,
  runEngineArgv,
} from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverAttachLiveDbs } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { FRESH_STATE, hostAttachForks } from './helpers/fork-db-ports.ts'
import { strangerOwned } from './helpers/owner-labels.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const skip =
  process.env.KOVO_REQUIRE_DOCKER_TESTS === '1' ? false : 'KOVO_REQUIRE_DOCKER_TESTS unset'
const BASE = 'node:24-bookworm-slim'
const ROWS = '400'
const exec = promisify(execFile)
const raw = async (...args: string[]): Promise<string> =>
  (await exec('docker', args, { maxBuffer: Infinity })).stdout.trim()

const DOCKERFILE = `FROM ${BASE}
RUN mkdir /app /data && ln -s /data /app/storage && chown 1000:1000 /data
USER 1000:1000
`
/** Fills its database once, then answers how many rows it reads through `DB_FILE`. */
const APP_JS = `
const fs = require('node:fs')
const { DatabaseSync } = require('node:sqlite')
const { DB_FILE: file, LINK_TO: to, CUT } = process.env
if (!fs.existsSync(file)) {
  if (to) fs.symlinkSync(to, file)
  const db = new DatabaseSync(file)
  db.exec('CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); BEGIN')
  for (let i = 0; i < ${ROWS}; i++) db.prepare('INSERT INTO notes (body) VALUES (?)').run('canary-' + i)
  db.exec('COMMIT')
  db.close()
  if (CUT) fs.truncateSync(file, fs.statSync(file).size - 4096)
}
require('node:http').createServer((req, res) => {
  if (req.url !== '/rows') return res.end('ok')
  const db = new DatabaseSync(file, { readOnly: true })
  res.end(String(db.prepare('SELECT count(*) AS n FROM notes').get().n))
  db.close()
}).listen(3000, '0.0.0.0')`

interface Layout {
  readonly file: string
  readonly linkTo?: string
}
const DIRECT: Layout = { file: '/data/app.db' }
const LINKS = {
  'a directory link in the image': { file: '/app/storage/app.db' },
  'a file link on the volume': { file: '/data/current.db', linkTo: '/data/v1.db' },
} satisfies Record<string, Layout>

const ask = async (origin: string, path: string, signal: AbortSignal): Promise<string> =>
  (await fetch(origin + path, { signal })).text()

/** Fork a live app with this layout once: the rows the fork reads, or why the run gets no fork. */
async function forkedRows(t: TestContext, { file, linkTo }: Layout, cut: boolean) {
  // No time limit of its own: the product bounds its waits, and the lane ends a suite that hangs.
  const { signal } = t
  const tag = `sqlink-${randomBytes(4).toString('hex')}`
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  await using cleanup = new AsyncDisposableStack()
  const dir = mkdtempSync(join(base, 'sqlink-'))
  cleanup.defer(() => rmSync(dir, { recursive: true, force: true }))
  const [context, stateDir] = [join(dir, 'image'), join(dir, 'state')]
  for (const path of [context, stateDir]) mkdirSync(path)
  writeFileSync(join(context, 'Dockerfile'), DOCKERFILE)
  await raw('build', '--quiet', '--network', 'none', ...strangerOwned, '--tag', tag, context)
  cleanup.defer(async () => void (await raw('image', 'rm', '--force', tag)))
  await raw('network', 'create', ...strangerOwned, tag)
  cleanup.defer(async () => void (await raw('network', 'rm', tag)))
  await raw('volume', 'create', ...strangerOwned, tag)
  cleanup.defer(async () => void (await raw('volume', 'rm', '--force', tag)))
  cleanup.defer(async () => void (await raw('rm', '--force', tag)))
  await raw(
    ...['run', '--detach', ...strangerOwned, '--name', tag, '--pull=never', '--network', tag],
    ...['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
    ...[
      '--label',
      `com.docker.compose.project=${tag}`,
      '--label',
      'com.docker.compose.service=web',
    ],
    ...['--label', 'com.docker.compose.oneoff=False'],
    ...['--memory', '256m', '--volume', `${tag}:/data`, '--publish', '127.0.0.1::3000'],
    ...['--env', `DB_FILE=${file}`, '--env', `LINK_TO=${linkTo ?? ''}`],
    ...['--env', `CUT=${cut ? '1' : ''}`, tag, 'node', '-e', APP_JS],
  )
  const origin = `http://${await raw('port', tag, '3000/tcp')}`
  while ((await ask(origin, '/', signal).catch(() => '')) !== 'ok') {
    // An app that exited never answers.
    assert.equal(await raw('inspect', '--format', '{{.State.Running}}', tag), 'true', 'it runs')
    await delay(50, undefined, { signal })
  }
  if (!cut)
    assert.equal(await ask(origin, '/rows', signal), ROWS, 'the live app reads its database')

  const { env } = process
  // As in an attached run: the product's own ceiling.
  const healthTimeoutMs = LAB_COLD_BOOT_DISCOVERY_MAX_MS
  const docker: DockerRunner = (argv, on, role) => runEngineArgv(argv, on, role ?? 'lab', env)
  const run: DbPlantExecutor = {
    run: (argv, on) => docker([...argv], on),
    listSqliteFiles: (query, on) => listSqliteFiles(query, on, env),
    readSession: { kind: 'startup_one_shot' },
  }
  const router = hostAttachForks({
    ...{ docker, exec: run, env, healthTimeoutMs, s0: new S0Ledger() },
    relayImage: { kind: 'lab_proxy_default' },
    ...{ fsSentinelFor: () => undefined, watchForkSensors: unwatchedForks },
    discover: (at, on, attested) => discoverAttachLiveDbs(run, at, on, attested),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  })
  cleanup.defer(() => router.disposeAll())
  const port = router.portFor(tag, origin)
  const out = await port.fork(signal, FRESH_STATE)
  if (out.kind === 'forked')
    return { kind: 'forked', rows: await ask(out.fork.origin, '/rows', signal) } as const
  return { kind: 'refused', why: JSON.stringify([out, await port.forkability(signal)]) } as const
}

const FORKED = { kind: 'forked', rows: ROWS }

it('control: a sound database named without a link forks', { skip }, async t => {
  assert.deepEqual(await forkedRows(t, DIRECT, false), FORKED)
})

it(
  'control: a cut database named without a link refuses the fork as damaged',
  { skip },
  async t => {
    const out = await forkedRows(t, DIRECT, true)
    assert.match(out.kind === 'refused' ? out.why : out.kind, /s0_freeze_refused.* is damaged/)
  },
)

for (const [name, layout] of Object.entries(LINKS)) {
  it(`a sound database behind ${name} forks`, { skip }, async t => {
    assert.deepEqual(await forkedRows(t, layout, false), FORKED)
  })

  it(`clean twin: a cut database behind ${name} refuses the fork`, { skip }, async t => {
    const out = await forkedRows(t, layout, true)
    assert.match(out.kind === 'refused' ? out.why : out.kind, /s0_freeze_refused/)
  })
}

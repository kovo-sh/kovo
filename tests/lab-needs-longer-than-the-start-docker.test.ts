/**
 * A service whose health check answers only after the start has run out of time, on a real engine (`bringLabUp` and
 * `diagnoseFailedUp` in `packages/cli/src/lab-up-failure.mjs`), without the Kovo server. The start waits 5 seconds here instead of
 * 300, and the database answers after 15:
 *
 * - Kovo says that the database goes on starting, with the words of the Compose that is installed, and names the finished seed;
 * - its container was not touched, and the same start again brings the lab up;
 * - an app that its restart policy starts again and again is still blamed, also while the database is starting.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It pulls one pinned image.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { containerStops }: any = await cli('lab-boot-diagnostics.mjs')
const { GATE_IMAGE }: any = await cli('lab-egress.mjs')
const { engineTime }: any = await cli('lab-start-logs.mjs')
const { bringLabUp, diagnoseFailedUp }: any = await cli('lab-up-failure.mjs')

type Res = { code: number; stdout: string; stderr: string }
const WAIT_S = 5
const ANSWERS_AFTER_S = 15

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function docker(args: string[], options: { input?: Buffer } = {}): Promise<Res> {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.end(options.input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}

const node = (script: string, more: object = {}) => ({
  image: GATE_IMAGE,
  user: 'node',
  cap_drop: ['ALL'],
  security_opt: ['no-new-privileges:true'],
  read_only: true,
  entrypoint: ['node', '-e', script],
  ...more,
})
const LISTENS = `setTimeout(() => require('net').createServer(s => s.end()).listen(5432), ${ANSWERS_AFTER_S * 1000})`
const ASKS =
  "require('net').connect(5432, '127.0.0.1').on('connect', () => process.exit(0)).on('error', () => process.exit(1))"
const DB = node(LISTENS, {
  healthcheck: { test: ['CMD', 'node', '-e', ASKS], interval: '1s', retries: 120 },
})
const SEED = node("console.log('seeded')")
const WEB = node('setInterval(() => {}, 1000)', {
  depends_on: {
    db: { condition: 'service_healthy' },
    seed: { condition: 'service_completed_successfully' },
  },
})

async function lab(t: TestContext, services: object) {
  const version = await docker(['compose', 'version', '--short'])
  assert.equal(version.code, 0, `this test needs Docker with Compose: ${version.stderr}`)
  t.diagnostic(`Compose ${version.stdout.trim()}`)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-needs-longer-'))
  const project = `kovo-lab-needs-longer-${randomBytes(4).toString('hex')}`
  const file = join(dir, 'lab.compose.yml')
  // Its own subnet: an engine with many networks runs out of the ones it hands out.
  const ipam = { config: [{ subnet: `10.215.${randomBytes(1)[0]}.0/24` }] }
  writeFileSync(file, JSON.stringify({ services, networks: { default: { internal: true, ipam } } }))
  const compose = async (args: string[], options?: { input?: Buffer }) => {
    const at = args.indexOf('--wait-timeout')
    const short =
      at === -1 ? args : args.with(at + 1, String(Math.min(WAIT_S, Number(args[at + 1]))))
    const said = await docker(['compose', '-p', project, '-f', file, ...short], options)
    return { ...said, refused: { kind: 'none', port: null } }
  }
  t.after(async () => {
    const down = await compose(['down', '--volumes', '--remove-orphans', '--timeout', '0'])
    rmSync(dir, { recursive: true, force: true })
    assert.equal(down.code, 0, down.stderr)
  })
  const config = await compose(['config', '--format', 'json'])
  assert.equal(config.code, 0, config.stderr)
  const model = JSON.parse(config.stdout)
  const override = '{"services":{}}'
  const engine = { kovoProject: `${project}-none`, docker, compose }
  const start = async () => {
    const before = await containerStops(engine, project)
    const boot = { project, before, since: await engineTime(engine) }
    const shared = { attempt: 'boot', boot, lab: compose, override, model }
    const started = await bringLabUp(
      { now: Date.now, sleep: delay },
      {
        ...{ ...shared, engine, recreate: false, seeded: new Set() },
        ...{ deadline: Date.now() + WAIT_S * 1000, place: { root: dir, hostRoot: dir } },
      },
    )
    if (started.kind === 'up') return { kind: 'up' as const }
    t.diagnostic(`Compose said: ${started.up.stderr.trim().split('\n').at(-1)}`)
    const { up, saved, waitedMs } = started
    const why = await diagnoseFailedUp({ platform: 'linux', env: {} }, engine, {
      ...{ ...shared, up, saved, waitedMs, home: dir, repo: dir, shown: '.kovo/lab.compose.yml' },
      ...{ secrets: { lab: [], clerk: [], clerkFrom: '' } },
      ...{ signIn: { kind: 'off' }, supabase: { kind: 'off' } },
    })
    t.diagnostic(`Kovo says: ${why.hint}`)
    return { kind: 'failed' as const, why }
  }
  const startedAt = async (service: string) => {
    const said = await docker([
      'inspect',
      '-f',
      '{{.Id}} {{.State.StartedAt}}',
      `${project}-${service}-1`,
    ])
    assert.equal(said.code, 0, said.stderr)
    return said.stdout
  }
  return { start, startedAt }
}

const required = process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1'
const skip = required ? false : 'set KOVO_REQUIRE_DOCKER_TESTS=1 to run it on a real engine'

test(
  'a database that needs longer than the start waits is not blamed on the lab file, and the same start again brings it up',
  { skip },
  async t => {
    const { start, startedAt } = await lab(t, { db: DB, seed: SEED, web: WEB })
    const first = await start()
    assert.ok(first.kind === 'failed')
    assert.equal(first.why.fixBy, 'kovo', first.why.hint)
    assert.match(
      first.why.hint,
      /Kovo waited \d+ s for db, and its health check has not passed yet/,
    )
    assert.match(first.why.hint, /seed finished in this start and runs again with the next boot/)
    assert.equal(first.why.fixes[0].command, 'kovo lab boot --json')
    const db = await startedAt('db')
    // What Kovo's advice rests on: the database went on starting while nobody waited for it.
    await delay(ANSWERS_AFTER_S * 1000)
    assert.equal((await start()).kind, 'up')
    assert.equal(await startedAt('db'), db, 'the same container, never started anew')
  },
)

test('an app that restarts in a loop beside it is still the thing to fix', { skip }, async t => {
  const loop = node('process.exit(3)', { restart: 'always' })
  const { start } = await lab(t, { db: DB, loop })
  const first = await start()
  assert.ok(first.kind === 'failed')
  assert.equal(first.why.fixBy, 'compose_file', first.why.hint)
  assert.match(first.why.hint, /Fix \.kovo\/lab\.compose\.yml using the log tails/)
})

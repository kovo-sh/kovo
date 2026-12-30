/**
 * Why a lab did not start, on a real engine with a real MySQL (`packages/cli/src/lab-start-logs.mjs`), without the Kovo server.
 * The health check of the lab file asks MySQL over its socket, so it passes while the image sets itself up, and the app that
 * waits for it is refused and exits:
 *
 * - Kovo says that the check passes too early, and the check it advises starts the same lab on an empty database;
 * - the log of a second start holds no line of the first, although the container is the same one;
 * - the gate names the container that asked for a blocked host, after that container ended.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It pulls two images.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { containerStops }: any = await cli('lab-boot-diagnostics.mjs')
const { egressOverride, GATE_IMAGE, groupBlockedHosts, runtimeEgressReport, withAskers }: any =
  await cli('lab-egress.mjs')
const { engineTime }: any = await cli('lab-start-logs.mjs')
const { bringLabUp, diagnoseFailedUp, serviceStates }: any = await cli('lab-up-failure.mjs')

type Res = { code: number; stdout: string; stderr: string }
type Options = { input?: Buffer }
interface Blocked {
  readonly host: string
  readonly by?: readonly string[]
}
interface Service {
  readonly name: string
  readonly logTail: readonly string[]
}
type Started =
  | { kind: 'up' }
  | { kind: 'failed'; up: Res; why: { hint: string; fixBy: string; services: Service[] } }

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function docker(args: string[], { input }: Options = {}): Promise<Res> {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.end(input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}

/** Counts its starts in its own files, looks a blocked host up, then exits when the database refuses it. */
const APP = `
const fs = require('node:fs')
const starts = fs.existsSync('/tmp/starts') ? Number(fs.readFileSync('/tmp/starts', 'utf8')) + 1 : 1
fs.writeFileSync('/tmp/starts', String(starts))
console.log('start ' + starts)
require('node:dns').lookup('telemetry.example', () => {
  require('node:net').connect(3306, 'db')
    .on('connect', () => { console.log('connected'); setInterval(() => {}, 1000) })
    .on('error', error => { console.error(error); process.exit(2) })
})`

function lab(t: TestContext, healthcheck: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-early-health-'))
  const project = `kovo-lab-early-health-${randomBytes(4).toString('hex')}`
  const file = join(dir, 'lab.compose.yml')
  const services = {
    db: {
      image: 'mysql:8.4',
      environment: { MYSQL_ROOT_PASSWORD: 'lab', MYSQL_DATABASE: 'app' },
      healthcheck: { test: ['CMD-SHELL', healthcheck], interval: '1s', retries: 90 },
      // A seed the image loads during its own setup, slow enough to meet a health check on any computer.
      configs: [{ source: 'seed', target: '/docker-entrypoint-initdb.d/seed.sql' }],
    },
    web: {
      image: GATE_IMAGE,
      user: 'node',
      cap_drop: ['ALL'],
      entrypoint: ['node', '-e', APP],
      healthcheck: { test: ['CMD', 'true'], interval: '5s' },
      depends_on: { db: { condition: 'service_healthy' } },
    },
  }
  writeFileSync(
    file,
    JSON.stringify({ services, configs: { seed: { content: 'SELECT SLEEP(6);' } } }),
  )
  const compose = async (args: string[], options?: Options) => ({
    ...(await docker(['compose', '-p', project, '-f', file, ...args], options)),
    refused: { kind: 'none', port: null },
  })
  const engine = { kovoProject: `${project}-none`, docker, compose }
  let override = ''
  t.after(async () => {
    const input = Buffer.from(override)
    const down = await compose(['-f', '-', 'down', '--volumes', '--timeout', '0'], { input })
    rmSync(dir, { recursive: true, force: true })
    assert.equal(down.code, 0, down.stderr)
  })
  const start = async (): Promise<Started> => {
    const config = await compose(['config', '--format', 'json'])
    assert.equal(config.code, 0, config.stderr)
    const model = JSON.parse(config.stdout)
    if (override === '') {
      const net = `10.213.${randomBytes(1)[0]}`
      const subnet = {
        subnet: `${net}.0/24`,
        ipRange: `${net}.0/25`,
        gateway: `${net}.1`,
        gate: `${net}.254`,
      }
      override = egressOverride('{"services":{}}', model, [], { default: subnet }, { kind: 'off' })
    }
    const before = await containerStops(engine, project)
    const boot = { project, before, since: await engineTime(engine) }
    const started = await bringLabUp(
      { now: Date.now },
      {
        ...{ attempt: 'boot', engine, boot, lab: compose, override, model, recreate: false },
        ...{
          deadline: Date.now() + 120_000,
          seeded: new Set(),
          place: { root: dir, hostRoot: dir },
        },
      },
    )
    if (started.kind === 'up') return { kind: 'up' }
    const why = await diagnoseFailedUp({ platform: 'linux', env: {} }, engine, {
      ...{ attempt: 'boot', home: dir, repo: dir, shown: '.kovo/lab.compose.yml', model, override },
      ...{
        lab: compose,
        up: started.up,
        saved: started.saved,
        waitedMs: started.waitedMs,
        boot,
        secrets: { lab: [], clerk: [], clerkFrom: '' },
      },
      ...{ signIn: { kind: 'off' }, supabase: { kind: 'off' } },
    })
    return { kind: 'failed', why, up: started.up }
  }
  const blocked = async (): Promise<Blocked[]> => {
    const { attempts, askers } = await runtimeEgressReport(compose, override)
    return withAskers(groupBlockedHosts(attempts, 'failed'), askers, await serviceStates(compose))
  }
  return { start, blocked, compose }
}

const required = process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1'
const skip = required ? false : 'set KOVO_REQUIRE_DOCKER_TESTS=1 to run it on a real engine'

test(
  'a MySQL whose check passes during its own setup is named as the cause, on each start',
  { skip },
  async t => {
    const { start, blocked, compose } = lab(t, 'mysqladmin ping -h localhost -plab')
    const first = await start()
    assert.ok(first.kind === 'failed', JSON.stringify(first))
    t.diagnostic(`docker said: ${first.up.stderr.trim().split('\n').at(-1)}`)
    t.diagnostic(`kovo says: ${first.why.hint}`)
    assert.match(first.why.hint, /^web stopped after db refused its connection \([\d.]+:3306\)/)
    assert.equal(first.why.fixBy, 'compose_file')
    const hosts = await blocked()
    // This computer's own search domains can add names to it.
    assert.deepEqual(hosts.find(({ host }) => host === 'telemetry.example')?.by, ['web'])

    // An empty database again, and the same container of the app.
    assert.equal((await compose(['rm', '--stop', '--force', '--volumes', 'db'])).code, 0)
    const second = await start()
    assert.ok(second.kind === 'failed', JSON.stringify(second))
    const log = second.why.services.find(({ name }) => name === 'web')!.logTail.join('\n')
    t.diagnostic(`log of the second start: ${log.split('\n').slice(0, 2).join(' / ')}`)
    assert.match(log, /start 2/)
    assert.doesNotMatch(log, /start 1/)
  },
)

test('the check that Kovo advises starts the same lab on an empty database', { skip }, async t => {
  const { start } = lab(t, 'mysqladmin ping -h 127.0.0.1 -plab')
  const started = await start()
  assert.equal(started.kind, 'up', JSON.stringify(started))
})

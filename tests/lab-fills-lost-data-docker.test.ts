/**
 * A store that lost its data in a restart is filled again (`oneShotsToRefill`), on a real engine and without the Kovo server. A small
 * store counts what its seed writes, once in the memory of its program, once in a file of its container and once in a volume; then its
 * container is restarted, as Docker does after a computer restart, and the lab is brought back.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It pulls one image.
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
const { egressOverride, GATE_IMAGE }: any = await cli('lab-egress.mjs')
const { forgetfulStores }: any = await cli('lab-oneshot.mjs')
const { engineTime }: any = await cli('lab-start-logs.mjs')
const { bringLabUp }: any = await cli('lab-up-failure.mjs')

type Res = { code: number; stdout: string; stderr: string }
type Options = { input?: Buffer }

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

/** Keeps how often it was written to, in `FILE` when it has one, and writes a scratch file in any case. */
const STORE = `
const fs = require('node:fs')
const file = process.env.FILE
let writes = file && fs.existsSync(file) ? Number(fs.readFileSync(file, 'utf8')) : 0
fs.writeFileSync('/tmp/store.pid', String(process.pid))
require('node:http').createServer((req, res) => {
  if (req.method === 'POST') { writes++; if (file) fs.writeFileSync(file, String(writes)) }
  res.end(String(writes))
}).listen(8080)`
const SEED = `fetch('http://store:8080', { method: 'POST' }).then(r => process.exit(r.ok ? 0 : 1))`
const READ = `fetch('http://127.0.0.1:8080').then(r => r.text()).then(console.log)`

const node = (program: string) => ({
  ...{ image: GATE_IMAGE, init: true, cap_drop: ['ALL'], entrypoint: ['node', '-e', program] },
  security_opt: ['no-new-privileges:true'],
})

async function lab(t: TestContext, store: object, volumes: object = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lost-data-'))
  const project = `kovo-lab-lost-data-${randomBytes(4).toString('hex')}`
  const file = join(dir, 'lab.compose.yml')
  const healthcheck = { test: ['CMD', 'node', '-e', READ], interval: '1s', retries: 30 }
  const services = {
    store: { ...node(STORE), healthcheck, ...store },
    seed: { ...node(SEED), depends_on: { store: { condition: 'service_healthy' } } },
    web: {
      ...node('setInterval(() => {}, 1000)'),
      depends_on: { seed: { condition: 'service_completed_successfully' } },
    },
  }
  writeFileSync(file, JSON.stringify({ services, volumes }))
  const compose = async (args: string[], options?: Options) => ({
    ...(await docker(['compose', '-p', project, '-f', file, ...args], options)),
    refused: { kind: 'none', port: null },
  })
  const engine = { kovoProject: `${project}-none`, docker, compose }
  const config = await compose(['config', '--format', 'json'])
  assert.equal(config.code, 0, config.stderr)
  const own = JSON.parse(config.stdout)
  const net = `10.214.${randomBytes(1)[0]}`
  const subnet = { subnet: `${net}.0/24`, ipRange: `${net}.0/25`, gateway: `${net}.1` }
  const nets = { default: { ...subnet, gate: `${net}.254` } }
  const override: string = egressOverride('{"services":{}}', own, [], nets, { kind: 'off' })
  const input = Buffer.from(override)
  t.after(async () => {
    const down = await compose(['-f', '-', 'down', '--volumes', '--timeout', '0'], { input })
    rmSync(dir, { recursive: true, force: true })
    assert.equal(down.code, 0, down.stderr)
  })
  const full = await compose(['-f', '-', 'config', '--format', 'json'], { input })
  assert.equal(full.code, 0, full.stderr)
  const model = JSON.parse(full.stdout)
  const up = async (attempt: 'boot' | 'restart') => {
    const before = await containerStops(engine, project)
    const boot = { project, before, since: await engineTime(engine) }
    return await bringLabUp(
      { now: Date.now },
      {
        ...{ attempt, engine, boot, lab: compose, override, model, recreate: false },
        ...{
          deadline: Date.now() + 120_000,
          seeded: new Set(),
          place: { root: dir, hostRoot: dir },
        },
      },
    )
  }
  assert.equal((await up('boot')).kind, 'up')
  const writes = async () =>
    (await compose(['exec', '-T', 'store', 'node', '-e', READ])).stdout.trim()
  assert.equal(await writes(), '1', 'the seed filled it')
  const restarted = async () => {
    const res = await compose(['restart', '--timeout', '2', '--no-deps', 'store'])
    assert.equal(res.code, 0, res.stderr)
  }
  const said = () =>
    forgetfulStores(engine, project, own, { supabase: false, readyMade: () => true })
  return { up, writes, restarted, said }
}

const required = process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1'
const skip = required ? false : 'set KOVO_REQUIRE_DOCKER_TESTS=1 to run it on a real engine'

test(
  'data in the program is gone after a restart of its container, and the seed fills it again',
  { skip },
  async t => {
    const { up, writes, restarted, said } = await lab(t, {})
    assert.deepEqual(await said(), [{ service: 'store', keeps: 'memory', refill: 'by_kovo' }])
    assert.deepEqual(await up('restart'), { kind: 'up', refilled: false, doubts: [] })
    await restarted()
    assert.equal(await writes(), '0', 'the restart emptied it')
    assert.deepEqual(await up('restart'), { kind: 'up', refilled: true, doubts: [] })
    assert.equal(await writes(), '1')
    assert.deepEqual(await up('restart'), { kind: 'up', refilled: false, doubts: [] })
    assert.equal(await writes(), '1', 'filled once')
  },
)

test(
  'data in a file of the container is still there, and no seed runs into it',
  { skip },
  async t => {
    const { up, writes, restarted, said } = await lab(t, { environment: { FILE: '/srv/writes' } })
    assert.deepEqual(await said(), [{ service: 'store', keeps: 'unsure', refill: 'by_command' }])
    await restarted()
    const doubts = [{ kind: 'cannot_tell', service: 'store' }]
    assert.deepEqual(await up('restart'), { kind: 'up', refilled: false, doubts })
    assert.equal(await writes(), '1')
  },
)

test('data in a volume is still there, and there is nothing to say', { skip }, async t => {
  const store = { environment: { FILE: '/data/writes' }, volumes: ['data:/data'] }
  const { up, writes, restarted, said } = await lab(t, store, { data: {} })
  assert.deepEqual(await said(), [])
  await restarted()
  assert.deepEqual(await up('restart'), { kind: 'up', refilled: false, doubts: [] })
  assert.equal(await writes(), '1')
})

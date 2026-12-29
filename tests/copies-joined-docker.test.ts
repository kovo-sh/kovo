/**
 * Private copies of a lab the whole way, on a real engine and with the real server image of this tree: `kovo up` with the test
 * switch, a small shop with Postgres that `kovo lab boot` starts, and a proof by the server's own modules inside its running
 * container. Orders at once overspend a wallet of the racy shop, which is confirmed on copies; its repaired twin never is, and
 * neither shop takes an order. Then a `kovo down` in the middle of a freeze, and a gate that is gone with all it knew: no lab
 * stays paused, and nothing of a copy is left.
 *
 * What it does not run is `kovo down` for the labs and the machine: with `engine: 'wsl-kovo'` that stops every lab of this
 * computer's Docker. The part for the stack is the real one. Lab containers drop their capabilities (SANDBOX-RULE).
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`. It builds the server image from the Dockerfile, which takes minutes the first
 * time, so it does not run before a landing. It needs the images node:24-bookworm-slim, postgres:16-alpine and the two that the
 * CLI pins (`node-image.mjs`, `docker-compose.yml`).
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { LAB_COPY_GATE_ENV } from '../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { listenDisposable, spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { startDriver } from './helpers/installed-lab-client.ts'
import type { Server } from './helpers/installed-lab-client.ts'
import { NODE, docker, inspect, named, skip, stateNow } from './helpers/lab-copy-gate-rig.ts'

const REPO = join(import.meta.dirname, '..')
const POSTGRES = 'postgres:16-alpine'
const APP_JS = readFileSync(join(import.meta.dirname, 'helpers/lab-copy-gate-app.cjs'), 'utf8')

const cli = (file: string) => import(`../packages/cli/src/${file}` as string)
const { createContext } = await cli('util.mjs')
const { CLI_VERSION } = await cli('version.mjs')
const { cmdLogs, cmdUp, downStack } = await cli('stack.mjs')
const { compose, resolveStackConfig } = await cli('stack-engine.mjs')
const { stackPaths, writeState } = await cli('stack-files.mjs')
const { labDown, labEngine, labProjectName } = await cli('lab-boot.mjs')
const { cmdLabBoot } = await cli('setup-lab-commands.mjs')
const { runJobTask } = await cli('setup-jobs.mjs')

interface Shop {
  readonly project: string
  readonly origin: string
  readonly app: string
  readonly db: string
}

async function freePort(): Promise<number> {
  const { port, close } = await listenDisposable({ defer: () => {} }, () => {})
  await close()
  return port
}

describe('private copies from `kovo up` to `kovo down`', { skip }, () => {
  const hash = randomBytes(4).toString('hex')
  const tag = `kovojoined${hash}`
  const image = `${tag}:test`
  const [gate, server] = [`${tag}-lab-copy-gate-1`, `${tag}-kovo-1`]
  let root = ''
  let home = ''
  let shops: Readonly<Record<'racy' | 'repaired', Shop>>
  const written: string[] = []
  const said: string[] = []

  /** The CLI's context, with this computer's Docker in place of the one in Kovo's own machine. */
  function context(more: Record<string, string> = {}, of = home) {
    const env = {
      ...{ PATH: process.env.PATH, HOME: root, KOVO_HOME: of, KOVO_IMAGE: image },
      ...{ KOVO_WORKER_IMAGE: NODE, KOVO_COMPOSE_PROJECT: tag, ...more },
    }
    const stdout = (text: string): unknown => written.push(text)
    const stderr = (text: string): unknown => said.push(text)
    const ctx = createContext({ env, homedir: root, cwd: root, stdout, stderr })
    ctx.stackRuntime = {
      engine: 'wsl-kovo',
      dockerArgv: (args: string[]) => ['docker', ...args],
      composeArgv: (args: string[]) => ['docker', 'compose', ...args],
    }
    return ctx
  }
  let port = ''
  const ON = { KOVO_LAB_COPIES: '1' }
  /** The one envelope a `--json` command printed. */
  async function answered(command: () => Promise<number>) {
    written.length = 0
    const code = await command()
    const envelope = JSON.parse(written.join(''))
    assert.equal(code, 0, written.join(''))
    return envelope
  }
  const up = (more: Record<string, string> = {}) =>
    answered(() => cmdUp(context({ KOVO_PORT: port, ...more }), { json: true }))
  const down = () => downStack(context({ KOVO_PORT: port }), { json: true }, async () => {})
  const engine = () => labEngine(context(), home)

  before(async () => {
    // The label a release has: without it the CLI refuses the image.
    const version = `org.opencontainers.image.version=v${CLI_VERSION}`
    const build = ['build', '--label', version, '--tag', image, REPO]
    await promisify(execFile)('docker', build, { maxBuffer: 1 << 28 })
    const cache = join(homedir(), '.cache', 'kovo', 'tmp')
    mkdirSync(cache, { recursive: true })
    root = mkdtempSync(join(cache, 'copies-joined-'))
    home = join(root, 'home')
    port = String(await freePort())
    await up(ON)
    shops = { racy: await boot('racy'), repaired: await boot('repaired') }
  })

  after(async () => {
    const failures: unknown[] = []
    const step = async (what: () => Promise<unknown>): Promise<void> => {
      await what().catch((err: unknown) => failures.push(err))
    }
    if (home !== '' && existsSync(stackPaths(home).compose)) {
      const ctx = context()
      for (const kind of ['racy', 'repaired'])
        await step(() => labDown(engine(), home, labProjectName(folderOf(kind)), 'remove'))
      await step(() => compose(ctx, resolveStackConfig(ctx, home), ['down', '--volumes']))
    }
    await step(() => docker('image', 'rm', '--force', image))
    if (root !== '') rmSync(root, { recursive: true, force: true })
    assert.deepEqual([failures, await named(hash)], [[], []])
  })

  const folderOf = (kind: string): string => join(root, `${kind}${hash}`)

  /** A shop's folder with its lab file, booted as an agent boots it. */
  async function boot(kind: 'racy' | 'repaired'): Promise<Shop> {
    const repo = folderOf(kind)
    mkdirSync(join(repo, '.kovo'), { recursive: true })
    const file = {
      services: {
        web: {
          ...{ image: NODE, user: '1000:1000', cap_drop: ['ALL'], expose: ['3000'] },
          environment: { DB: 'postgres', SHOP: kind },
          command: ['node', '-e', APP_JS.replaceAll('$', '$$$$')],
        },
        db: {
          image: POSTGRES,
          environment: {
            ...{ POSTGRES_USER: 'app', POSTGRES_PASSWORD: 'lab', POSTGRES_DB: 'app' },
            POSTGRES_HOST_AUTH_METHOD: 'trust',
          },
          volumes: ['data:/var/lib/postgresql/data'],
        },
      },
      volumes: { data: {} },
    }
    writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), JSON.stringify(file))
    // The job of a boot runs in this process, which has the context above.
    const spawnJob =
      (ctx: unknown, deps: unknown) =>
      async (jobHome: string, name: string, task: unknown, startedAt: number) => {
        await runJobTask(ctx, jobHome, name, task, deps, startedAt)
        return process.pid
      }
    const flags = { json: true, repo, service: 'web', port: '3000' }
    const start = () =>
      answered(() => cmdLabBoot(context({ KOVO_PORT: port }), flags, { spawnJob }))
    // Other tests use this Docker too: a boot ends when a network of theirs goes between its list and its look at each.
    const { data, message } = await start().catch(err => {
      if (/could not read the engine's networks: .* not found/.test(String(err))) return start()
      throw err
    })
    assert.deepEqual(
      data.warnings.filter(({ code }: { code: string }) => code === 'lab_copies_not_ready'),
      [],
    )
    // The server said by its own rule that a scan may copy this lab.
    assert.equal(data.database.copies, 'scan_decides')
    assert.doesNotMatch(message ?? data.message, /no private copy/)
    const project = labProjectName(repo)
    return { project, origin: data.origin, app: `${project}-web-1`, db: `${project}-db-1` }
  }

  const sql = (shop: Shop, text: string): Promise<string> =>
    docker('exec', shop.db, 'psql', '--username=app', '-tAc', text)

  /** The driver of step 2's test inside the running server, over the server's own modules and settings. */
  async function driver(t: TestContext, origin: string): Promise<Server> {
    const at = '/tmp/driver'
    const links = ['src', 'packages', 'node_modules', 'package.json', 'drizzle', 'scripts']
    const make = `mkdir -p ${at} && cd ${at} && for f in ${links.join(' ')}; do ln -sfn /app/$f $f; done && tar -x`
    const copy = `tar -C '${REPO}' -c tests/helpers | docker exec -i ${server} sh -c '${make}'`
    await promisify(execFile)('sh', ['-c', copy])
    const program = `${at}/tests/helpers/installed-lab-driver.ts`
    return startDriver(t, [
      'exec',
      '--interactive',
      '--workdir',
      at,
      server,
      'node',
      program,
      origin,
    ])
  }

  const pausedNow = async (): Promise<string[]> => {
    const listed = await docker('ps', '--filter', 'status=paused', '--format', '{{.Names}}')
    return listed.split('\n').filter(name => name.includes(hash))
  }

  /** Runs `body` while the gate waits for a locked table of the shop's database, with the rest of the lab paused. */
  async function inFreeze(shop: Shop, body: () => Promise<void>): Promise<void> {
    const args = ['exec', '-i', shop.db, 'psql', '-U', 'app', '-d', 'app']
    const { child: psql, killGroup } = spawnDisposable({ defer: () => {} }, 'docker', args)
    assert.ok(psql.stdin !== null && psql.stdout !== null)
    try {
      psql.stdin.write("BEGIN; LOCK TABLE account IN ACCESS EXCLUSIVE MODE; SELECT 'locked';\n")
      for await (const chunk of psql.stdout) if (String(chunk).includes('locked')) break
      const js = `fetch(process.env.${LAB_COPY_GATE_ENV}, { method: 'POST', body: process.argv[1] })
        .then(r => r.text()).then(t => process.stdout.write(t))`
      const asked = JSON.stringify({ kind: 'freeze', lab: shop.project })
      let over = ''
      const freezing = docker('exec', server, 'node', '-e', js, asked).then(
        answer => (over = answer),
        err => (over = String(err)),
      )
      const app = await inspect(shop.app, '{{.Id}}')
      while ((await stateNow(app)) !== 'paused') {
        assert.equal(over, '', 'the freeze ended before the lab stood still')
        await delay(20)
      }
      await body()
      await freezing
    } finally {
      psql.stdin.end()
      await killGroup()
    }
  }

  test('orders at once are confirmed on copies inside the running server, and never for the repaired twin', async t => {
    for (const kind of ['racy', 'repaired'] as const) {
      const shop = shops[kind]
      const kovo = await driver(t, shop.origin)
      const { scope, kind: found, refusals } = await kovo.ready()
      assert.deepEqual([scope, found, refusals], ['installed_lab', 'forkable', []])
      const from = performance.now()
      const out = await kovo.prove()
      t.diagnostic(
        `${kind}: ${out.copies.length} copies, ${Math.round(performance.now() - from)} ms`,
      )
      assert.equal(out.confirmed, kind === 'racy', out.detail)
      if (kind === 'repaired') assert.equal(out.reason, 'burst_conserved', out.detail)
      assert.ok(out.copies.length >= 2)
      assert.deepEqual(out.refusals, [])
      assert.equal(await sql(shop, 'SELECT count(*) FROM wallet'), '0', 'the lab took no order')
      assert.deepEqual(await kovo.end(), [])
      for (const copy of out.copies) assert.deepEqual(await named(copy), [])
    }
  })

  test('`kovo logs` leaves the log of the gate out, unless it is asked for', async () => {
    await docker('exec', gate, 'true')
    const logs = async (flags: object): Promise<string> => {
      const { data } = await answered(() => cmdLogs(context(), { json: true, ...flags }, emitTo()))
      return data.lines.join('\n')
    }
    const emitTo = () => (status: string, message: string, data: object) => {
      written.push(JSON.stringify({ status, data: { message, ...data } }))
      return 0
    }
    const all = await logs({})
    assert.match(all, /^kovo-1 /m)
    assert.doesNotMatch(all, /kovoCopyGate/)
    assert.match(await logs({ service: 'lab-copy-gate' }), /kovoCopyGate/)
  })

  test('another Kovo home with the same project name leaves the gate and its volumes alone', async () => {
    const other = join(root, 'other')
    mkdirSync(join(other, 'docker'), { recursive: true })
    const [mine, theirs] = [stackPaths(home), stackPaths(other)]
    for (const file of ['compose', 'pin', 'copies', 'seccomp'] as const)
      copyFileSync(mine[file], theirs[file])
    writeState(other, { project: tag, kovoImage: image })
    const id = await inspect(gate, '{{.Id}}')
    const ctx = context({ KOVO_PORT: port }, other)
    for (const words of [['stop'], ['down', '--volumes']])
      assert.equal((await compose(ctx, resolveStackConfig(ctx, other), words)).code, 0)
    assert.match(said.join(''), /left the private copies of labs in this Docker alone/)
    assert.equal(await inspect(gate, '{{.Id}} {{.State.Status}}'), `${id} running`)
    assert.equal(await inspect(server, '{{.State.Status}}'), 'running')
    assert.match(
      await docker('exec', gate, 'cat', '/given/labs.json'),
      new RegExp(shops.racy.project),
    )
  })

  test('`kovo down` in the middle of a freeze leaves no container paused', async () => {
    await inFreeze(shops.racy, async () => {
      await down()
      assert.deepEqual(await pausedNow(), [])
    })
    assert.equal(await inspect(shops.racy.app, '{{.State.Status}}'), 'running')
    assert.equal(existsSync(stackPaths(home).copies), false)
    assert.deepEqual(
      (await docker('volume', 'ls', '-q')).match(new RegExp(`${tag}_lab_copies`)),
      null,
    )
  })

  test('a start without the switch lets a lab go on whose gate is gone with its journal, and removes the pieces', async () => {
    await up(ON)
    // The lab ran on while Kovo was down, so its record has to be written again, as a boot does it.
    const { recordLab } = await cli('lab-copy-gate.mjs')
    const { project, origin, app, db } = shops.racy
    const recorded = await recordLab(engine(), home, { project, service: 'web', origin })
    assert.deepEqual(recorded, { kind: 'done' })
    const id = randomBytes(16).toString('hex')
    const label = `sh.kovo.lab-copy=${project}`
    await inFreeze(shops.racy, async () => {
      // Pieces as the gate makes them, and one thing that only has the name.
      await docker('volume', 'create', '--label', label, `kovo-copy-${id}-data0`)
      await docker('network', 'create', '--internal', '--label', label, `kovo-copy-${id}-net`)
      const holds = ['--network', `kovo-copy-${id}-net`, '--volume', `kovo-copy-${id}-data0:/kept`]
      const idle = ['node', '-e', 'setInterval(() => {}, 1e9)']
      const run = ['run', '--detach', '--pull=never', '--cap-drop', 'ALL', '--user', 'node']
      await docker(
        ...run,
        '--label',
        label,
        ...holds,
        '--name',
        `kovo-copy-${id}-app`,
        NODE,
        ...idle,
      )
      await docker(
        'commit',
        '--change',
        `LABEL ${label}`,
        `kovo-copy-${id}-app`,
        `kovo-copy-${id}-app`,
      )
      await docker('volume', 'create', `kovo-copy-${id}-${hash}`)
      await docker('rm', '--force', gate)
      await docker('volume', 'rm', `${tag}_lab_copies_record`, `${tag}_lab_copies_state`)
      rmSync(stackPaths(home).copies)
      assert.notDeepEqual(await pausedNow(), [])
      await up()
      assert.deepEqual(await pausedNow(), [])
    })
    assert.deepEqual(await named(id), [`kovo-copy-${id}-${hash}`])
    await docker('volume', 'rm', `kovo-copy-${id}-${hash}`)
    assert.equal(await inspect(db, '{{.State.Status}}'), 'running')
    assert.equal(await inspect(app, '{{.State.Status}}'), 'running')
    const services = await docker(
      'ps',
      '-a',
      '--filter',
      `label=com.docker.compose.project=${tag}`,
      '--format',
      '{{.Names}}',
    )
    assert.deepEqual(services.split('\n').sort(), [`${tag}-docker-proxy-1`, server])
    assert.deepEqual(await named(`${tag}_lab_copies`), [])
    assert.doesNotMatch(
      await inspect(server, '{{json .Config.Env}}'),
      new RegExp(LAB_COPY_GATE_ENV),
    )
  })
})

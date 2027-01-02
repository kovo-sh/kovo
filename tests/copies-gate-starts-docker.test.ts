/**
 * The lab copy gate as `kovo` starts it, on a real engine: the stack's own compose files with `KOVO_LAB_COPIES=1`, a lab with
 * Postgres that the CLI writes down, a copy made and removed from inside the server's container, a gate that dies while the
 * lab stands still, and nothing of the gate left after `down`. The fakes of the same: `copies-gate-starts.test.mjs`.
 *
 * The server image is Node with this tree's `src`, where the real one has it: the server here only answers its health check
 * and lends its container for requests. The program that clears up (`recover.ts`) and the one that writes the record run in
 * that image, as they do in an installation. Lab containers drop their capabilities and sit on an internal network
 * (SANDBOX-RULE).
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails. It needs the images
 * node:24-bookworm-slim, postgres:16-alpine and the two that the CLI pins (`node-image.mjs`, `docker-compose.yml`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import {
  cpSync,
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
import { setTimeout as delay } from 'node:timers/promises'
import type { LabCopyAnswer } from '../src/domain/lab-copies.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import {
  NODE,
  SOCKET,
  docker,
  expectKind,
  inspect,
  named,
  pathWithWsl,
  skip,
  stateNow,
  whileNoCheckpoint,
} from './helpers/lab-copy-gate-rig.ts'
import { readAnswer } from './helpers/lab-copy-lines.ts'

const REPO = join(import.meta.dirname, '..')
const POSTGRES = 'postgres:16-alpine'
const APP_JS = readFileSync(join(import.meta.dirname, 'helpers/lab-copy-gate-app.cjs'), 'utf8')
const HEALTH = `require('node:http').createServer((q, s) => s.end('ok')).listen(8000)`

interface Result {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
}
type Run = (args: string[], options?: object) => Promise<Result>
interface LabEngine {
  readonly docker: Run
  readonly compose: Run
}
type Step = { readonly kind: string; readonly reason?: string }
interface Lab {
  readonly project: string
  readonly service: string
  readonly origin: string
}

const cli = (file: string) => import(`../packages/cli/src/${file}` as string)
const { createContext } = await cli('util.mjs')
const { compose, resolveStackConfig } = await cli('stack-engine.mjs')
const { materializeStack, renderPinFile, stackPaths, writeAtomic, writeState } =
  await cli('stack-files.mjs')
const { labEngine, labDown } = await cli('lab-boot.mjs')
const { inspectGate, recordLab, takeLabOut } = (await cli('lab-copy-gate.mjs')) as {
  inspectGate(home: string, docker: Run, project: string): Promise<Step | null>
  recordLab(engine: LabEngine, home: string, lab: Lab): Promise<Step>
  takeLabOut(engine: LabEngine, home: string, project: string): Promise<Step>
}

async function freePort(): Promise<number> {
  const { port, close } = await listenDisposable({ defer: () => {} }, () => {})
  await close()
  return port
}

const ask = async (server: string, request: unknown): Promise<LabCopyAnswer> => {
  const js = `fetch(process.env.KOVO_LAB_COPY_GATE_URL, { method: 'POST', body: process.argv[1] })
    .then(r => r.text()).then(t => process.stdout.write(t))`
  return readAnswer(await docker('exec', server, 'node', '-e', js, JSON.stringify(request))).answer
}

describe('the lab copy gate as kovo starts it', { skip }, () => {
  const tag = `kovostart${randomBytes(4).toString('hex')}`
  const image = `${tag}:test`
  const lab: Lab = { project: `kovo-lab-${tag}`, service: 'web', origin: 'http://web:3000' }
  const [gate, server] = [`${tag}-lab-copy-gate-1`, `${tag}-kovo-1`]
  const [app, db] = [`${lab.project}-web-1`, `${lab.project}-db-1`]
  let root = ''
  let home = ''
  let engine: LabEngine
  let stack: (...command: string[]) => Promise<void>

  before(async () => {
    const cache = join(homedir(), '.cache', 'kovo', 'tmp')
    mkdirSync(cache, { recursive: true })
    root = mkdtempSync(join(cache, 'copies-start-'))
    home = join(root, 'home')
    const context = join(root, 'image')
    mkdirSync(context)
    cpSync(join(REPO, 'src'), join(context, 'src'), { recursive: true })
    const file = [
      ...[`FROM ${NODE}`, 'COPY src /app/src', 'RUN chmod -R a+rX /app', 'USER 10001:10001'],
      `CMD ${JSON.stringify(['node', '-e', HEALTH])}`,
    ]
    writeFileSync(join(context, 'Dockerfile'), file.join('\n'))
    await docker('build', '--quiet', '--tag', image, context)
    const env = {
      ...{ PATH: pathWithWsl(root), HOME: root, KOVO_LAB_COPIES: '1', KOVO_IMAGE: image },
      ...{ KOVO_COMPOSE_PROJECT: tag, KOVO_PORT: String(await freePort()) },
    }
    const ctx = createContext({ env, homedir: root, cwd: root, stderr: () => {} })
    // This computer's Docker in place of the one in Kovo's own machine: a Mac's, since Kovo gives a WSL distro its files by `wsl`.
    ctx.stackRuntime = {
      engine: 'Kovo Colima profile',
      dockerArgv: (args: string[]) => ['docker', ...args],
      composeArgv: (args: string[]) => ['docker', 'compose', ...args],
    }
    assert.equal(SOCKET, '/var/run/docker.sock')
    const config = resolveStackConfig(ctx, home)
    materializeStack(home)
    writeAtomic(stackPaths(home).pin, renderPinFile(config))
    writeState(home, { project: tag, kovoImage: image })
    engine = labEngine(ctx, home, config)
    stack = async (...command) => {
      const { code, stderr } = (await compose(ctx, config, command)) as Result
      assert.equal(code, 0, stderr)
      // Compose would say so here, had Kovo made a volume that it does not take for its own.
      assert.doesNotMatch(stderr, /already exists/)
    }
    await stack('up', '-d', '--no-build')
    await startLab()
  })

  after(async () => {
    const failures: unknown[] = []
    const step = async (what: () => Promise<unknown>): Promise<void> => {
      await what().catch((err: unknown) => failures.push(err))
    }
    if (engine !== undefined) {
      await step(() => stack('down', '--volumes'))
      await step(() => labDown(engine, home, lab.project, 'keep'))
    }
    await step(() => docker('image', 'rm', '--force', image))
    rmSync(root, { recursive: true, force: true })
    assert.deepEqual([failures, await named(tag)], [[], []])
  })

  async function startLab(): Promise<void> {
    const hard = { security_opt: ['no-new-privileges:true'], networks: ['default'] }
    const idle = {
      ...{ ...hard, image: NODE, cap_drop: ['ALL'] },
      command: ['node', '-e', 'setInterval(() => {}, 1e9)'],
    }
    const services = {
      web: {
        ...{ ...hard, image: NODE, cap_drop: ['ALL'], user: '1000:1000' },
        ...{
          environment: { DB: 'postgres' },
          command: ['node', '-e', APP_JS.replaceAll('$', '$$$$')],
        },
      },
      db: {
        ...{ ...hard, image: POSTGRES, volumes: ['data:/var/lib/postgresql/data'] },
        environment: {
          ...{ POSTGRES_USER: 'app', POSTGRES_PASSWORD: 'lab', POSTGRES_DB: 'app' },
          POSTGRES_HOST_AUTH_METHOD: 'trust',
        },
      },
      ...{ 'kovo-egress': idle, 'kovo-ext': idle },
    }
    const file = { services, networks: { default: { internal: true } }, volumes: { data: {} } }
    const input = Buffer.from(JSON.stringify(file))
    const up = ['-p', lab.project, '-f', '-', 'up', '-d', '--pull', 'never']
    const { code, stderr } = await engine.compose(up, { input })
    assert.equal(code, 0, stderr)
    while (!(await docker('logs', app)).includes('seeded')) {
      assert.equal(await stateNow(await idOf(app)), 'running')
      await delay(100)
    }
    assert.deepEqual(await recordLab(engine, home, lab), { kind: 'done' })
  }

  const idOf = (name: string): Promise<string> => inspect(name, '{{.ID}}')
  const copiesNow = (): Promise<string[]> =>
    docker('exec', gate, 'cat', '/state/journal.json').then(text =>
      (JSON.parse(text).made as { name: string }[]).map(({ name }) => name),
    )

  /** Settles once the lab's app is in the state `wanted`; it ends when `over` says that this can no longer come. */
  async function appIs(wanted: string, over: () => boolean = () => false): Promise<void> {
    const id = await idOf(app)
    for (;;) {
      const late = over()
      const now = await stateNow(id)
      if (now === wanted) return
      assert.ok(!late && ['running', 'paused'].includes(now), `the app is ${now}, never ${wanted}`)
      await delay(20)
    }
  }

  /** The database cannot finish its checkpoint, so the lab stands still for as long as `body` runs. */
  const whileStill = (body: () => Promise<void>): Promise<void> =>
    whileNoCheckpoint(db, async () => {
      let over = false
      const freezing = ask(server, { kind: 'freeze', lab: lab.project }).catch(() => null)
      void freezing.then(() => (over = true))
      await appIs('paused', () => over)
      await body()
      await freezing
    })

  const copied = async (): Promise<Extract<LabCopyAnswer, { kind: 'copied' }>> => {
    const { frozen } = expectKind(await ask(server, { kind: 'freeze', lab: lab.project }), 'frozen')
    return expectKind(await ask(server, { kind: 'copy', frozen }), 'copied')
  }

  test('a copy of a lab with Postgres is made, answers the server and goes; the gate is closed off', async () => {
    assert.deepEqual(await inspectGate(home, engine.docker, tag), { kind: 'ok' })
    const { copy, reach } = await copied()
    const js = `fetch(process.argv[1]).then(r => r.text()).then(t => process.stdout.write(t))`
    const url = `http://${reach.host}:${reach.port}/`
    const answer = await docker('exec', server, 'node', '-e', js, url)
    assert.deepEqual(JSON.parse(answer), { uid: 1000, balance: '100' })
    expectKind(await ask(server, { kind: 'read', copy }), 'rows')

    // Neither the internet, this computer, the lab, docker-proxy nor the copy: the gate reaches the server alone.
    const net = `kovo-copy-${copy}-egress`
    const addressOf = async (name: string): Promise<string> =>
      (await inspect(name, '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}')).split(
        ' ',
      )[0]!
    const [lan, egress, proxy] = await Promise.all(
      [app, net, `${tag}-docker-proxy-1`].map(addressOf),
    )
    const reaches = `const net = require('node:net')
      Promise.all(process.argv.slice(1).map(to => new Promise(done => {
        const [host, port] = to.split('|')
        const socket = net.connect({ host, port }, () => done(to)).on('error', () => done(null))
        socket.setTimeout(3000, () => done(null))
      }))).then(all => { console.log(JSON.stringify(all.filter(Boolean))); process.exit() })`
    const places = [
      ...['kovo|8000', '1.1.1.1|443', 'example.com|80', `${lan}|3000`, `${egress}|20000`],
      ...[`${proxy}|2375`, 'docker-proxy|2375', '172.17.0.1|22'],
    ]
    const reached = JSON.parse(await docker('exec', gate, 'node', '-e', reaches, ...places))
    assert.deepEqual(reached, ['kovo|8000'])
    // The gate cannot change what it is given, and the server cannot even see it.
    const touch = (name: string): Promise<string> =>
      docker('exec', name, 'touch', '/given/labs.json')
    await assert.rejects(touch(gate), /Read-only file system/)
    await assert.rejects(touch(server), /No such file/)

    expectKind(await ask(server, { kind: 'remove', what: { kind: 'copy', copy } }), 'removed')
    assert.deepEqual(await named(copy), [])
  })

  test('labs written down at the same time are all in the record', async () => {
    const labs = ['a', 'b', 'c', 'd'].map(name => `kovo-lab-${tag}-${name}`)
    const id = await idOf(app)
    // Not real labs: the listing answers with this lab's app for each.
    const listing = {
      ...engine,
      docker: ((args, options) =>
        args[0] === 'ps' && args[1] === '--no-trunc'
          ? Promise.resolve({ code: 0, stdout: `${id} web\n`, stderr: '' })
          : engine.docker(args, options)) as Run,
    }
    const steps = labs.map(project => recordLab(listing, home, { ...lab, project }))
    assert.deepEqual(
      await Promise.all(steps),
      labs.map(() => ({ kind: 'done' })),
    )
    const recorded = async (): Promise<string[]> => {
      const text = await docker('exec', gate, 'cat', '/given/labs.json')
      return (JSON.parse(text).labs as { lab: string }[]).map(one => one.lab).sort()
    }
    assert.deepEqual(await recorded(), [lab.project, ...labs].sort())
    await Promise.all(labs.map(project => takeLabOut(engine, home, project)))
    assert.deepEqual(await recorded(), [lab.project])
  })

  test('a gate that dies while the lab stands still starts again, and the lab goes on', async () => {
    const kill = `for (const pid of require('node:fs').readdirSync('/proc').filter(Number)) {
      const args = require('node:fs').readFileSync('/proc/' + pid + '/cmdline', 'utf8').split('\\0')
      if (args[0].endsWith('node') && args.some(arg => arg.endsWith('/main.ts'))) process.kill(Number(pid), 'SIGKILL')
    }`
    await whileStill(async () => {
      await docker('exec', gate, 'node', '-e', kill)
      await appIs('running')
    })
    // It takes requests once it has removed what the dead one made.
    while ((await docker('logs', gate)).split('"listening"').length < 3) {
      assert.equal(await inspect(gate, '{{.RestartCount}}'), '1')
      await delay(100)
    }
    // It ended with 137, as one without memory does, but the kernel counted no lack of it: nobody guesses.
    expectKind(await ask(server, { kind: 'lost', lab: lab.project }), 'not_known')
    assert.deepEqual(await copiesNow(), [])
  })

  test('`lab down` takes the copies of the lab along', async () => {
    const { copy } = await copied()
    assert.deepEqual(await takeLabOut(engine, home, lab.project), { kind: 'done' })
    assert.deepEqual([await named(copy), await copiesNow()], [[], []])
    expectKind(await ask(server, { kind: 'freeze', lab: lab.project }), 'lab_not_recorded')
    assert.deepEqual(await recordLab(engine, home, lab), { kind: 'done' })
  })

  test('a gate that gives no answer is stopped, and starts again without the lab', async () => {
    const { copy } = await copied()
    const started = () => inspect(gate, '{{.State.StartedAt}}')
    const before = await started()
    await docker('pause', gate)
    assert.deepEqual(await takeLabOut(engine, home, lab.project), { kind: 'done' })
    assert.equal(await stateNow(await idOf(gate)), 'running')
    assert.notEqual(await started(), before)
    assert.deepEqual(await named(copy), [])
    assert.equal(await stateNow(await idOf(app)), 'running')
    assert.deepEqual(JSON.parse(await docker('exec', gate, 'cat', '/given/labs.json')).labs, [])
    assert.deepEqual(await recordLab(engine, home, lab), { kind: 'done' })
    // It takes requests once it has listened again.
    while ((await docker('logs', gate)).split('"listening"').length < 4) await delay(100)
  })

  test('`kovo down` lets a lab go on, removes a copy that still runs, and leaves nothing of the gate', async () => {
    const { copy } = await copied()
    await whileStill(async () => {
      await stack('down')
      await appIs('running')
    })
    assert.deepEqual(await named(copy), [])
    // What `down` always kept.
    const left = (await named(tag)).filter(name => !name.startsWith(lab.project))
    assert.deepEqual(left.sort(), [`${tag}_kovo_data`, `${tag}_kovo_scratch`, tag].sort())
    assert.equal(existsSync(stackPaths(home).copies), false)
  })
})

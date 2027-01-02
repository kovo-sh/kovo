/**
 * The lab copy gate (`src/server/runtime/lab-copy-gate/`) on a real engine, set up as an installation would: the gate is a
 * container of its own with the engine's socket, the server is a container that shares one network with the gate and one
 * with the copies, and a lab is an app, its database and Kovo's own two containers on a closed network. Lab containers
 * drop every capability their image can start without, take no new privileges, and sit on an `--internal` bridge
 * (SANDBOX-RULE).
 *
 * Every wait here ends when what it waits for can no longer come, and says so. The first container of a run is its reaper
 * (`lab-copy-gate-reaper.ts`): it takes everything else away, also when the run is killed or its setup fails half way.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import type { Writable } from 'node:stream'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import type { LabCopyAnswer } from '../../src/domain/lab-copies.ts'
import { makeClosedNetwork } from '../../src/server/runtime/lab-copy-gate/closed-network.ts'
import { LAB_COPY_GATE_MEMORY_BYTES } from '../../src/server/core/budgets/run-safety-budgets-lab.ts'
import { spawnDisposable } from '../../src/server/runtime/disposable-handles.ts'
import { Engine } from '../../src/server/runtime/lab-copy-gate/engine.ts'
import { LabCopyGate } from '../../src/server/runtime/lab-copy-gate/gate.ts'
import { asList, asRecord } from '../../src/server/runtime/lab-copy-gate/refusal.ts'
import { linkFakeTool } from './fake-tool.ts'
import { done } from './lab-copy-ends.ts'
import { collected, readAnswer } from './lab-copy-lines.ts'
import type { ReadDatabase } from './lab-copy-lines.ts'
import { strangerOwned, strangerOwner } from './owner-labels.ts'

/**
 * A `PATH` with a `wsl` that runs its command on this computer, for the tests that put this computer's Docker in place of the
 * one in Kovo's WSL distro: `kovo` hands that distro its files through `wsl`.
 */
export function pathWithWsl(folder: string): string {
  const programs = join(folder, 'programs')
  mkdirSync(programs)
  linkFakeTool(join(programs, 'wsl'), 'wsl.sh')
  return `${programs}:${process.env.PATH ?? ''}`
}

/** False where a missing daemon or image must fail; else why the suite is left out. */
export const skip =
  process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
    ? false
    : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'

export const NODE = 'node:24-bookworm-slim'
export const SOCKET = process.env.KOVO_DOCKER_SOCK ?? '/var/run/docker.sock'
const REPO = join(import.meta.dirname, '../..')
export const EGRESS_PROGRAM = join(REPO, 'packages/cli/assets/lab-egress/gate.mjs')
const APP_JS = readFileSync(join(import.meta.dirname, 'lab-copy-gate-app.cjs'), 'utf8')

const HARD = ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--pull=never']
const IDLE = [NODE, 'node', '-e', 'setInterval(() => {}, 1e9)']

const execFileAsync = promisify(execFile)
export const docker = async (...args: string[]): Promise<string> =>
  (await execFileAsync('docker', args, { maxBuffer: 1 << 28 })).stdout.trim()
export const inspect = (id: string, format: string): Promise<string> =>
  docker('inspect', '--format', format, id)
/** Both streams of a container's log. */
async function logs(name: string): Promise<string> {
  const { stdout, stderr } = await execFileAsync('docker', ['logs', name], { maxBuffer: 1 << 28 })
  return stdout + stderr
}

const engine = new Engine(SOCKET)
/** The results of steps that run side by side, once every one of them settled: none may make something after the clean-up. */
async function settled<T>(steps: readonly Promise<T>[]): Promise<T[]> {
  await Promise.allSettled(steps)
  return Promise.all(steps)
}
const closedNetwork = async (name: string): Promise<void> =>
  done(await makeClosedNetwork(engine, name, strangerOwner))

/**
 * What a container does now, by the engine's list: the engine answers no `inspect` of a container while it copies files
 * out of it, so an `inspect` misses the very pause a test looks for.
 */
export async function stateNow(id: string): Promise<string> {
  const query = { all: '1', filters: JSON.stringify({ id: [id] }) }
  const [found] = asList(done(await engine.get(['containers', 'json'], query)))
  return found === undefined ? 'gone' : String(asRecord(found).State)
}

export interface Lab {
  readonly name: string
  readonly app: string
  readonly db: string | null
  /** The app, its database and Kovo's own two. */
  readonly containers: readonly string[]
  readonly network: string
}

/** What a lab is recorded as, and the name its app has on the lab's network. */
export interface LabNames {
  readonly lab: string
  readonly app: string
}

export interface LabShape {
  readonly db: { readonly image: string; readonly args: readonly string[] } | null
  readonly app: readonly string[]
}

interface RecordedForTest {
  readonly lab: string
  readonly app: { readonly container: string; readonly port: number }
  readonly services: readonly string[]
  readonly kovo: readonly string[]
}

interface JournalNow {
  readonly paused: readonly string[]
  readonly made: readonly { readonly name: string; readonly lab: string; readonly owner: string }[]
}

export function expectKind<K extends LabCopyAnswer['kind']>(
  answer: LabCopyAnswer,
  kind: K,
): Extract<LabCopyAnswer, { kind: K }> {
  assert.equal(answer.kind, kind, JSON.stringify(answer))
  return answer as Extract<LabCopyAnswer, { kind: K }>
}

interface Reaper {
  readonly input: Writable
  /** Its exit code, once it is gone. */
  readonly ended: Promise<number | null>
  readonly teardown: () => unknown
}

async function startReaper(tag: string, root: string): Promise<Reaper> {
  const program = 'tests/helpers/lab-copy-gate-reaper.ts'
  let teardown = (): unknown => undefined
  const host = { defer: (fn: () => unknown): void => void (teardown = fn) }
  const { child: reaper } = spawnDisposable(host, 'docker', [
    ...['run', '--rm', '--interactive', '--name', `${tag}-reaper`, '--network', 'none', ...HARD],
    ...socketRights(root),
    ...['--volume', `${root}:/run-of-tests`, '--volume', `${join(REPO, 'src')}:/kovo/src:ro`],
    ...['--volume', `${join(REPO, program)}:/kovo/${program}:ro`],
    ...[NODE, 'node', `/kovo/${program}`, tag, '/run-of-tests'],
  ])
  assert.ok(reaper.stdin !== null && reaper.stdout !== null && reaper.stderr !== null)
  reaper.stderr.pipe(process.stderr, { end: false })
  const ended = new Promise<number | null>((resolve, reject) => {
    reaper.on('error', reject).on('close', resolve)
  })
  const ready = once(reaper.stdout, 'data').then(() => 'ready' as const)
  const first = await Promise.race([ready, ended])
  if (first === 'ready') return { input: reaper.stdin, ended, teardown }
  throw new Error(`the reaper of the run ended with ${String(first)} before the run began`)
}

/** Unprivileged: the gate and the reaper need the engine's socket and nothing else of the computer. */
function socketRights(root: string): string[] {
  const { uid, gid } = statSync(root)
  const group = String(statSync(SOCKET).gid)
  return ['--user', `${uid}:${gid}`, '--group-add', group, '--volume', `${SOCKET}:/engine.sock`]
}

export class Rig {
  readonly tag: string
  readonly root: string
  readonly recordFile: string
  readonly gate: string
  readonly server: string
  readonly reachNetwork: string
  #labs: readonly RecordedForTest[] = []
  /** How often the gate was made to run out of its memory. */
  #ranOut = 0
  readonly #reaper: Reaper

  private constructor(tag: string, root: string, reaper: Reaper) {
    this.tag = tag
    this.root = root
    this.#reaper = reaper
    this.recordFile = join(root, 'record', 'labs.json')
    this.gate = `${tag}-gate`
    this.server = `${tag}-server`
    this.reachNetwork = `${tag}-reach`
  }

  /** A gate that takes requests, and the server that sends them. A setup that fails leaves nothing. */
  static async open(images: readonly string[]): Promise<Rig> {
    for (const image of [NODE, ...images]) await docker('image', 'inspect', '--format', 'ok', image)
    const cache = join(homedir(), '.cache', 'kovo', 'tmp')
    mkdirSync(cache, { recursive: true })
    const root = mkdtempSync(join(cache, 'copy-gate-'))
    const tag = `gatetest-${randomBytes(4).toString('hex')}`
    const rig = new Rig(tag, root, await startReaper(tag, root))
    try {
      await rig.#setUp()
      return rig
    } catch (err) {
      await rig.close()
      throw err
    }
  }

  async #setUp(): Promise<void> {
    const { root, gate, server, reachNetwork } = this
    for (const dir of ['record', 'state']) mkdirSync(join(root, dir))
    this.#writeRecord()
    const settings = {
      ...{ host: '0.0.0.0', port: '7070', socketPath: '/engine.sock', reachNetwork },
      ...{ recordFile: '/record/labs.json', stateDir: '/state', helperImage: NODE },
      egressFile: '/egress.mjs',
    }
    writeFileSync(join(root, 'settings.json'), JSON.stringify(settings))
    await settled([gate, reachNetwork].map(closedNetwork))
    const memory = String(LAB_COPY_GATE_MEMORY_BYTES)
    const waiting = `require('node:net').createServer().listen(9999)`
    await settled([
      this.container('gate', [
        ...['--network', gate, '--network-alias', 'gate', ...HARD, '--read-only', '--init'],
        ...socketRights(root),
        ...['--volume', `${join(root, 'state')}:/state`],
        ...['--volume', `${join(root, 'record')}:/record:ro`],
        ...['--volume', `${join(REPO, 'src')}:/kovo/src:ro`],
        ...['--volume', `${EGRESS_PROGRAM}:/egress.mjs:ro`],
        ...['--volume', `${join(root, 'settings.json')}:/settings.json:ro`],
        ...['--memory', memory, '--memory-swap', memory, '--restart', 'unless-stopped', NODE],
        ...['node', `--max-old-space-size=${LAB_COPY_GATE_MEMORY_BYTES / 2 ** 20}`],
        ...['/kovo/src/server/runtime/lab-copy-gate/main.ts', '/settings.json'],
      ]),
      this.container('server', [
        ...['--network', gate, '--network', reachNetwork, ...HARD, NODE, 'node', '-e', waiting],
      ]),
    ])
    await this.listening(1)
  }

  /** Settles once the gate said for the `time`th time that it takes requests: it has put right what was left by then. */
  async listening(time: number): Promise<void> {
    await this.comes('the gate that takes requests', [this.gate], async () => {
      const said = (await logs(this.gate)).split('"listening"').length - 1
      return said >= time
    })
  }

  /** Settles while the gate is at work on `lab`. It fails when the gate ends first. */
  atWork(lab: string): Promise<void> {
    return this.comes(`work on ${lab}`, [this.gate], async () => this.work() === lab)
  }

  /** The lab the gate is at work on, by its journal. */
  work(): string | null {
    const file = join(this.root, 'state', 'journal.json')
    if (!existsSync(file)) return null
    const { work } = JSON.parse(readFileSync(file, 'utf8')) as { work: { lab: string } | null }
    return work?.lab ?? null
  }

  /** The gate runs out of its memory by itself while `body` runs: the engine starts it again once. */
  async runsOut<T>(body: () => Promise<T>): Promise<T> {
    this.#ranOut += 1
    return body()
  }

  /**
   * Has the gate run out of its memory now. The gate takes all of it itself, asked through Node's inspector: its end then gives
   * all of it back, as in an installation, where nothing else runs beside it. A process beside it that held the memory would
   * hold it still while `watch.ts` writes its note. The next page `watch.ts` needs is then one too many: the kernel ends that
   * process, and before the memory of it is free, `watch.ts` too. Settles when the container ended.
   */
  async starve(): Promise<void> {
    await this.runsOut(async () => {
      const js = `const fs = require('node:fs')
        const isGate = pid => {
          try { return fs.readFileSync('/proc/' + pid + '/cmdline', 'utf8').includes('/lab-copy-gate/serve.ts') } catch { return false }
        }
        const others = fs.readdirSync('/proc').map(Number).filter(pid => pid > 0 && pid !== process.pid)
        process.kill(others.find(isGate), 'SIGUSR1')
        const listed = async () => {
          for (;;) {
            try { return await (await fetch('http://127.0.0.1:9229/json/list')).json() } catch (err) {
              if (err.cause?.code !== 'ECONNREFUSED') throw err
            }
            await new Promise(resolve => setTimeout(resolve, 5))
          }
        }
        listed().then(([{ webSocketDebuggerUrl }]) => {
          const inspector = new WebSocket(webSocketDebuggerUrl)
          const expression = 'for (const all = []; ; ) all.push(Buffer.alloc(1 << 24, 1))'
          inspector.onopen = () => inspector.send(JSON.stringify({ id: 1, method: 'Runtime.evaluate', params: { expression } }))
          inspector.onmessage = ({ data }) => { throw new Error('the gate did not run out of its memory: ' + data) }
        })
        setInterval(() => {}, 1e9)`
      await assert.rejects(docker('exec', this.gate, 'node', '-e', js), { code: 137 })
    })
  }

  /** Asks until `ask` says yes, and fails with the log of the first of `needed` that does not run any more. */
  async comes(what: string, needed: readonly string[], ask: () => Promise<boolean>): Promise<void> {
    while (!(await ask())) {
      for (const id of needed) {
        const now = await inspect(id, '{{.State.Status}} {{.RestartCount}}')
        const [status = '', restarts] = now.split(' ')
        const mayRestart = id === this.gate && this.#ranOut > 0
        const fine = ['running', 'paused', ...(mayRestart ? ['restarting'] : [])]
        if (fine.includes(status) && Number(restarts) <= (mayRestart ? this.#ranOut : 0)) continue
        throw new Error(`${what} cannot come any more: ${id} is ${now}\n${await logs(id)}`)
      }
      await delay(100)
    }
  }

  /** Has the reaper take everything away, and fails when it could not. */
  async close(): Promise<void> {
    const failures: unknown[] = []
    for (const { lab } of this.#labs)
      try {
        await this.#removeCopiesOf(lab)
      } catch (err) {
        failures.push(err)
      }
    this.#reaper.input.end('done')
    if ((await this.#reaper.ended) !== 0)
      failures.push(new Error('the reaper left something behind'))
    await this.#reaper.teardown()
    rmSync(this.root, { recursive: true, force: true })
    assert.deepEqual(failures, [])
  }

  /** A gate of the same code in this process, with a state and a record of its own. */
  gateHere(
    name: string,
    record: string,
    freeMemory: () => number,
    freeDisk = (): number => Infinity,
    interim = (): void => {},
  ): (request: unknown) => Promise<LabCopyAnswer> {
    const dir = join(this.root, name)
    mkdirSync(dir)
    const recordFile = join(dir, 'labs.json')
    writeFileSync(recordFile, record)
    const gate = new LabCopyGate({
      ...{ socketPath: SOCKET, recordFile, stateDir: dir, helperImage: NODE },
      ...{ reachNetwork: this.reachNetwork, egressProgram: readFileSync(EGRESS_PROGRAM, 'utf8') },
      ...{ freeMemory, freeDisk, log: () => {} },
    })
    const never = new AbortController().signal
    return async request =>
      JSON.parse(
        String(await gate.answer(JSON.stringify(request), never, interim, collected().send)),
      )
  }

  /** Starts a container of this run and answers its full id. */
  container(name: string, args: readonly string[]): Promise<string> {
    const own = [...strangerOwned, '--name', `${this.tag}-${name}`]
    return docker('run', '--detach', ...own, '--pull=never', ...args)
  }

  /** A container that does nothing, for what needs no app. */
  idle(name: string, args: readonly string[] = []): Promise<string> {
    return this.container(name, ['--network', this.gate, ...HARD, ...args, ...IDLE])
  }

  #writeRecord(): void {
    writeFileSync(this.recordFile, JSON.stringify({ version: 1, labs: this.#labs }))
  }

  /** Records a lab under `name` of this run, as `kovo lab boot` would. */
  record(
    name: string,
    app: string,
    services: readonly string[] = [],
    kovo: readonly string[] = [],
    lab = `${this.tag}-${name}`,
  ): string {
    this.#labs = [...this.#labs, { lab, app: { container: app, port: 3000 }, services, kovo }]
    this.#writeRecord()
    return lab
  }

  /** Changes what is recorded of a lab. */
  amend(lab: string, change: (recorded: RecordedForTest) => RecordedForTest): void {
    this.#labs = this.#labs.map(one => (one.lab === lab ? change(one) : one))
    this.#writeRecord()
  }

  /** The gate's own way: nothing it made for a lab may be left when it says so. */
  async #removeCopiesOf(lab: string): Promise<void> {
    expectKind(await this.ask({ kind: 'remove', what: { kind: 'lab', lab } }), 'removed')
    assert.deepEqual(this.journal(lab).made, [])
  }

  /** Takes a lab away once its test is over: many runs may share one engine, so a run holds no more than it needs. */
  async drop(lab: string, containers: readonly string[], network?: string): Promise<void> {
    await this.#removeCopiesOf(lab)
    this.#labs = this.#labs.filter(one => one.lab !== lab)
    this.#writeRecord()
    await docker('rm', '--force', '--volumes', ...containers)
    if (network !== undefined) await docker('network', 'rm', network)
  }

  /** Starts a lab, waits until its app has written its rows, and records it. */
  async startLab(
    name: string,
    { db, app }: LabShape,
    names: LabNames = { lab: `${this.tag}-${name}`, app: 'app' },
  ): Promise<Lab> {
    const network = `${this.tag}-${name}`
    await closedNetwork(network)
    const part = (suffix: string, args: readonly string[]): Promise<string> =>
      this.container(`${name}-${suffix}`, ['--network', network, ...args])
    const [appId = '', egress = '', ext = '', dbId = null] = await settled([
      part('app', [
        ...['--network-alias', names.app, ...HARD, '--memory', '512m', ...app],
        ...[NODE, 'node', '-e', APP_JS],
      ]),
      part('egress', ['--network-alias', 'kovo-egress', ...HARD, ...IDLE]),
      part('ext', ['--network-alias', 'kovo-ext', ...HARD, ...IDLE]),
      ...(db === null
        ? []
        : [
            part('db', [
              ...['--network-alias', 'db', '--label', 'com.docker.compose.project=x'],
              ...['--security-opt', 'no-new-privileges:true', ...db.args, db.image],
            ]),
          ]),
    ])
    const needed = [appId, ...(dbId === null ? [] : [dbId])]
    const seeded = async (): Promise<boolean> => (await logs(appId)).includes('seeded')
    await this.comes(`the rows of ${name}`, needed, seeded)
    const services = dbId === null ? [] : [dbId]
    const lab = this.record(name, appId, services, [egress, ext], names.lab)
    return { name: lab, app: appId, db: dbId, containers: [...needed, egress, ext], network }
  }

  /** What the server's container gets for one request to the gate; it hangs up when `hangUp` appears in its files. */
  async ask(request: unknown, hangUp = ''): Promise<LabCopyAnswer> {
    return (await this.#asked(request, hangUp)).answer
  }

  /** Every row the gate reads of a copy. */
  async read(copy: string): Promise<readonly ReadDatabase[]> {
    const { answer, databases } = await this.#asked({ kind: 'read', copy }, '')
    expectKind(answer, 'rows')
    return databases
  }

  async #asked(request: unknown, hangUp: string): Promise<ReturnType<typeof readAnswer>> {
    const js = `const gone = new AbortController()
      const [body, file] = process.argv.slice(1)
      const watch = file ? setInterval(() => require('node:fs').existsSync(file) && gone.abort(), 5) : 0
      fetch('http://gate:7070/', { method: 'POST', body, signal: gone.signal })
        .then(r => r.text()).then(t => process.stdout.write(t)).finally(() => clearInterval(watch))`
    const exec = ['exec', this.server, 'node', '-e', js, JSON.stringify(request), hangUp]
    const read = readAnswer(await docker(...exec))
    // The answer names no cause; the gate's own log does.
    if (read.answer.kind === 'engine_error') process.stderr.write(await logs(this.gate))
    return read
  }

  /** Settles once every earlier request is over and has cleaned up, also one whose caller is gone: they take turns. */
  async turnsOver(): Promise<void> {
    expectKind(await this.ask({ kind: 'freeze', lab: `${this.tag}-nobody` }), 'lab_not_recorded')
  }

  /** An app's answer to the server, over the network the server shares with it. */
  async call(url: string, method = 'GET'): Promise<Record<string, unknown>> {
    const js = `fetch(process.argv[1], { method: process.argv[2] }).then(r => r.text()).then(t => process.stdout.write(t))`
    const out = await docker('exec', this.server, 'node', '-e', js, url, method)
    return JSON.parse(out) as Record<string, unknown>
  }

  /** What the gate's journal holds of one lab, given its containers. */
  journal(lab: string, containers: readonly string[] = []): JournalNow {
    const file = join(this.root, 'state', 'journal.json')
    // A gate that never made a thing has written none.
    if (!existsSync(file)) return { paused: [], made: [] }
    const { paused, made } = JSON.parse(readFileSync(file, 'utf8')) as JournalNow
    return {
      paused: paused.filter(id => containers.includes(id)),
      made: made.filter(one => one.lab === lab),
    }
  }

  /**
   * Settles once `container` is in the state `wanted`, and answers how long that took. `request` is what brings it about:
   * when that is over first, the state was missed and never comes.
   */
  async becomes(container: string, wanted: string, request?: Promise<unknown>): Promise<number> {
    const from = performance.now()
    let over = false
    const end = (): void => void (over = true)
    request?.then(end, end)
    for (;;) {
      const late = over
      const now = await stateNow(container)
      if (now === wanted) return Math.round(performance.now() - from)
      if (late) throw new Error(`the request is over and ${container} is ${now}, never ${wanted}`)
      if (now !== 'running' && now !== 'paused') throw new Error(`${container} is ${now}`)
      await delay(10)
    }
  }
}

/** An app's own answer, from inside its container. */
export async function live(lab: Lab, method = 'GET', path = '/'): Promise<Record<string, unknown>> {
  const js = `fetch('http://127.0.0.1:3000' + process.argv[2], { method: process.argv[1] }).then(r => r.text()).then(t => process.stdout.write(t))`
  return JSON.parse(await docker('exec', lab.app, 'node', '-e', js, method, path)) as Record<
    string,
    unknown
  >
}

/**
 * Runs `body` while the Postgres in `db` cannot finish a checkpoint, so a freeze that began meanwhile keeps its lab still
 * for as long. A table lock would do no longer: the gate refuses a lab that holds one.
 */
export async function whileNoCheckpoint<T>(db: string, body: () => Promise<T>): Promise<T> {
  const sql = "SELECT pid FROM pg_stat_activity WHERE backend_type = 'checkpointer'"
  const pid = await docker('exec', db, 'psql', '-U', 'app', '-d', 'app', '-Atc', sql)
  const signal = (name: string): Promise<string> =>
    docker('exec', '--user', 'postgres', db, 'kill', `-${name}`, pid)
  await signal('STOP')
  try {
    return await body()
  } finally {
    await signal('CONT')
  }
}

/** A freeze of a lab whose app holds a table lock is refused at once, the lab goes on, and without the lock it works. */
export async function refusesWhileLocked(t: TestContext, rig: Rig, lab: Lab): Promise<void> {
  assert.deepEqual(await live(lab, 'GET', '/lock'), { locked: true })
  const from = performance.now()
  expectKind(await rig.ask({ kind: 'freeze', lab: lab.name }), 'data_locked')
  t.diagnostic(`${lab.name}: refused in ${Math.round(performance.now() - from)} ms`)
  for (const id of lab.containers) assert.equal(await stateNow(id), 'running')
  assert.deepEqual(rig.journal(lab.name, lab.containers), { paused: [], made: [] })
  assert.deepEqual(await live(lab, 'GET', '/unlock'), { locked: false })
}

/** Everything of the engine whose name holds `part`. */
export async function named(part: string): Promise<string[]> {
  const filter = ['--filter', `name=${part}`]
  const lists = await Promise.all([
    docker('ps', '--all', '--format', '{{.Names}}', ...filter),
    docker('volume', 'ls', '--format', '{{.Name}}', ...filter),
    docker('network', 'ls', '--format', '{{.Name}}', ...filter),
    docker('image', 'ls', '--format', '{{.Repository}}', '--filter', `reference=*${part}*`),
  ])
  return lists.flatMap(list => list.split('\n')).filter(name => name !== '')
}

async function memoryMiB(names: readonly string[]): Promise<number> {
  const out = await docker('stats', '--no-stream', '--format', '{{.MemUsage}}', ...names)
  const units: Readonly<Record<string, number>> = { KiB: 1 / 1024, MiB: 1, GiB: 1024 }
  return out.split('\n').reduce((sum, line) => {
    const used = line.split(' / ')[0] ?? ''
    return sum + Number.parseFloat(used) * (units[used.slice(-3)] ?? 0)
  }, 0)
}

const accountsIn = (databases: readonly ReadDatabase[], name: string): unknown => {
  const table = databases.find(db => db.name === name)?.tables.find(t => t.name === 'account')
  // A server lists columns in any order it likes.
  const at = ['id', 'owner', 'balance'].map(column => table?.columns.indexOf(column) ?? -1)
  return (table?.rows ?? []).map(row => at.map(i => row[i])).sort()
}

const gatewayOf = (network: string): Promise<string> =>
  docker('network', 'inspect', '--format', '{{(index .IPAM.Config 0).Gateway}}', network)

export interface Round {
  readonly lab: Lab
  readonly uid: number
  /** What the gate calls the database, and the port it listens on, if any. */
  readonly database: string
  readonly port: number | null
  /** The folders its app keeps in memory. */
  readonly startsEmpty?: readonly string[]
  /** The SQLite files in its app's container that are no data of the app. */
  readonly leftOut?: readonly string[]
  /** The SQLite databases of its app that SQLite cannot check. */
  readonly notChecked?: readonly string[]
  /** Looks at the first copy: its containers' names start with `own`, `rows` is what the gate read of it, `read` asks again. */
  readonly also?: (
    own: string,
    rows: readonly ReadDatabase[],
    read: () => Promise<readonly ReadDatabase[]>,
  ) => Promise<void>
}

/** Freeze, two copies, spend in one of them, read both, look for a way out, remove; then the lab goes too. */
export async function wholeRound(t: TestContext, rig: Rig, round: Round): Promise<void> {
  const { lab, uid, database, port, startsEmpty = [], leftOut = [], notChecked = [], also } = round
  const containers = [lab.app, ...(lab.db === null ? [] : [lab.db])]
  const state = (): Promise<string[]> =>
    Promise.all(containers.map(id => inspect(id, '{{json .State.StartedAt}} {{.State.Status}}')))
  const before = await state()
  assert.deepEqual(await live(lab), { uid, balance: '100' })

  let from = performance.now()
  const frozen = expectKind(await rig.ask({ kind: 'freeze', lab: lab.name }), 'frozen')
  const freezeMs = performance.now() - from
  assert.deepEqual(frozen.startsEmpty, startsEmpty)
  assert.deepEqual(frozen.leftOut, leftOut)
  assert.deepEqual(frozen.notChecked, notChecked)
  assert.deepEqual(await state(), before, 'the lab runs on, and nothing restarted it')
  // The lab moves on after the freeze; no copy may see it.
  assert.deepEqual(await live(lab, 'POST'), { uid, balance: '90' })

  from = performance.now()
  const one = expectKind(await rig.ask({ kind: 'copy', frozen: frozen.frozen }), 'copied')
  const copyMs = performance.now() - from
  const two = expectKind(await rig.ask({ kind: 'copy', frozen: frozen.frozen }), 'copied')
  const at = ({ reach }: typeof one): string => `http://${reach.host}:${reach.port}/`
  assert.deepEqual(await rig.call(at(one)), { uid, balance: '100' })
  assert.deepEqual(await rig.call(at(one), 'POST'), { uid, balance: '90' })
  assert.deepEqual(await rig.call(at(one), 'POST'), { uid, balance: '80' })

  from = performance.now()
  const rows = await rig.read(one.copy)
  const readMs = performance.now() - from
  const ann = (balance: string) => [
    ['1', 'ann', balance],
    ['2', 'bob', null],
  ]
  assert.deepEqual(accountsIn(rows, database), ann('80'))
  const others = await rig.read(two.copy)
  assert.deepEqual(accountsIn(others, database), ann('100'), 'one copy never sees the other')
  assert.deepEqual(await live(lab), { uid, balance: '90' }, 'the lab never sees a copy')

  const own = `kovo-copy-${one.copy}`
  await also?.(own, rows, () => rig.read(one.copy))

  // No way out: not the internet, the computer, the live lab, the server, the gate or the other copy.
  const address = (id: string, net: string): Promise<string> =>
    inspect(id, `{{(index .NetworkSettings.Networks "${net}").IPAddress}}`)
  const egressOfTwo = `kovo-copy-${two.copy}-egress`
  const [egress, liveApp, serverAt, otherCopy, computer] = await Promise.all([
    address(`${own}-egress`, `${own}-net`),
    address(lab.app, lab.network),
    address(rig.server, rig.reachNetwork),
    address(egressOfTwo, rig.reachNetwork),
    gatewayOf('bridge'),
  ])
  const outside = [
    ...['1.1.1.1|443', 'example.com|80', 'host.docker.internal|22', `${rig.server}|9999`],
    ...['gate|7070', `${liveApp}|3000`, `${serverAt}|9999`, `${egressOfTwo}|20000`],
    ...[`${otherCopy}|20000`, `${computer}|22`],
  ]
  const inside = ['app|3000', `${egress}|20000`, ...(port === null ? [] : [`db|${port}`])]
  const query = [...outside, ...inside].map(to => `at=${encodeURIComponent(to)}`).join('&')
  const reached = await rig.call(`${at(one)}reach?${query}`)
  const wrongly = (places: readonly string[], wanted: boolean): string[] =>
    places.filter(to => reached[to] !== wanted)
  assert.deepEqual([wrongly(outside, false), wrongly(inside, true)], [[], []])
  for (const part of ['app', 'egress'])
    assert.equal(await inspect(`${own}-${part}`, '{{len .HostConfig.PortBindings}}'), '0')
  const rights =
    '{{.Config.User}}|{{.HostConfig.Memory}}|{{json .HostConfig.SecurityOpt}}|{{.HostConfig.Privileged}}'
  assert.equal(await inspect(`${own}-app`, rights), await inspect(lab.app, rights))

  const parts = ['app', 'egress', ...(lab.db === null ? [] : ['database'])]
  const [copyMiB, labMiB] = await Promise.all([
    memoryMiB(parts.map(part => `${own}-${part}`)),
    memoryMiB(containers),
  ])
  t.diagnostic(
    `${lab.name}: paused ${frozen.pausedMs} ms, freeze ${Math.round(freezeMs)} ms, ` +
      `${(frozen.copiedBytes / 2 ** 20).toFixed(1)} MiB, copy ready in ${Math.round(copyMs)} ms, ` +
      `read ${Math.round(readMs)} ms, a copy uses ${Math.round(copyMiB)} MiB, ` +
      `the lab ${Math.round(labMiB)} MiB`,
  )

  const remove = (what: object): Promise<LabCopyAnswer> => rig.ask({ kind: 'remove', what })
  expectKind(await remove({ kind: 'copy', copy: one.copy }), 'removed')
  assert.deepEqual(await named(one.copy), [])
  assert.deepEqual(await rig.call(at(two)), { uid, balance: '100' }, 'the other copy still answers')
  expectKind(await rig.ask({ kind: 'read', copy: one.copy }), 'unknown_copy')
  expectKind(await remove({ kind: 'frozen', frozen: frozen.frozen }), 'removed')
  assert.deepEqual([...(await named(two.copy)), ...(await named(frozen.frozen))], [])
  assert.deepEqual(rig.journal(lab.name, containers), { paused: [], made: [] })
  assert.deepEqual(await state(), before)
  await rig.drop(lab.name, lab.containers, lab.network)
}

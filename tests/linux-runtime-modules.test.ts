/**
 * The two modules behind the Linux runtime's `linux.mjs`, imported directly: `linux-clients.mjs` installs nothing that misses
 * its pin, and `linux-engine.mjs` starts dockerd in a fixed order, never claims a stranger's pid and reads the right log.
 * Commands and files are fakes over a temp home: no Docker, systemd, network or real home.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

interface ExecResult {
  code: number
  stdout: string
  stderr: string
}
type Exec = (cmd: string, args: string[], opts?: { env?: NodeJS.ProcessEnv }) => ExecResult
type Pins = Record<'docker' | 'extras' | 'compose' | 'buildx', string>
type PinTable = Record<'x86_64' | 'aarch64', Pins>
interface Launched {
  mode: string
  xdg: string
}
interface Clients {
  PINS: PinTable
  DOCKER_VERSION: string
  COMPOSE_VERSION: string
  BUILDX_VERSION: string
  clientsInstalled(ctx: object): Promise<boolean>
  installClients(ctx: object, pins?: PinTable): Promise<void>
  installBinaries(ctx: object, pins: Pins & { arch: string }): Promise<void>
  kovoClientsReady(home: string, engine: string, dockerHost: string): Record<string, unknown>
}
interface Engine {
  engineEnv(ctx: object, endpoint: string | null): NodeJS.ProcessEnv
  systemdUnit(
    paths: Paths,
    args: string[],
    env: Record<string, string>,
    extraDirs: string[],
  ): string
  engineProcess(ctx: object): Promise<{ kind: string; pid?: string }>
  startEngine(ctx: object, ident: object): Promise<Launched>
  restartEngine(ctx: object, ident: object): Promise<Launched>
  waitForEngine(ctx: object, endpoint: string): Promise<boolean>
  engineLogTail(ctx: object, mode: string): Promise<string>
  isOurPid(ctx: object, pid: string): Promise<boolean>
}
type Paths = Record<
  | 'root'
  | 'docker'
  | 'compose'
  | 'buildx'
  | 'manifest'
  | 'pidfile'
  | 'engineDir'
  | 'dockerdLog'
  | 'lingerMarker'
  | 'unit',
  string
>

const clients = (await import('../packages/cli/src/runtime/linux-clients.mjs' as string)) as Clients
const engine = (await import('../packages/cli/src/runtime/linux-engine.mjs' as string)) as Engine
const entry = (await import('../packages/cli/src/runtime/linux.mjs' as string)) as Record<
  string,
  unknown
> & { linuxPaths(home: string, env: object): Paths }

const ok = (stdout = ''): ExecResult => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = ''): ExecResult => ({ code: 1, stdout: '', stderr })
const IDENT = { user: 'ana', uid: '1000' }
const RUN_DIR = '/run/user/1000'

/** A host whose files are a map; `exec` answers what the shared commands below do not. */
function host(t: TestContext, exec: Exec = () => failed()) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-linux-modules-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const p = entry.linuxPaths(home, {})
  const files = new Map<string, string | Uint8Array>([[RUN_DIR, '']])
  const calls: string[] = []
  const urls: string[] = []
  const lines: string[] = []
  const slept: number[] = []
  const read = async (path: string) => {
    const data = files.get(path)
    if (data === undefined) throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
    return data
  }
  const ctx = {
    homedir: home,
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: RUN_DIR, DOCKER_CONTEXT: 'mine' },
    interactive: false,
    log: (line: string) => void lines.push(line),
    sleep: async (ms: number) => void slept.push(ms),
    fetch: async (url: string) => {
      urls.push(url)
      return new Response(`bytes of ${url}`)
    },
    fs: {
      readFile: read,
      open: read,
      readdir: async () => [],
      access: async (path: string) => void (await read(path)),
      mkdir: async () => {},
      chmod: async () => {},
      writeFile: async (path: string, data: string | Uint8Array) => void files.set(path, data),
      rename: async (from: string, to: string) => {
        files.set(to, files.get(from) ?? '')
        files.delete(from)
      },
      rm: async (path: string) => void files.delete(path),
    },
    exec: async (cmd: string, args: string[], opts?: { env?: NodeJS.ProcessEnv }) => {
      calls.push([cmd, ...args].join(' '))
      return cmd === 'uname' ? ok('x86_64\n') : exec(cmd, args, opts)
    },
  }
  return { ctx, p, files, calls, urls, lines, slept }
}

test('the entry module re-exports the moved members themselves', () => {
  const { DOCKER_VERSION, COMPOSE_VERSION, BUILDX_VERSION, PINS } = clients
  const { clientsInstalled, installClients, kovoClientsReady } = clients
  const { engineProcess, systemdUnit } = engine
  const moved = {
    ...{ DOCKER_VERSION, COMPOSE_VERSION, BUILDX_VERSION, PINS },
    ...{ clientsInstalled, installClients, kovoClientsReady, engineProcess, systemdUnit },
  }
  for (const [name, value] of Object.entries(moved)) assert.equal(entry[name], value, name)
})

describe('linux-clients', () => {
  const urlsOf = (arch: string) => {
    const docker = `https://download.docker.com/linux/static/stable/${arch}`
    const github = 'https://github.com/docker'
    const { DOCKER_VERSION, COMPOSE_VERSION, BUILDX_VERSION } = clients
    return {
      docker: `${docker}/docker-${DOCKER_VERSION}.tgz`,
      extras: `${docker}/docker-rootless-extras-${DOCKER_VERSION}.tgz`,
      compose: `${github}/compose/releases/download/v${COMPOSE_VERSION}/docker-compose-linux-${arch}`,
      buildx: `${github}/buildx/releases/download/v${BUILDX_VERSION}/buildx-v${BUILDX_VERSION}.linux-amd64`,
    }
  }
  const url = urlsOf('x86_64')
  const sum = (name: keyof Pins) =>
    createHash('sha256').update(`bytes of ${url[name]}`).digest('hex')
  const served: Pins = {
    docker: sum('docker'),
    extras: sum('extras'),
    compose: sum('compose'),
    buildx: sum('buildx'),
  }
  const table = (pins: Pins): PinTable => ({ x86_64: pins, aarch64: clients.PINS.aarch64 })

  test('installs the docker CLI, compose and buildx, but no engine and no manifest', async t => {
    const h = host(t, (cmd, args) => {
      if (cmd === 'tar') h.files.set(h.p.docker, '')
      const program = args.includes('compose') ? 'compose' : args.includes('buildx') && 'buildx'
      return cmd === 'tar' || h.files.has(h.p[program || 'docker']) ? ok('v1\n') : failed()
    })
    await clients.installClients(h.ctx, table(served))
    assert.deepEqual(h.urls, [url.docker, url.compose, url.buildx])
    assert.ok(h.files.has(h.p.compose))
    assert.ok(h.files.has(h.p.buildx))
    assert.ok(!h.files.has(h.p.manifest))
  })

  test('the engine install also takes the rootless extras', async t => {
    const h = host(t, cmd => (cmd === 'tar' ? ok() : failed()))
    await clients.installBinaries(h.ctx, { arch: 'x86_64', ...served })
    assert.deepEqual(h.urls, [url.docker, url.extras, url.compose, url.buildx])
  })

  test('bytes that miss their pin are refused and never written', async t => {
    for (const name of ['docker', 'compose', 'buildx'] as const) {
      const h = host(t, cmd => (cmd === 'tar' ? ok() : failed()))
      const wrong = { ...served, [name]: '0'.repeat(64) }
      await assert.rejects(clients.installClients(h.ctx, table(wrong)), {
        message: `SHA-256 mismatch for ${url[name]}: expected ${wrong[name]}, got ${served[name]}`,
      })
      if (name !== 'docker') assert.ok(!h.files.has(h.p[name]), name)
    }
  })

  test('an HTTP error stops the install', async t => {
    const h = host(t)
    const fetch = async () => new Response('gone', { status: 404 })
    await assert.rejects(clients.installClients({ ...h.ctx, fetch }, table(served)), {
      message: `download failed: ${url.docker} -> HTTP 404`,
    })
  })

  test('installed means every file is there and buildx runs; then nothing is downloaded', async t => {
    let runs = true
    let says = 'github.com/docker/buildx v0.39.1\n'
    const h = host(t, (_cmd, args) => (runs || !args.includes('buildx') ? ok(says) : failed()))
    h.files.set(h.p.docker, '').set(h.p.compose, '')
    assert.equal(await clients.clientsInstalled(h.ctx), false)
    h.files.set(h.p.buildx, '')
    assert.equal(await clients.clientsInstalled(h.ctx), true)
    await clients.installClients(h.ctx, table(served))
    assert.deepEqual(h.urls, [])
    runs = false
    assert.equal(await clients.clientsInstalled(h.ctx), false)
    // What `env` makes of an empty docker program: the shell runs it as a script, which succeeds and says nothing.
    ;[runs, says] = [true, '']
    assert.equal(await clients.clientsInstalled(h.ctx), false)
  })
})

describe('linux-engine', () => {
  test('an explicit endpoint replaces the docker context', t => {
    const { ctx } = host(t)
    assert.deepEqual(engine.engineEnv(ctx, null), ctx.env)
    const env = engine.engineEnv(ctx, 'unix:///x.sock')
    assert.equal(env.DOCKER_HOST, 'unix:///x.sock')
    assert.ok(!('DOCKER_CONTEXT' in env))
  })

  test('a unit argument is quoted for systemd', t => {
    const { p } = host(t)
    assert.match(engine.systemdUnit(p, ['a "b" 5% \\'], {}, []), / "a \\"b\\" 5%% \\\\"\n/)
  })

  test("a pid counts as Kovo's only when its command line names Kovo's runtime dir", async t => {
    const h = host(t)
    h.files.set(h.p.manifest, '{}').set(h.p.pidfile, '42\n')
    assert.equal(await engine.isOurPid(h.ctx, '42'), false)
    h.files.set('/proc/42/cmdline', '/usr/bin/some-other-program')
    assert.equal(await engine.isOurPid(h.ctx, '42'), false)
    assert.deepEqual(await engine.engineProcess(h.ctx), { kind: 'not_running' })
    h.files.set('/proc/42/cmdline', `sh\0${h.p.root}/bin/dockerd-rootless.sh`)
    assert.equal(await engine.isOurPid(h.ctx, '42'), true)
    assert.deepEqual(await engine.engineProcess(h.ctx), { kind: 'background', pid: '42' })
    h.files.delete(h.p.manifest)
    assert.deepEqual(await engine.engineProcess(h.ctx), { kind: 'not_installed' })
  })

  const systemdHost = (t: TestContext, starts: boolean) =>
    host(t, (cmd, args) => {
      if (cmd === 'loginctl') return ok('yes\n')
      if (cmd === 'sh' && args[1]?.startsWith('nohup')) return ok('77\n')
      if (cmd !== 'systemctl') return failed()
      const start = args.includes('kovo-docker.service')
      return start && !starts ? failed('unit refused') : ok()
    })
  const own = (calls: string[]) => calls.filter(c => /^loginctl|kovo-docker|nohup/.test(c))

  test('a lingering user gets a systemd service', async t => {
    const h = systemdHost(t, true)
    assert.deepEqual(await engine.startEngine(h.ctx, IDENT), { mode: 'systemd', xdg: RUN_DIR })
    assert.ok(h.files.has(h.p.unit))
    assert.ok(!h.files.has(h.p.pidfile))
    assert.deepEqual(own(h.calls), [
      'loginctl show-user ana --property=Linger --value',
      'systemctl --user enable --now kovo-docker.service',
    ])
  })

  test('a unit that does not start is removed, and dockerd runs in the background', async t => {
    const h = systemdHost(t, false)
    assert.deepEqual(await engine.startEngine(h.ctx, IDENT), { mode: 'background', xdg: RUN_DIR })
    assert.ok(!h.files.has(h.p.unit))
    assert.equal(h.files.get(h.p.pidfile), '77\n')
    assert.equal(h.files.get(h.p.engineDir), `${RUN_DIR}\n`)
  })

  test('refused lingering means a background dockerd and no linger to undo', async t => {
    const h = host(t, (cmd, args) =>
      cmd === 'sh' && args[1]?.startsWith('nohup') ? ok('78\n') : failed('denied'),
    )
    assert.equal((await engine.startEngine(h.ctx, IDENT)).mode, 'background')
    assert.ok(!h.files.has(h.p.lingerMarker))
    assert.ok(h.lines.some(line => line.includes('linger=denied engine=background')))
  })

  test('a restart rewrites and starts an existing unit without asking for lingering', async t => {
    const h = systemdHost(t, true)
    h.files.set(h.p.unit, 'old')
    assert.deepEqual(await engine.restartEngine(h.ctx, IDENT), { mode: 'systemd', xdg: RUN_DIR })
    assert.match(String(h.files.get(h.p.unit)), /^\[Unit\]/)
    assert.deepEqual(own(h.calls), ['systemctl --user start kovo-docker.service'])
  })

  test('waiting polls until the engine answers, and gives up in the end', async t => {
    let polls = 0
    const h = host(t, () => (++polls === 3 ? ok('29.0.0\n') : failed()))
    assert.equal(await engine.waitForEngine(h.ctx, 'unix:///x.sock'), true)
    assert.deepEqual(h.slept, [1_000, 1_000])
    assert.equal(await engine.waitForEngine(host(t).ctx, 'unix:///x.sock'), false)
  })

  test('the log tail comes from the journal for a service, else from the dockerd log', async t => {
    const h = host(t, cmd => (cmd === 'journalctl' ? ok('journal') : failed()))
    assert.equal(await engine.engineLogTail(h.ctx, 'systemd'), 'journal')
    assert.equal(await engine.engineLogTail(h.ctx, 'background'), '')
    h.files.set(h.p.dockerdLog, Array.from({ length: 50 }, (_, i) => `l${i}`).join('\n'))
    const tail = (await engine.engineLogTail(h.ctx, 'background')).split('\n')
    assert.deepEqual([tail.length, tail[0], tail.at(-1)], [40, 'l10', 'l49'])
  })
})

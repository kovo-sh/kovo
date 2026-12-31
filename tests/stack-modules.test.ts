// The modules behind `packages/cli/src/stack.mjs`, each imported directly: the Kovo home's files, the engine and
// compose calls, and the Docker preflights. Temp dirs and a fake runner only: no Docker, network or real home dir.
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { load } from 'js-yaml'

interface Result {
  code: number
  stdout: string
  stderr: string
}
interface RunOptions {
  env: Record<string, string>
  cwd?: string
}
interface Call {
  command: string
  args: string[]
  options: RunOptions
}
interface Runtime {
  engine: string
  dockerHost?: string
  dockerArgv(args: string[]): string[]
  composeArgv(args: string[]): string[]
  publish?(ports: { hostPort: number; guestPort: number }): Promise<{ kind: 'ok' }>
}
interface Ctx {
  env: Record<string, string>
  platform: string
  stackRuntime: Runtime
  installSource(): { kind: 'package' }
  readTextFile(path: string): string
  runner(command: string, args: string[], options: RunOptions): Promise<Result>
}
interface Config {
  home: string
  port: number
  bind: string
  project: string
}
interface FilesModule {
  BUNDLED_COMPOSE: string
  BUNDLED_SECCOMP: string
  localLabConsent(home: string): { kind: string }
  materializeStack(
    home: string,
    options?: { now: () => number },
  ): { created: string[]; updated: string[]; unchanged: string[]; backups: string[] }
  readDotEnv(file: string): Record<string, string>
  renderLocalLabFile(): string
  renderPinFile(images: { kovoImage: string; workerImage: string }): string
  stackPaths(home: string): Record<'compose' | 'seccomp' | 'pin' | 'localLab' | 'state', string>
  writeAtomic(file: string, content: string, mode?: number): void
}
interface EngineModule {
  compose(ctx: Ctx, config: Config, args: string[]): Promise<Result>
  composeArgs(config: Config): string[]
  dockerFailure(what: string, res: Result): Error
  managedEngineError(result: { kind: string; reason?: string }): Error & { hint: string }
  resolveStackConfig(ctx: Ctx, home: string, flags?: Record<string, string>): Config
  stackDockerSocket(ctx: Ctx, config: Config): Promise<{ path: string; source: string }>
  stackRuntime(ctx: Ctx, config: Config): Promise<Runtime>
}
interface PreflightModule {
  assertChromiumSandbox(ctx: Ctx, config: Config): Promise<{ kind: string }>
  assertDockerPreflights(ctx: Ctx, config: Config): Promise<void>
  evaluateDockerApiVersion(res: Partial<Result>): { ok: boolean; detail: string }
}

const files = (await import('../packages/cli/src/stack-files.mjs' as string)) as FilesModule
const engine = (await import('../packages/cli/src/stack-engine.mjs' as string)) as EngineModule
const preflight = (await import(
  '../packages/cli/src/stack-preflight.mjs' as string
)) as PreflightModule
const entry = (await import('../packages/cli/src/stack.mjs' as string)) as Record<string, unknown>
const { VM_ENGINE } = (await import(
  '../packages/cli/src/runtime/linux-vm-runtime.mjs' as string
)) as { VM_ENGINE: string }

const mode = (file: string): number => statSync(file).mode & 0o777
const ok = (stdout = ''): Result => ({ code: 0, stdout, stderr: '' })

function tempHome(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-stack-modules-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function context(engineName: string, answer: (args: string[]) => Result = () => ok()) {
  const calls: Call[] = []
  const published: { hostPort: number; guestPort: number }[] = []
  const ctx: Ctx = {
    env: {},
    platform: 'linux',
    installSource: () => ({ kind: 'package' }),
    readTextFile: path => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    },
    runner: async (command, args, options) => {
      calls.push({ command, args, options })
      return answer(args)
    },
    stackRuntime: {
      engine: engineName,
      dockerHost: 'tcp://127.0.0.1:2',
      dockerArgv: args => ['docker', ...args],
      composeArgv: args => ['docker', 'compose', ...args],
      publish: async ports => {
        published.push(ports)
        return { kind: 'ok' }
      },
    },
  }
  return { ctx, calls, published }
}

test('stack.mjs re-exports the very members of its modules, so each cache has one owner', () => {
  for (const module of [files, engine, preflight]) {
    for (const [name, member] of Object.entries(module)) assert.equal(entry[name], member, name)
  }
})

test('SELinux labels stay on for every service of the stack but docker-proxy, which opens the socket of the engine', () => {
  const { services } = load(readFileSync(files.BUNDLED_COMPOSE, 'utf8')) as {
    services: Record<string, { security_opt?: string[] }>
  }
  const label = (service: string) =>
    (services[service].security_opt ?? []).filter(option => option.startsWith('label'))
  assert.deepEqual(
    Object.fromEntries(Object.keys(services).map(name => [name, label(name)])),
    { 'docker-proxy': ['label=disable'], kovo: [] },
  )
})

test('stack-files: bundled assets are the package assets; files and modes land in the home', t => {
  const assets = resolve(import.meta.dirname, '..', 'packages', 'cli', 'assets')
  assert.equal(files.BUNDLED_COMPOSE, join(assets, 'docker-compose.yml'))
  assert.equal(files.BUNDLED_SECCOMP, join(assets, 'chromium-seccomp.json'))

  const home = tempHome(t)
  const paths = files.stackPaths(home)
  assert.equal(files.materializeStack(home).created.length, 2)
  assert.ok(readFileSync(paths.compose).equals(readFileSync(files.BUNDLED_COMPOSE)))
  assert.ok(readFileSync(paths.seccomp).equals(readFileSync(files.BUNDLED_SECCOMP)))
  assert.equal(mode(paths.compose), 0o644)
  assert.equal(mode(paths.state), 0o600)

  writeFileSync(paths.compose, '# mine\n')
  const again = files.materializeStack(home, { now: () => 0 })
  assert.deepEqual(again.backups, [`${paths.compose}.bak-1970-01-01T00-00-00-000Z`])
  assert.equal(readFileSync(again.backups[0]!, 'utf8'), '# mine\n')
  assert.equal(files.materializeStack(home).unchanged.length, 2)
})

test('stack-files: pin file text, .env reading, and consent only for the exact overlay', t => {
  const home = tempHome(t)
  const paths = files.stackPaths(home)
  const pin = files.renderPinFile({ kovoImage: 'server:1', workerImage: 'worker:1' })
  assert.match(
    pin,
    /\n {4}image: "server:1"\n {4}environment:\n {6}KOVO_WORKER_IMAGE: "worker:1"\n {6}KOVO_STARTED_BY: "kovo-cli"\n$/,
  )

  const env = join(home, '.env')
  writeFileSync(env, `# note\nexport A='one # kept'\nB=two # dropped\nnot a pair\n`)
  assert.deepEqual(files.readDotEnv(env), { A: 'one # kept', B: 'two' })
  assert.deepEqual(files.readDotEnv(join(home, 'missing')), {})

  assert.equal(files.localLabConsent(home).kind, 'not_enabled')
  files.writeAtomic(paths.localLab, files.renderLocalLabFile())
  assert.equal(files.localLabConsent(home).kind, 'enabled')
  files.writeAtomic(paths.localLab, `${files.renderLocalLabFile()}# edited\n`)
  assert.equal(files.localLabConsent(home).kind, 'not_enabled')
})

test('stack-engine: a flag beats the environment, which beats .env; only an IP binds', t => {
  const home = tempHome(t)
  const { ctx } = context('native')
  writeFileSync(join(home, '.env'), 'KOVO_PORT=9001\nKOVO_BIND_HOST=localhost\n')
  assert.equal(engine.resolveStackConfig(ctx, home).port, 9001)
  assert.equal(engine.resolveStackConfig(ctx, home).bind, '127.0.0.1')
  ctx.env.KOVO_PORT = '9002'
  assert.equal(engine.resolveStackConfig(ctx, home).port, 9002)
  assert.equal(engine.resolveStackConfig(ctx, home, { port: '9003' }).port, 9003)
  assert.throws(
    () => engine.resolveStackConfig(ctx, home, { bind: 'example.test' }),
    /--bind must be an IP address/,
  )
})

test('stack-engine: compose names the overlay files in order, once they exist', async t => {
  const home = tempHome(t)
  const paths = files.stackPaths(home)
  const { ctx, calls } = context('wsl-kovo')
  const config = engine.resolveStackConfig(ctx, home)
  const base = ['--project-name', 'kovo', '--project-directory', home, '-f', paths.compose]
  assert.deepEqual(engine.composeArgs(config), ['compose', ...base])
  files.writeAtomic(paths.pin, '')
  files.writeAtomic(paths.localLab, '')
  await engine.compose(ctx, config, ['ps'])
  // First what compose reads goes to the distro it runs in.
  const [gave, composed] = calls
  assert.deepEqual(gave?.args.slice(0, 5), ['-d', 'kovo', '-u', 'root', '--exec'])
  assert.deepEqual(composed?.args, [
    'compose',
    ...base,
    '-f',
    paths.pin,
    '-f',
    paths.localLab,
    'ps',
  ])
  assert.equal(composed?.options.cwd, home)
  assert.match(composed?.options.env.WSLENV ?? '', /KOVO_VERSION:KOVO_IMAGE/)
})

test('stack-engine: one published port and one socket per config, on the module and on stack.mjs', async t => {
  const { ctx, calls, published } = context(VM_ENGINE)
  const config = engine.resolveStackConfig(ctx, tempHome(t))
  const viaEntry = entry as unknown as EngineModule
  await engine.stackRuntime(ctx, { ...config, port: undefined } as unknown as Config)
  assert.deepEqual(published, [], 'a look before the port is known publishes none')
  await engine.stackRuntime(ctx, config)
  await viaEntry.stackRuntime(ctx, config)
  assert.equal(engine.stackDockerSocket(ctx, config), viaEntry.stackDockerSocket(ctx, config))
  await viaEntry.compose(ctx, config, ['ps'])
  assert.deepEqual(published, [{ hostPort: 8000, guestPort: 8000 }])
  assert.equal(calls[0]?.options.env.KOVO_BIND_HOST, '0.0.0.0', 'the VM guest binds its slirp NIC')
  assert.equal(calls[0]?.options.env.DOCKER_HOST, 'tcp://127.0.0.1:2')
})

test('stack-engine: failures keep the last lines and name the next command', () => {
  const stderr = Array.from({ length: 100 }, (_, i) => `line ${i}`).join('\n')
  const error = engine.dockerFailure('docker pull app', { code: 3, stdout: '', stderr })
  assert.match(
    error.message,
    /^docker pull app failed \(exit 3\): \[\d+ earlier lines left out\] .*line 99\.$/,
  )
  const restart = engine.managedEngineError({ kind: 'restart_required' })
  assert.match(restart.message, /Windows needs a restart/)
  assert.match(restart.hint, /kovo setup --json/)
})

test('stack-preflight: an old or silent engine is refused, API 1.45 passes', async t => {
  const version = (api: string) =>
    ok(JSON.stringify({ Server: { Version: '27', ApiVersion: api } }))
  assert.equal(preflight.evaluateDockerApiVersion(version('1.45')).ok, true)
  assert.equal(preflight.evaluateDockerApiVersion(version('1.9')).ok, false)
  assert.equal(
    preflight.evaluateDockerApiVersion({ code: 1, stderr: 'no daemon' }).detail,
    'no daemon',
  )

  const home = tempHome(t)
  const current = context('native', () => version('1.47'))
  const config = engine.resolveStackConfig(current.ctx, home)
  await preflight.assertDockerPreflights(current.ctx, config)
  const old = context('native', () => version('1.41'))
  await assert.rejects(
    preflight.assertDockerPreflights(old.ctx, config),
    /Docker preflight failed: Engine 27 \(API 1\.41, need >= 1\.45\)/,
  )
})

test('stack-preflight: a failed Chromium probe throws; one that cannot run is unknown, never a pass', async t => {
  const home = tempHome(t)
  const sandbox = (res: Result) => {
    const { ctx } = context('wsl-kovo', () => res)
    return preflight.assertChromiumSandbox(ctx, engine.resolveStackConfig(ctx, home))
  }
  assert.equal((await sandbox(ok('kovo-sandbox-probe: ok\n'))).kind, 'pass')
  assert.equal((await sandbox({ code: 1, stdout: '', stderr: 'no container' })).kind, 'unknown')
  await assert.rejects(
    sandbox({ code: 1, stdout: 'kovo-sandbox-probe: launch_failed\n', stderr: 'EPERM' }),
    /Kovo started, but Chromium cannot start its sandbox/,
  )
  assert.equal(existsSync(files.stackPaths(home).state), false, 'a preflight writes nothing')
})

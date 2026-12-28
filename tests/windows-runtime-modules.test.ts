// The modules behind `packages/cli/src/runtime/windows.mjs`, each imported directly: the shared process helpers, the engine in
// the distro, the desktop side, the Windows features with the admin step, and the distro's life. Fakes and temp dirs only.
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

interface Result {
  code: number
  stdout: string
  stderr: string
}
interface Call {
  cmd: string
  args: string[]
  opts?: { input?: string; env?: Record<string, string> }
}
interface Ctx {
  exec(cmd: string, args: string[], opts?: Call['opts']): Promise<Result>
  fetch(): Promise<never>
  fs: typeof fsp
  homedir(): string
  log(line: string): void
  interactive: boolean
  arch: string
  notice(event: { kind: string; message?: string }): void
  sleep(ms: number): Promise<void>
}
interface Fix {
  title: string
  command: string
}
interface Outcome {
  kind: string
  engine?: string
  reason?: string
  remediation?: Fix[]
}
interface HostModule {
  ASSETS: string
  distroDisk(ctx: Ctx): string
  listsKovo(result: Result): boolean
  run(ctx: Ctx, cmd: string, args: string[]): Promise<Result>
  wslFailure(result: Result): string
}
interface EngineModule {
  distroStopped(ctx: Ctx): Promise<boolean>
  ensureDistroDockerd(ctx: Ctx): Promise<Outcome>
  wslComposeArgv(args: string[]): string[]
}
interface DesktopModule {
  hiddenMarker(ctx: Ctx): string
  hideDistro(ctx: Ctx): Promise<void>
  notify(ctx: Ctx, title: string, body: string, url?: string): Promise<Outcome>
  openDashboard(ctx: Ctx, url: string): Promise<Outcome>
  registerResumeTask(ctx: Ctx): Promise<boolean>
  removeStartMenu(ctx: Ctx): Promise<string[]>
  resumeLauncher(): { exe: string; args: string }
  unregisterResumeTask(ctx: Ctx): Promise<Outcome>
}
interface FeaturesModule {
  UAC_WAITING: string
  VM_PLATFORM: string
  WSL_COMPONENT: string
  elevate(ctx: Ctx, step: { features: string[]; msi: undefined }): Promise<Outcome>
  restartNow(ctx: Ctx, opts: { consent?: true }): Promise<Outcome>
  windowsFeatures(ctx: Ctx): Promise<{ kind: string; missing: string[] }>
  wslInUse(ctx: Ctx): Promise<boolean>
  wslPackage(ctx: Ctx): Promise<string>
}
interface DistroModule {
  adoptDistro(ctx: Ctx): Promise<Outcome>
  earlierDisk(ctx: Ctx): Promise<string>
  importRepo(
    ctx: Ctx,
    winPath: string,
    merge: { image: string; mode: 'merge' | 'fresh' },
  ): Promise<Outcome & { distroPath?: string }>
  provisionDistro(ctx: Ctx, fix: Fix): Promise<Outcome>
}

const host = (await import('../packages/cli/src/runtime/windows-host.mjs' as string)) as HostModule
const engine = (await import(
  '../packages/cli/src/runtime/windows-engine.mjs' as string
)) as EngineModule
const desktop = (await import(
  '../packages/cli/src/runtime/windows-desktop.mjs' as string
)) as DesktopModule
const features = (await import(
  '../packages/cli/src/runtime/windows-features.mjs' as string
)) as FeaturesModule
const distro = (await import(
  '../packages/cli/src/runtime/windows-distro.mjs' as string
)) as DistroModule
const entry = (await import('../packages/cli/src/runtime/windows.mjs' as string)) as Record<
  string,
  unknown
>

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'packages', 'cli')
const RUNTIME = join(CLI, 'src', 'runtime')
const ok = (stdout = ''): Result => ({ code: 0, stdout, stderr: '' })
const fail = (code: number, stderr = ''): Result => ({ code, stdout: '', stderr })

/** A runtime context over a temp home; `answer` stands in for every program. */
function context(t: TestContext, answer: (cmd: string, args: string[]) => Result = () => ok()) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-windows-modules-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const calls: Call[] = []
  const notices: { kind: string; message?: string }[] = []
  const ctx: Ctx = {
    exec: async (cmd, args, opts) => {
      calls.push({ cmd, args, opts })
      return answer(cmd, args)
    },
    fetch: async () => assert.fail('no download here'),
    fs: fsp,
    homedir: () => home,
    log: () => {},
    interactive: false,
    arch: 'x64',
    notice: event => void notices.push(event),
    sleep: () => new Promise(resolve => setImmediate(resolve)),
  }
  return { ctx, home, calls, notices }
}

test('the entry module re-exports the moved members, and no part imports it back', () => {
  const homes: [object, string[]][] = [
    [host, ['DISTRO', 'RESUME_COMMAND', 'wslFailure']],
    [engine, ['distroStopped', 'toWslPath', 'wslComposeArgv']],
    [
      desktop,
      ['APP_ID', 'notify', 'OPEN_URL_ENV', 'openDashboard', 'registerResumeTask', 'RESUME_TASK'],
    ],
    [desktop, ['resumeLauncher', 'unregisterResumeTask']],
    [features, ['restartNow', 'UAC_WAITING', 'WINDOWS_BUSY']],
    [distro, ['importRepo']],
  ]
  for (const [module, names] of homes) {
    for (const name of names) {
      const member: unknown = Reflect.get(module, name)
      assert.notEqual(member, undefined, name)
      assert.equal(entry[name], member, name)
    }
  }
  const parts = readdirSync(RUNTIME).filter(name => /^windows-.*\.mjs$/.test(name))
  assert.equal(parts.length, 5)
  for (const part of parts) {
    assert.ok(!readFileSync(join(RUNTIME, part), 'utf8').includes("'./windows.mjs'"), part)
  }
})

test('host: the assets are the packaged ones, and a wsl failure always has a reason', async t => {
  assert.equal(host.ASSETS, join(CLI, 'assets', 'windows'))
  assert.equal(host.wslFailure(fail(1, 'n\0o\0.\0')), 'no.')
  assert.equal(host.wslFailure({ code: 1, stdout: 'from stdout', stderr: '' }), 'from stdout')
  assert.equal(host.wslFailure(fail(7)), 'wsl exited with code 7')
  const { ctx } = context(t, () => {
    throw new Error('ENOENT wsl')
  })
  assert.deepEqual(await host.run(ctx, 'wsl', []), { code: -1, stdout: '', stderr: 'ENOENT wsl' })
  assert.equal(host.listsKovo(ok('Ubuntu\r\nkovo\r\n')), true)
  assert.equal(host.listsKovo(ok('kovo-old\r\n')), false)
})

test('engine: compose runs in the distro, and the wall is up before dockerd starts', async t => {
  assert.deepEqual(engine.wslComposeArgv(['-f', 'C:\\a b\\c.yml', 'up']), [
    ...['wsl', '-d', 'kovo', '--exec', 'docker', 'compose', '-f', '/mnt/c/a b/c.yml', 'up'],
  ])
  const up = context(t)
  assert.deepEqual(await engine.ensureDistroDockerd(up.ctx), { kind: 'up' })
  assert.equal(up.calls.length, 2)
  assert.equal(up.calls[0].args.at(-1), 'sh', 'the wall script goes in on stdin')
  assert.match(up.calls[1].args.at(-1) ?? '', /exec \/usr\/local\/bin\/kovo-dockerd-up$/)
  assert.equal(
    up.calls[1].opts?.input,
    readFileSync(join(host.ASSETS, 'kovo-dockerd-up.sh'), 'utf8'),
  )

  const down = context(t, () => fail(3, 'no wall'))
  const first = await engine.ensureDistroDockerd(down.ctx)
  assert.equal(down.calls.length, 1, 'without the wall dockerd is not started')
  assert.equal(
    first.reason,
    'The Docker engine in the Kovo WSL distro did not start. Engine log: no wall.',
  )
  assert.ok(existsSync(join(down.home, '.kovo', 'run', 'dockerd-up-failed')))
  const second = await engine.ensureDistroDockerd(down.ctx)
  assert.match(second.reason ?? '', /did not start again\..*kovo uninstall --purge/)
})

test('engine: a distro has stopped when it is not listed or its lock file is gone', async t => {
  const stopped = (listed: Result, lock: Result) =>
    engine.distroStopped(context(t, (_, args) => (args[0] === '--list' ? listed : lock)).ctx)
  assert.equal(await stopped(ok('Ubuntu\n'), ok()), true)
  assert.equal(await stopped(ok('kovo\n'), fail(1)), true)
  assert.equal(await stopped(ok('kovo\n'), ok()), false)
  assert.equal(await stopped(fail(5), ok()), false, 'not known to have stopped')
})

test('desktop: the launcher names the packaged script and CLI, and the link never goes in argv', async t => {
  const { exe, args } = desktop.resumeLauncher()
  assert.match(exe, /powershell\.exe$/)
  assert.ok(args.includes(`-File "${join(CLI, 'assets', 'windows', 'resume.ps1')}"`), args)
  assert.ok(args.endsWith(`-Cli "${join(CLI, 'bin', 'kovo.mjs')}"`), args)

  const url = 'http://127.0.0.1:1/?token=secret'
  const opened = context(t)
  assert.deepEqual(await desktop.openDashboard(opened.ctx, url), { kind: 'opened' })
  assert.ok(!opened.calls[0].args.join(' ').includes('secret'))
  assert.deepEqual(opened.calls[0].opts?.env, { KOVO_OPEN_URL: url })

  const quiet = context(t, () => fail(1))
  assert.deepEqual(await desktop.notify(quiet.ctx, 'Kovo', 'is ready', undefined), {
    kind: 'fallback',
    message: 'Kovo: is ready',
  })
  assert.deepEqual(await desktop.unregisterResumeTask(quiet.ctx), { kind: 'absent' })
  assert.equal(await desktop.registerResumeTask(quiet.ctx), false)
})

test('desktop: hiding the distro is recorded, and only what is gone from the Start menu is named', async t => {
  const pc = context(t, () => ok('KOVO_SHORTCUT_REMOVED\r\n'))
  await desktop.hideDistro(pc.ctx)
  assert.deepEqual(
    pc.calls.map(call => call.cmd),
    ['wsl', 'powershell'],
  )
  assert.ok(existsSync(desktop.hiddenMarker(pc.ctx)))
  assert.deepEqual(await desktop.removeStartMenu(pc.ctx), ['Start-menu shortcut Kovo'])
})

test('features: what is missing depends on the Windows build, and an unread answer means everything', async t => {
  const read = (answer: Result) => features.windowsFeatures(context(t, () => answer).ctx)
  const both = [features.WSL_COMPONENT, features.VM_PLATFORM]
  assert.deepEqual((await read(ok('KOVO_BUILD=22631\r\n'))).missing, [features.VM_PLATFORM])
  assert.deepEqual((await read(ok('KOVO_BUILD=19045\r\n'))).missing, both)
  assert.deepEqual(await read(fail(1)), { kind: 'unread', missing: both })

  const version = (answer: Result) => features.wslPackage(context(t, () => answer).ctx)
  assert.equal(await version(fail(1)), 'absent')
  assert.equal(await version(ok('WSL: 0.70.4.0')), 'too_old')
  assert.equal(await version(ok('WSL: 2.6.1.0')), 'usable')

  const inUse = (answer: Result) => features.wslInUse(context(t, () => answer).ctx)
  assert.equal(await inUse(ok('KOVO_LISTED=kovo\r\n')), false)
  assert.equal(await inUse(ok('KOVO_LISTED=kovo\r\nKOVO_LISTED=Ubuntu\r\n')), true)
  assert.equal(await inUse(fail(1)), true, 'unread counts as in use')
})

test('features: the admin step reports the prompt and its exit code; a restart needs consent', async t => {
  const step = async (answer: Result) => {
    const pc = context(t, () => answer)
    const result = await features.elevate(pc.ctx, { features: ['A', 'B'], msi: undefined })
    return { ...pc, result }
  }
  const done = await step(ok('KOVO_ELEVATED_EXIT=3010\r\n'))
  assert.deepEqual(done.result, { kind: 'exited', code: 3010 })
  assert.deepEqual(done.calls[0].args.slice(-2), ['-Features', 'A,B'])
  assert.deepEqual(done.notices, [
    { kind: 'uac_waiting', message: features.UAC_WAITING },
    { kind: 'uac_settled' },
  ])
  assert.deepEqual((await step(ok('KOVO_UAC_DECLINED'))).result, { kind: 'declined' })
  assert.equal((await step(ok(''))).result.kind, 'failed')

  const pc = context(t)
  await assert.rejects(features.restartNow(pc.ctx, {}), TypeError)
  assert.equal(pc.calls.length, 0)
  assert.deepEqual(await features.restartNow(pc.ctx, { consent: true }), { kind: 'restarting' })
  assert.deepEqual(pc.calls[0].args, ['/r', '/t', '0'])
})

test('distro: an earlier disk is found and registered as it is, or left alone when WSL refuses it', async t => {
  const pc = context(t, () => fail(1, 'in use.'))
  assert.equal(await distro.earlierDisk(pc.ctx), 'none')
  const disk = host.distroDisk(pc.ctx)
  mkdirSync(dirname(disk), { recursive: true })
  writeFileSync(disk, 'data')
  assert.equal(await distro.earlierDisk(pc.ctx), 'there')
  const refused = await distro.adoptDistro(pc.ctx)
  assert.equal(refused.kind, 'blocked')
  assert.deepEqual(
    pc.calls.map(call => call.args),
    [['--import-in-place', 'kovo', disk]],
  )
  assert.equal(readFileSync(disk, 'utf8'), 'data')

  const adopted = await distro.adoptDistro(context(t).ctx)
  assert.equal(adopted.kind, 'ready')
  assert.equal(adopted.engine, 'wsl-kovo')
})

test('distro: provisioning needs its marker, and an import refuses a path cmd would re-read', async t => {
  const fix = { title: 'Fix', command: 'kovo setup' }
  const half = context(t)
  const failed = await distro.provisionDistro(half.ctx, fix)
  assert.deepEqual([failed.kind, failed.remediation], ['blocked', [fix]])
  assert.equal(half.calls.length, 1, 'a half-provisioned distro is not started')

  const merge = { image: 'kovo:test', mode: 'merge' } as const
  const refused = context(t)
  assert.equal((await distro.importRepo(refused.ctx, 'C:\\a&b', merge)).kind, 'blocked')
  assert.equal(refused.calls.length, 0)
  const copied = context(t)
  const result = await distro.importRepo(copied.ctx, 'C:\\src\\my app\\', merge)
  assert.equal(result.kind, 'imported')
  assert.match(result.distroPath ?? '', /^\/var\/lib\/kovo\/apps\/my_app-[0-9a-f]{8}$/)
  const pack = copied.calls.find(call => call.cmd === 'tar.exe')
  assert.deepEqual(pack?.args.slice(-3), ['-C', 'C:\\src\\my app', '.'])
})

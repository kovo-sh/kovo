/**
 * A WSL install that waits behind Windows Update / Windows Installer says so in plain words. The elevated
 * enable-wsl.ps1 writes a busy marker; the Windows runtime turns it into a `windows_busy` notice once the permission
 * prompt is approved; the setup runtime job publishes it as its progress label, which `kovo status --json`,
 * `kovo setup --json` and the resume window all read. Only messages change: nothing new times out or gives up.
 * Hermetic: fake exec and file system, temp home; no PowerShell, WSL or network.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'

const windows = (await import('../packages/cli/src/runtime/windows.mjs' as string)) as {
  WINDOWS_BUSY: string
  install: (ctx: Record<string, unknown>) => Promise<{ kind: string }>
}
const jobs = (await import('../packages/cli/src/setup-jobs.mjs' as string)) as {
  runJobTask: (...args: unknown[]) => Promise<void>
  stepJobStatus: (
    home: string,
    state: unknown,
    step: string,
    now: number,
  ) => { kind: string; message: string } | null
}
const ROOT = resolve(import.meta.dirname, '..')

type Notice = { kind: string; message?: string }

function tempHome(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-win-busy-'))
  t.after(() => rmSync(dir, { force: true, recursive: true }))
  return dir
}

/** Let the runtime's marker polls (fake `sleep`) run until `done()`, failing loudly instead of hanging. */
async function until(done: () => boolean) {
  for (let turn = 0; !done(); turn++) {
    if (turn > 10_000) assert.fail('the expected notice never came')
    await new Promise(resolve => setImmediate(resolve))
  }
}

/**
 * A Windows host where the features are off and the elevated step needs a restart (exit 3010). `windowsBusy`: the
 * elevated script writes the busy marker after the prompt is approved, as enable-wsl.ps1 does behind Windows Update.
 */
function fakeHost(t: TestContext, windowsBusy: boolean) {
  const files = new Map<string, string>()
  const notices: Notice[] = []
  const elevated: string[][] = []
  const has = (kind: string) => notices.some(n => n.kind === kind)
  const exec = async (cmd: string, args: string[]) => {
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
    if (cmd === 'docker') return { code: 1, stdout: '', stderr: 'no docker' }
    if (cmd === 'wsl') return ok() // no kovo distro yet; the real WSL package is installed (no MSI)
    if (cmd === 'reg') return ok()
    if (cmd === 'powershell' && args.includes('-Command')) return ok('0') // the two features are off
    const script = args[args.indexOf('-File') + 1] ?? ''
    if (script.endsWith('register-resume.ps1')) return ok()
    assert.ok(script.endsWith('elevate.ps1'), `unexpected powershell ${args.join(' ')}`)
    elevated.push(args)
    files.set(args[args.indexOf('-ApprovedFile') + 1], 'approved')
    await until(() => has('uac_settled'))
    if (windowsBusy) {
      files.set(args[args.indexOf('-BusyFile') + 1], 'busy')
      await until(() => has('windows_busy'))
    }
    return ok('KOVO_UAC_APPROVED\nKOVO_ELEVATED_EXIT=3010\n')
  }
  const fs = {
    mkdir: async () => undefined,
    writeFile: async (path: string, data: string) => void files.set(path, String(data)),
    readFile: async (path: string) => {
      if (!files.has(path)) throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
      return files.get(path)
    },
    rm: async (path: string) => void files.delete(path),
  }
  const home = tempHome(t)
  const ctx = {
    exec,
    fetch: async () => assert.fail('no download'),
    fs,
    homedir: () => home,
    log: () => {},
    interactive: false,
    arch: 'x64',
    notice: (event: Notice) => notices.push(event),
    sleep: () => new Promise(resolve => setImmediate(resolve)),
  }
  return { ctx, files, notices, elevated }
}

test('the WSL install waiting behind Windows Update raises a windows_busy notice after the approval', async t => {
  const host = fakeHost(t, true)
  const result = await windows.install(host.ctx)
  assert.equal(result.kind, 'restart_required')
  assert.deepEqual(
    host.notices.map(n => n.kind),
    ['uac_waiting', 'uac_settled', 'windows_busy'],
  )
  assert.equal(windows.WINDOWS_BUSY, 'Windows is installing updates first; this can take a while')
  const args = host.elevated[0]
  assert.ok(args.includes('-BusyFile'))
  assert.equal(host.files.size, 0, 'the approval and busy markers are removed when the step ends')
})

test('without the busy marker the install never claims Windows is installing updates', async t => {
  const host = fakeHost(t, false)
  const result = await windows.install(host.ctx)
  assert.equal(result.kind, 'restart_required')
  assert.deepEqual(
    host.notices.map(n => n.kind),
    ['uac_waiting', 'uac_settled'],
  )
})

test('the runtime job publishes the windows_busy notice as its plain-words progress label', async t => {
  const home = tempHome(t)
  const seen: (string | undefined)[] = []
  const status = () => jobs.stepJobStatus(home, {}, 'runtime', Date.now())?.message
  const deps = {
    runtime: (ctx: { onRuntimeNotice: (event: Notice) => void }) => ({
      install: async () => {
        ctx.onRuntimeNotice({ kind: 'uac_settled' })
        seen.push(status())
        ctx.onRuntimeNotice({ kind: 'windows_busy' })
        seen.push(status())
        return { kind: 'restart_required', resumeCommand: 'kovo setup --resume' }
      },
    }),
  }
  await jobs.runJobTask({ env: {} }, home, 'runtime', { kind: 'runtime' }, deps, Date.now())
  assert.deepEqual(seen, [
    'Kovo setup is running (step: runtime): finishing the sandbox (step 2 of 2).',
    'Kovo setup is running (step: runtime): Windows is installing updates first; this can take a while (step 2 of 2).',
  ])
})

test('the elevated scripts carry the busy marker from the launcher to the WSL step', () => {
  const elevate = readFileSync(join(ROOT, 'packages/cli/assets/windows/elevate.ps1'), 'utf8')
  const enable = readFileSync(join(ROOT, 'packages/cli/assets/windows/enable-wsl.ps1'), 'utf8')
  assert.match(elevate, /\[Parameter\(Mandatory = \$true\)\]\[string\]\$BusyFile/)
  assert.match(elevate, /'-BusyFile', "`"\$BusyFile`""/)
  assert.match(enable, /\[string\]\$BusyFile = ''/)
  assert.match(enable, /Set-Content -LiteralPath \$BusyFile/)
})

test('the install guide tells the agent to relay the Windows-updates label once', () => {
  const guide = readFileSync(join(ROOT, 'docs', 'llms-install.md'), 'utf8')
  assert.ok(guide.includes(`"${windows.WINDOWS_BUSY}"`))
  assert.match(guide, /tell the user once, in plain words/i)
  assert.match(guide, /do not repeat it on every check/)
})

/**
 * `@kovo-sh/cli` Windows sandbox runtime (`packages/cli/src/runtime/windows.mjs`), hermetic: every process,
 * download and file effect goes through a scripted fake `exec`, a fake `fetch` and a temp-dir home, so no real
 * Docker, WSL, registry, network or home directory is touched.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, existsSync, readFileSync, rmSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const win: any = await import(pathToFileURL(join(PKG_DIR, 'src', 'runtime', 'windows.mjs')).href)

type Call = { cmd: string; args: string[]; opts?: { input?: string; env?: Record<string, string> } }
type Reply = { code: number; stdout?: string; stderr?: string }
type Rule = (c: Call) => Reply | undefined

const utf16 = (s: string) => [...s].map(ch => `${ch}\0`).join('')
const line = (c: Call) => [c.cmd, ...c.args].join(' ')

/** A fake ctx: `rules` answer exec calls first-match-wins; unmatched calls fail with code 1. */
function harness(rules: Rule[], { artifacts = true }: { artifacts?: boolean } = {}) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-win-rt-'))
  const calls: Call[] = []
  const logs: string[] = []
  const notices: string[] = []
  const fetched: string[] = []
  const exec = async (cmd: string, args: string[], opts?: Call['opts']) => {
    const call = { cmd, args, opts }
    calls.push(call)
    for (const rule of rules) {
      const r = rule(call)
      if (r) return { stdout: '', stderr: '', ...r }
    }
    return { code: 1, stdout: '', stderr: 'unscripted' }
  }
  const body = (url: string) => Buffer.from(`artifact:${url}`)
  const pins = (url: string) => {
    for (const group of Object.values(win.PINS) as any[])
      for (const p of Object.values(group) as any[]) if (p.url === url) return p
  }
  const realSha = new Map<string, string>()
  for (const group of Object.values(win.PINS) as any[])
    for (const p of Object.values(group) as any[]) realSha.set(p.url, p.sha256)
  // Re-pin each artifact to our fake bytes' hash for the test, then restore.
  if (artifacts)
    for (const [url] of realSha)
      pins(url).sha256 = createHash('sha256').update(body(url)).digest('hex')
  const fetch = async (url: string) => {
    fetched.push(url)
    const bytes = body(url)
    return {
      ok: true,
      status: 200,
      arrayBuffer: async () =>
        bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length),
    }
  }
  const ctx = {
    exec,
    fetch,
    fs: fsp,
    homedir: () => home,
    log: (l: string) => logs.push(l),
    interactive: false,
    arch: 'x64',
    notice: (n: { kind: string }) => notices.push(n.kind),
    sleep: () => new Promise<void>(r => setImmediate(r)),
  }
  const done = () => {
    for (const [url, sha] of realSha) pins(url).sha256 = sha
    rmSync(home, { recursive: true, force: true })
  }
  return { ctx, calls, logs, notices, fetched, home, done }
}

const match =
  (re: RegExp, reply: Reply): Rule =>
  c =>
    re.test(line(c)) ? reply : undefined
const noDesktop = match(/^docker info/, {
  code: 1,
  stderr: 'error during connect: open //./pipe/docker_engine',
})
const oobe = match(/^reg add .*Lxss \/v OOBEComplete \/t REG_DWORD \/d 1 \/f$/, { code: 0 })
/** The CLI rewrites the distro's launcher from kovo-dockerd-up.sh (stdin), then runs it, on every use. */
const DOCKERD_UP_LINE =
  'wsl -d kovo -u root -- sh -c cat > /usr/local/bin/kovo-dockerd-up.new && chmod 0755 /usr/local/bin/kovo-dockerd-up.new' +
  ' && mv -f /usr/local/bin/kovo-dockerd-up.new /usr/local/bin/kovo-dockerd-up && exec /usr/local/bin/kovo-dockerd-up'
const dockerdUp =
  (reply: Reply): Rule =>
  c =>
    line(c) === DOCKERD_UP_LINE ? reply : undefined

test('Docker Desktop answering docker info is reused without touching WSL', async () => {
  const h = harness([match(/^docker info/, { code: 0, stdout: '27.3.1\n' })])
  try {
    const r = await win.detect(h.ctx)
    assert.equal(r.kind, 'ready')
    assert.equal(r.engine, 'docker-desktop')
    assert.deepEqual(r.composeArgv(['ps']), ['docker', 'compose', 'ps'])
    assert.ok(!h.calls.some(c => c.cmd === 'wsl'), 'no wsl call when Docker Desktop works')
  } finally {
    h.done()
  }
})

test('existing kovo distro with a running dockerd is ready; OOBEComplete is set before the first wsl call', async () => {
  const h = harness([
    noDesktop,
    oobe,
    match(/^wsl --list --quiet$/, { code: 0, stdout: utf16('Ubuntu\r\nkovo\r\n') }),
    dockerdUp({ code: 0 }),
  ])
  try {
    const r = await win.detect(h.ctx)
    assert.equal(r.kind, 'ready')
    assert.equal(r.engine, 'wsl-kovo')
    const firstWsl = h.calls.findIndex(c => c.cmd === 'wsl')
    const oobeAt = h.calls.findIndex(c => c.cmd === 'reg' && c.args.includes('OOBEComplete'))
    assert.ok(oobeAt >= 0 && oobeAt < firstWsl, 'OOBEComplete written before the first wsl call')
  } finally {
    h.done()
  }
})

test('install on an existing kovo distro adds buildx only when it is missing; provisioning installs it', async () => {
  const h = harness([
    noDesktop,
    oobe,
    match(/^wsl --list --quiet$/, { code: 0, stdout: utf16('kovo\r\n') }),
    dockerdUp({ code: 0 }),
    match(/^wsl -d kovo -u root -- sh -c /, { code: 0 }),
  ])
  try {
    const r = await win.install(h.ctx)
    assert.equal(r.kind, 'ready')
    const buildx = h.calls.find(
      c => c.cmd === 'wsl' && c.args.includes('-c') && line(c) !== DOCKERD_UP_LINE,
    )
    assert.equal(
      buildx?.args.at(-1),
      'docker buildx version >/dev/null 2>&1 || apk add --no-cache docker-cli-buildx',
    )
    const provision = readFileSync(
      join(import.meta.dirname, '..', 'packages', 'cli', 'assets', 'windows', 'provision.sh'),
      'utf8',
    )
    assert.match(provision, /^apk add --no-cache docker docker-cli-compose docker-cli-buildx$/m)
  } finally {
    h.done()
  }
})

test('composeArgv runs compose inside the distro and maps Windows drive paths to /mnt', () => {
  assert.deepEqual(
    win.wslComposeArgv(['-f', 'C:\\Users\\Ana B\\.kovo\\docker-compose.yml', 'up', '-d']),
    [
      'wsl',
      '-d',
      'kovo',
      '--',
      'docker',
      'compose',
      '-f',
      '/mnt/c/Users/Ana B/.kovo/docker-compose.yml',
      'up',
      '-d',
    ],
  )
  assert.equal(win.toWslPath('/already/linux'), '/already/linux')
})

test('features off: one elevation enabling features + pinned MSI; dism 3010 -> restart_required with a logon task', async () => {
  const h = harness([
    noDesktop,
    oobe,
    match(/^wsl --list --quiet$/, { code: 1 }),
    match(/^powershell .*Win32_OptionalFeature/, { code: 0, stdout: '0\r\n' }),
    match(/^wsl --version$/, { code: 1 }),
    match(/elevate\.ps1/, { code: 0, stdout: 'KOVO_ELEVATED_EXIT=3010\r\n' }),
    match(/register-resume\.ps1$/, { code: 0 }),
  ])
  try {
    const r = await win.install(h.ctx)
    assert.deepEqual(r, { kind: 'restart_required', resumeCommand: 'kovo setup --resume' })
    const elevations = h.calls.filter(c => /elevate\.ps1/.test(line(c)))
    assert.equal(elevations.length, 1, 'exactly one elevated step')
    assert.deepEqual(
      h.notices,
      ['uac_waiting', 'uac_settled'],
      'setup hears the UAC dialog open and close',
    )
    const args = elevations[0].args
    assert.ok(args.includes('-EnableFeatures'))
    assert.equal(args[args.indexOf('-MsiSha256') + 1], win.PINS.wslMsi.x64.sha256)
    assert.ok(
      existsSync(args[args.indexOf('-MsiPath') + 1]),
      'verified MSI was written before elevation',
    )
    assert.deepEqual(h.fetched, [win.PINS.wslMsi.x64.url])
    // A per-user logon task (no RunOnce, no cmd.exe) opens the branded resume window at every logon.
    const task = h.calls.find(c => /register-resume\.ps1$/.test(line(c)))!
    assert.ok(!h.calls.some(c => c.cmd === 'reg' && c.args.includes('RunOnce')))
    assert.equal(task.opts!.env!.KOVO_TASK_NAME, 'Kovo setup')
    assert.equal(task.opts!.env!.KOVO_LAUNCH_EXE, 'powershell.exe')
    const launch = task.opts!.env!.KOVO_LAUNCH_ARGS
    assert.match(launch, /-WindowStyle Normal -File "[^"]*resume\.ps1"/)
    assert.ok(launch.includes(`-Node "${process.execPath}"`))
    assert.match(launch, /-Cli "[^"]*bin[\\/]kovo\.mjs"/)
    assert.ok(!h.calls.some(c => c.cmd === 'shutdown'), 'never restarts without consent')
  } finally {
    h.done()
  }
})

test('declining the UAC prompt comes back as needs_human, not a crash', async () => {
  const h = harness([
    noDesktop,
    oobe,
    match(/^powershell .*Win32_OptionalFeature/, { code: 0, stdout: '1' }),
    match(/^wsl --version$/, { code: 0 }),
    match(/elevate\.ps1/, { code: 0, stdout: 'KOVO_UAC_DECLINED\r\n' }),
  ])
  try {
    const r = await win.install(h.ctx)
    assert.equal(r.kind, 'needs_human')
    assert.equal(
      r.action,
      'Approve the Windows permission prompt within about 2 minutes of it appearing to turn on virtualization',
    )
    // Windows cancels an unanswered prompt after about 2 minutes: that is not necessarily a "No".
    assert.match(r.reason, /declined or timed out/)
    // The reason is shown to the user verbatim (window, toast): no instructions addressed to the agent.
    assert.match(r.reason, /appears again when setup retries: click Yes within about 2 minutes/)
    assert.doesNotMatch(r.reason, /Tell the user/)
    assert.equal(r.resumeCommand, 'kovo setup --resume')
    assert.deepEqual(h.notices, ['uac_waiting', 'uac_settled'])
    assert.ok(!h.calls.some(c => /register-resume\.ps1/.test(line(c))))
  } finally {
    h.done()
  }
})

test('a tampered download fails closed before anything is written or elevated', async () => {
  const h = harness(
    [
      noDesktop,
      oobe,
      match(/^powershell .*Win32_OptionalFeature/, { code: 0, stdout: '0' }),
      match(/^wsl --version$/, { code: 1 }),
    ],
    { artifacts: false },
  )
  try {
    const r = await win.install(h.ctx)
    assert.equal(r.kind, 'blocked')
    assert.match(r.reason, /SHA-256 mismatch/)
    assert.ok(!h.calls.some(c => /elevate\.ps1/.test(line(c))))
    assert.ok(!existsSync(join(h.home, '.kovo', 'downloads')))
  } finally {
    h.done()
  }
})

test('after restart: no elevation, pinned Alpine imported into ~/.kovo/wsl, provisioned, dockerd ready', async () => {
  const h = harness([
    noDesktop,
    oobe,
    match(/^wsl --list --quiet$/, { code: 0, stdout: utf16('') }),
    match(/^powershell .*Win32_OptionalFeature/, { code: 0, stdout: '2\r\n' }),
    match(/^wsl --version$/, { code: 0, stdout: utf16('WSL version: 3.0.5.0') }),
    match(/^wsl --import kovo /, { code: 0 }),
    c =>
      line(c) === 'wsl -d kovo -u root -- sh -s'
        ? { code: 0, stdout: 'OK: 300 MiB\nKOVO_PROVISIONED\n' }
        : undefined,
    match(/^wsl --terminate kovo$/, { code: 0 }),
    dockerdUp({ code: 0 }),
  ])
  try {
    const r = await win.install(h.ctx)
    assert.equal(r.kind, 'ready')
    assert.equal(r.engine, 'wsl-kovo')
    assert.ok(!h.calls.some(c => /elevate\.ps1/.test(line(c))), 'no UAC after restart')
    const imp = h.calls.find(c => c.args[0] === '--import')!
    assert.deepEqual(imp.args.slice(0, 3), ['--import', 'kovo', join(h.home, '.kovo', 'wsl')])
    assert.ok(imp.args[3].endsWith('alpine-minirootfs-3.25.1-x86_64.tar.gz'))
    const prov = h.calls.find(c => line(c) === 'wsl -d kovo -u root -- sh -s')!
    assert.match(prov.opts!.input!, /apk add --no-cache docker docker-cli-compose/)
    assert.match(
      prov.opts!.input!,
      /"hosts": \["unix:\/\/\/var\/run\/docker\.sock"\]/,
      'engine stays on the unix socket',
    )
    assert.doesNotMatch(prov.opts!.input!, /tcp:\/\//)
  } finally {
    h.done()
  }
})

test('importRepo packs with tar.exe (no cmd.exe re-quoting) and unpacks via wsl --exec; cleanup removes only Kovo-owned state', async () => {
  const h = harness([
    dockerdUp({ code: 0 }),
    match(/^wsl -d kovo -u root -- sh -c rm -rf/, { code: 0 }),
    match(/^tar\.exe -cf /, { code: 0 }),
    match(/^wsl -d kovo -u root --exec tar -xf /, { code: 0 }),
    match(/^wsl --list --quiet$/, { code: 0, stdout: utf16('kovo\r\n') }),
    match(/^wsl --unregister kovo$/, { code: 0 }),
    match(/^schtasks \/delete \/tn Kovo setup \/f$/, { code: 0 }),
    match(/KOVO_SHORTCUT_REMOVED/, { code: 0, stdout: 'KOVO_SHORTCUT_REMOVED\r\n' }),
  ])
  try {
    const r = await win.importRepo(h.ctx, 'C:\\Users\\Jo Smith\\my app\\')
    assert.equal(r.kind, 'imported')
    assert.match(r.distroPath, /^\/var\/lib\/kovo\/apps\/my_app-[0-9a-f]{8}$/)
    assert.ok(!h.calls.some(c => /cmd/i.test(c.cmd)), 'never routed through cmd.exe')
    const pack = h.calls.find(c => c.cmd === 'tar.exe')!
    const archive = pack.args[1]
    assert.match(archive, /repo-import-[0-9a-f]{8}\.tar$/)
    assert.ok(archive.startsWith(join(h.home, '.kovo', 'run')), 'archive lives under ~/.kovo')
    // Each path is ONE argv entry with no embedded quotes: Node's own quoting is the only quoting.
    assert.deepEqual(pack.args, [
      '-cf',
      archive,
      '--exclude=node_modules',
      '-C',
      'C:\\Users\\Jo Smith\\my app',
      '.',
    ])
    const unpack = h.calls.find(c => c.args.includes('--exec'))!
    assert.deepEqual(
      [unpack.cmd, ...unpack.args],
      [
        'wsl',
        '-d',
        'kovo',
        '-u',
        'root',
        '--exec',
        'tar',
        '-xf',
        win.toWslPath(archive),
        '-C',
        r.distroPath,
      ],
    )
    assert.ok(!existsSync(archive), 'the archive is removed after the copy')
    assert.equal(
      (await win.importRepo(h.ctx, 'C:\\x" & calc')).kind,
      'blocked',
      'shell metacharacters refused',
    )

    await fsp.mkdir(join(h.home, '.kovo', 'wsl'), { recursive: true })
    await fsp.mkdir(join(h.home, '.kovo', 'cli'), { recursive: true })
    const c = await win.cleanup(h.ctx)
    assert.equal(c.kind, 'cleaned')
    assert.ok(h.calls.some(x => line(x) === 'wsl --unregister kovo'))
    assert.ok(!existsSync(join(h.home, '.kovo', 'wsl')))
    assert.ok(existsSync(join(h.home, '.kovo', 'cli')), 'leaves non-runtime Kovo state alone')
    assert.ok(c.removed.includes('scheduled task Kovo setup'))
    assert.ok(c.removed.includes('Start-menu shortcut Kovo'))
  } finally {
    h.done()
  }
})

test('a failed repo pack is blocked with tar.exe stderr and leaves no archive behind', async () => {
  const h = harness([
    dockerdUp({ code: 0 }),
    match(/^wsl -d kovo -u root -- sh -c rm -rf/, { code: 0 }),
    match(/^tar\.exe -cf /, { code: 1, stderr: 'tar.exe: could not chdir to C:\\gone' }),
  ])
  try {
    const r = await win.importRepo(h.ctx, 'C:\\gone')
    assert.equal(r.kind, 'blocked')
    assert.match(r.reason, /could not chdir/)
    assert.ok(!h.calls.some(c => c.args.includes('--exec')), 'nothing to unpack')
    assert.deepEqual(await fsp.readdir(join(h.home, '.kovo', 'run')), [])
  } finally {
    h.done()
  }
})

test('dashboard URL and toast text travel via env, never argv; failed toast falls back to a printable line', async () => {
  const secretUrl = 'http://127.0.0.1:8000/?bootstrap=abc123'
  const h = harness([
    match(/Start-Process \$env:KOVO_OPEN_URL/, { code: 0 }),
    match(/notify\.ps1/, { code: 1 }),
  ])
  try {
    assert.deepEqual(await win.openDashboard(h.ctx, secretUrl), { kind: 'opened' })
    const n = await win.notify(h.ctx, 'Kovo is ready', 'Open the dashboard', secretUrl)
    assert.equal(n.kind, 'fallback')
    assert.ok(n.message.includes(secretUrl))
    for (const c of h.calls)
      assert.ok(!c.args.some(a => a.includes('abc123')), `secret on argv: ${line(c)}`)
    assert.equal(h.calls[0].opts!.env!.KOVO_OPEN_URL, secretUrl)
    // Toasts are attributed to the per-user "Kovo" AppUserModelID, not Windows PowerShell.
    assert.equal(h.calls[1].opts!.env!.KOVO_APP_ID, 'Kovo')
    assert.match(h.calls[1].opts!.env!.KOVO_LAUNCH_ARGS, /resume\.ps1/)
    await assert.rejects(win.restartNow(h.ctx, {}), /consent/)
  } finally {
    h.done()
  }
})

test('ensureRunning starts the kovo distro dockerd idempotently (same as detect)', async () => {
  const h = harness([
    noDesktop,
    oobe,
    match(/^wsl --list --quiet$/, { code: 0, stdout: utf16('kovo\r\n') }),
    dockerdUp({ code: 0 }),
  ])
  try {
    const r = await win.ensureRunning(h.ctx)
    assert.equal(r.kind, 'ready')
    assert.equal(r.engine, 'wsl-kovo')
    assert.ok(h.calls.some(c => line(c) === DOCKERD_UP_LINE))
  } finally {
    h.done()
  }
})

test('the resume logon task is deleted by name; a missing task is reported absent, not an error', async () => {
  const h = harness([match(/^schtasks \/delete \/tn Kovo setup \/f$/, { code: 0 })])
  try {
    assert.deepEqual(await win.unregisterResumeTask(h.ctx), { kind: 'removed' })
  } finally {
    h.done()
  }
  const missing = harness([])
  try {
    assert.deepEqual(await win.unregisterResumeTask(missing.ctx), { kind: 'absent' })
  } finally {
    missing.done()
  }
})

test('the Windows assets keep the resume window branded and open, and toasts off the PowerShell identity', async () => {
  const assets = join(PKG_DIR, 'assets', 'windows')
  const resume = await fsp.readFile(join(assets, 'resume.ps1'), 'utf8')
  assert.match(resume, /WindowTitle = 'Kovo setup'/)
  assert.match(resume, /KOVO_SETUP_WINDOW = '1'/)
  assert.match(
    resume,
    /Wait-Close -WhenReady/,
    'stays open on needs_human / error until setup finishes elsewhere',
  )
  // "Later": a Do-Not-Disturb toast may never show, so success also stays open until dismissed; only "now" counts down.
  assert.match(resume, /\.restart\.choice/)
  assert.match(resume, /if \(\$choice -ne 'now'\) \{[^}]*Wait-Close/s)
  const task = await fsp.readFile(join(assets, 'register-resume.ps1'), 'utf8')
  assert.match(task, /-AtLogOn -User \$user/)
  assert.match(task, /-LogonType Interactive -RunLevel Limited/)
  const notify = await fsp.readFile(join(assets, 'notify.ps1'), 'utf8')
  assert.doesNotMatch(notify, /WindowsPowerShell/)
  assert.match(
    notify,
    /9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3/,
    'shortcut carries System.AppUserModel.ID',
  )
  assert.match(notify, /CreateToastNotifier\(\$appId\)/)
})

test('the first toast after creating the shortcut waits for its AppUserModelID and is re-shown if it was dropped', async () => {
  const notify = await fsp.readFile(join(PKG_DIR, 'assets', 'windows', 'notify.ps1'), 'utf8')
  const create = notify.indexOf('[KovoShell.Shortcut]::Create(')
  const wait = notify.indexOf('Get-StartApps')
  const show = notify.indexOf('Show-KovoToast\n')
  assert.ok(
    create > 0 && wait > create && show > wait,
    'shortcut, then registration wait, then the toast',
  )
  assert.match(notify, /\$_\.AppID -eq \$appId/)
  // The retry replaces the same tagged toast: never a duplicate.
  assert.match(notify, /\$toast\.Tag = 'kovo-setup'/)
  assert.match(notify, /if \(\$fresh\) \{[^}]*History\.GetHistory\(\$appId\)/s)
  assert.match(notify, /if \(-not \$delivered\) \{ Show-KovoToast \}/)
})

test('every detect rewrites the distro launcher from kovo-dockerd-up.sh: PATH exported, a dead dockerd restarted', async () => {
  const h = harness([
    noDesktop,
    oobe,
    match(/^wsl --list --quiet$/, { code: 0, stdout: utf16('kovo\r\n') }),
    dockerdUp({ code: 0 }),
  ])
  try {
    assert.equal((await win.detect(h.ctx)).kind, 'ready')
    const assets = join(PKG_DIR, 'assets', 'windows')
    const launcher = await fsp.readFile(join(assets, 'kovo-dockerd-up.sh'), 'utf8')
    const up = h.calls.find(c => line(c) === DOCKERD_UP_LINE)!
    assert.equal(
      up.opts!.input,
      launcher,
      'an existing distro gets the current launcher before it runs',
    )
    // The WSL boot command runs without PATH: dockerd then cannot find docker-proxy.
    const path = launcher.indexOf(
      'export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
    )
    assert.ok(
      path > 0 && path < launcher.indexOf('docker info'),
      'PATH is exported before anything runs',
    )
    // pgrep is re-checked inside the wait loop, so a dockerd that died after the first check is started again.
    const loop = launcher.slice(launcher.indexOf('while '), launcher.indexOf('done'))
    assert.match(loop, /if ! pgrep -x dockerd >\/dev\/null 2>&1; then\s+setsid dockerd /)
    // One launcher: provisioning only wires it as the boot command; the CLI installs it.
    const provision = await fsp.readFile(join(assets, 'provision.sh'), 'utf8')
    assert.doesNotMatch(provision, /setsid dockerd/)
    assert.match(provision, /command = \/usr\/local\/bin\/kovo-dockerd-up/)
  } finally {
    h.done()
  }
})

test('a dockerd failure leads with the dockerd log, not wsl.exe notices such as nested virtualization', async () => {
  const stderr =
    'wsl: Nested virtualization is not supported on this machine.\r\n' +
    'dockerd did not become ready within 60s; last log lines:\nfailed to start daemon: iptables not found'
  const h = harness([
    noDesktop,
    oobe,
    match(/^wsl --list --quiet$/, { code: 0, stdout: utf16('kovo\r\n') }),
    c => (line(c) === DOCKERD_UP_LINE ? { code: 1, stderr: utf16(stderr) } : undefined),
  ])
  try {
    const r = await win.detect(h.ctx)
    assert.equal(r.kind, 'blocked')
    assert.match(
      r.reason,
      /^The Docker engine in the Kovo WSL distro did not start\. Engine log: dockerd did not become ready/,
    )
    assert.match(r.reason, /iptables not found/)
    assert.doesNotMatch(r.reason, /Nested virtualization/)
    // The setup log keeps wsl.exe's full output for diagnosis.
    assert.ok(h.logs.some(l => /Nested virtualization/.test(l)))
  } finally {
    h.done()
  }
})

test('a dockerd that does not start is only ever a retry; a repeated failure names uninstall in the message alone', async () => {
  const replies = [
    {
      code: 1,
      stderr: utf16(
        'dockerd did not become ready within 60s; last log lines:\ninvalid userland-proxy-path',
      ),
    },
    { code: 1, stderr: 'dockerd did not become ready within 60s' },
    { code: 0 },
    { code: 1, stderr: 'dockerd did not become ready within 60s' },
  ]
  const h = harness([
    noDesktop,
    oobe,
    match(/^wsl --list --quiet$/, { code: 0, stdout: utf16('kovo\r\n') }),
    c => (line(c) === DOCKERD_UP_LINE ? replies.shift() : undefined),
  ])
  try {
    const first = await win.detect(h.ctx)
    assert.equal(first.kind, 'blocked')
    assert.match(
      first.reason,
      /did not start\. Engine log: dockerd did not become ready.*invalid userland-proxy-path\./s,
    )
    assert.deepEqual(
      first.remediation.map((r: { command: string }) => r.command),
      ['kovo setup --json'],
    )
    const second = await win.detect(h.ctx)
    assert.match(second.reason, /did not start again/)
    // The log is its own sentence: it never runs into the uninstall hint.
    assert.match(
      second.reason,
      /Engine log: dockerd did not become ready within 60s\. If it keeps failing/,
    )
    assert.doesNotMatch(first.reason, /uninstall/)
    assert.match(second.reason, /uninstalling Kovo \(kovo uninstall\) and installing it again/)
    assert.deepEqual(
      second.remediation.map((r: { command: string }) => r.command),
      ['kovo setup --json'],
    )
    assert.equal((await win.detect(h.ctx)).kind, 'ready')
    // A success resets the count: the next failure is a first one again (a retry only).
    const after = await win.detect(h.ctx)
    assert.deepEqual(
      after.remediation.map((r: { command: string }) => r.command),
      ['kovo setup --json'],
    )
  } finally {
    h.done()
  }
})

test('the UAC dialog settles as soon as the user approves it, while the elevated step still runs', async () => {
  let settledBeforeExit = false
  const h = harness([
    noDesktop,
    oobe,
    match(/^powershell .*Win32_OptionalFeature/, { code: 0, stdout: '0\r\n' }),
    match(/^wsl --version$/, { code: 0 }),
    match(/register-resume\.ps1$/, { code: 0 }),
  ])
  // elevate.ps1 writes the approval marker right after "Yes"; dism + the MSI then take minutes.
  const exec = h.ctx.exec
  h.ctx.exec = async (cmd: string, args: string[], opts?: Call['opts']) => {
    if (!args.some(a => a.endsWith('elevate.ps1'))) return exec(cmd, args, opts)
    h.calls.push({ cmd, args, opts })
    await fsp.writeFile(args[args.indexOf('-ApprovedFile') + 1], 'approved')
    for (let i = 0; i < 1000 && !h.notices.includes('uac_settled'); i++)
      await new Promise(r => setImmediate(r))
    settledBeforeExit = h.notices.includes('uac_settled')
    return { code: 0, stdout: 'KOVO_UAC_APPROVED\r\nKOVO_ELEVATED_EXIT=3010\r\n', stderr: '' }
  }
  try {
    assert.equal((await win.install(h.ctx)).kind, 'restart_required')
    assert.ok(settledBeforeExit, 'uac_settled is sent while the elevated helper still runs')
    assert.deepEqual(h.notices, ['uac_waiting', 'uac_settled'], 'settled exactly once')
    assert.ok(
      !existsSync(join(h.home, '.kovo', 'run', 'uac-approved')),
      'the marker is removed afterwards',
    )
    const elevate = await fsp.readFile(join(PKG_DIR, 'assets', 'windows', 'elevate.ps1'), 'utf8')
    const start = elevate.match(/\$p = Start-Process [^\n]*/)![0]
    assert.doesNotMatch(start, /-Wait\b/, 'Start-Process returns at "Yes"')
    const marker = elevate.indexOf('Set-Content -LiteralPath $ApprovedFile')
    assert.ok(
      marker > 0 && marker < elevate.indexOf('$p.WaitForExit()'),
      'approval is written before the wait',
    )
  } finally {
    h.done()
  }
})

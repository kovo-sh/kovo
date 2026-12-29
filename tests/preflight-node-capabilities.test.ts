/**
 * Per-node capability preflight (Rung-1, real processes, loopback only, < 5s).
 *
 * Spawns the actual `scripts/preflight-node-capabilities.ts` (`--no-docker`: the shared-plane and scratch-spill legs
 * still run the production writers under umask 0077, the browser leg launches the real Playwright headless shell
 * against an ephemeral 127.0.0.1 server when it is installed) and pins the fail-closed codes: a missing browser
 * executable => PLAYWRIGHT_MISSING, a 0600 file in an audited shared plane => SHARED_MOUNT_UNREADABLE.
 *
 * Also drives `scripts/sync-warm-farm.sh --browser-parity / --preflight` end to end through a local ssh shim (a fake
 * node home) and the real rsync: a node lacking the pinned `chromium_headless_shell-<rev>` receives it from the local
 * Playwright cache, a failing node preflight fails the sync closed, and a node with no browser anywhere is refused.
 * The Docker-enabled preflight leg runs against a `docker` PATH shim (image present / absent), the per-run FS sentinel
 * is pinned 0444 under umask 0077, and `scripts/dev-bootstrap.sh` runs end to end against PATH shims + stub scripts,
 * once against the real preflight: a fresh checkout's bootstrap must install `worker/node_modules` before the
 * preflight's WORKER_DEPS_MISSING gate (pmr-38729197b9e2).
 *
 * Defensive QA verification only: temp dirs, benign canary contents, no external network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { mintLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { readNodePin } from '../scripts/lib/node-runtime-pin.mts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const { REMOTE_PATH_PREFIX } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/pool-scheduler.mjs')).href
)) as { REMOTE_PATH_PREFIX: string }
const PREFLIGHT = join(REPO_ROOT, 'scripts/preflight-node-capabilities.ts')
const SYNC_SH = join(REPO_ROOT, 'scripts/sync-warm-farm.sh')

interface CheckRow {
  status: 'pass' | 'fail' | 'skipped' | 'drift'
  reason?: string
  node?: string
  code?: string
  detail?: string
  umask?: string
  executable?: string
  git?: string | null
  min?: string
}
interface Report {
  schema: string
  ok: boolean
  codes: string[]
  checks: Record<
    'shared' | 'scratch' | 'browser' | 'node' | 'nodePin' | 'git' | 'snapshotHost',
    CheckRow
  >
  cleanupError: string | null
}

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function runPreflight(
  t: TestContext,
  args: string[],
  docker: { pathPrefix: string } | null = null,
  pathPrefix: string | null = docker?.pathPrefix ?? null,
  extra: { env?: Record<string, string | undefined>; nodeArgs?: string[] } = {},
): { status: number | null; report: Report; scratch: string } {
  const scratch = tempDir(t, 'kovo-preflight-test-')
  const dockerArgs = docker ? [] : ['--no-docker']
  const argv = [...(extra.nodeArgs ?? []), PREFLIGHT, '--json', ...dockerArgs, ...args]
  const r = spawnSync(process.execPath, argv, {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      KOVO_TMPDIR: scratch,
      ...(pathPrefix ? { PATH: `${pathPrefix}:${process.env.PATH}` } : {}),
      ...extra.env,
    },
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.equal(r.stderr, '', r.stderr)
  const report = JSON.parse(r.stdout.trim().split('\n').pop() ?? '') as Report
  assert.equal(report.schema, 'kovo.preflight-node-capabilities/v1')
  return { status: r.status, report, scratch }
}

const headlessShellDir = (): string =>
  spawnSync(process.execPath, [PREFLIGHT, '--print-headless-shell-dir'], {
    encoding: 'utf8',
  }).stdout.trim()

const gitMin = (): string =>
  spawnSync(process.execPath, [PREFLIGHT, '--print-git-min'], { encoding: 'utf8' }).stdout.trim()

function browserInstalled(): boolean {
  const root =
    process.env.PLAYWRIGHT_BROWSERS_PATH?.trim() || join(homedir(), '.cache', 'ms-playwright')
  const dir = join(root, headlessShellDir())
  return (
    existsSync(dir) && readdirSync(dir).some(n => existsSync(join(dir, n, 'chrome-headless-shell')))
  )
}

describe('preflight-node-capabilities.ts', () => {
  test('PASS: umask-0077 shared plane + host spill readable by uid 10001, real headless browser on loopback', t => {
    const withBrowser = browserInstalled()
    if (!withBrowser)
      t.diagnostic('chromium_headless_shell not installed: browser leg run with --no-browser')
    const { status, report, scratch } = runPreflight(t, withBrowser ? [] : ['--no-browser'])
    assert.equal(status, 0, JSON.stringify(report))
    assert.deepEqual(report.codes, [])
    assert.equal(report.checks.shared.status, 'pass')
    assert.equal(report.checks.scratch.status, 'pass')
    assert.equal(report.checks.browser.status, withBrowser ? 'pass' : 'skipped')
    if (withBrowser) assert.match(report.checks.browser.executable ?? '', /chrome-headless-shell$/)
    assert.equal(report.checks.node.status, 'pass')
    assert.match(report.checks.node.umask ?? '', /^0[0-7]{3}$/)
    assert.equal(report.checks.git.status, 'pass')
    assert.equal(report.checks.git.min, gitMin())
    assert.match(report.checks.git.git ?? '', /^\d+\.\d+/)
    assert.equal(report.cleanupError, null)
    assert.deepEqual(readdirSync(scratch), [], 'probe run root removed')
  })

  test('fail closed: a missing --playwright-exec is PLAYWRIGHT_MISSING (exit 1), other checks still reported', t => {
    const { status, report } = runPreflight(t, ['--playwright-exec', '/nonexistent/chrome'])
    assert.equal(status, 1)
    assert.equal(report.ok, false)
    assert.deepEqual(report.codes, ['PLAYWRIGHT_MISSING'])
    assert.match(report.checks.browser.detail ?? '', /\/nonexistent\/chrome/)
    assert.equal(report.checks.shared.status, 'pass')
  })

  test('fail closed: a 0600 file in an audited shared plane is SHARED_MOUNT_UNREADABLE (exit 1)', t => {
    if (process.getuid?.() === 10001)
      return t.skip('host runs as the container uid: owner bits grant the read')
    const plane = tempDir(t, 'kovo-preflight-plane-')
    chmodSync(plane, 0o755)
    writeFileSync(join(plane, 'repo-tree.md'), '# tree\n', { mode: 0o644 })
    chmodSync(join(plane, 'repo-tree.md'), 0o644)
    writeFileSync(join(plane, 'repo-files.txt'), 'src/index.ts\n')
    chmodSync(join(plane, 'repo-files.txt'), 0o600)
    const { status, report } = runPreflight(t, ['--no-browser', '--shared-check-dir', plane])
    assert.equal(status, 1)
    assert.deepEqual(report.codes, ['SHARED_MOUNT_UNREADABLE'])
    assert.match(report.checks.shared.detail ?? '', /audit: .*repo-files\.txt \(mode 0600 /)
    assert.doesNotMatch(report.checks.shared.detail ?? '', /repo-tree\.md/)
  })

  test('Docker leg: worker image present -> container read + spill round-trip + tool probe use hardened run flags', t => {
    const bin = tempDir(t, 'kovo-preflight-docker-')
    const log = join(bin, 'docker.log')
    writeFileSync(
      join(bin, 'docker'),
      [
        '#!/bin/sh',
        `echo "$*" >> ${JSON.stringify(log)}`,
        'if [ "$1 $2" = "image inspect" ]; then echo sha256:feedface; exit 0; fi',
        'case "$*" in *"command -v"*) printf "rg\\njq\\n" ;; esac',
        'exit 0',
        '',
      ].join('\n'),
      { mode: 0o755 },
    )
    const { status, report } = runPreflight(t, ['--no-browser'], { pathPrefix: bin })
    assert.equal(status, 0, JSON.stringify(report))
    assert.deepEqual(report.codes, [])
    const checks = report.checks as Record<string, CheckRow & Record<string, unknown>>
    assert.equal(checks.shared!.container, 'read')
    assert.equal(checks.scratch!.container, 'round-trip')
    assert.equal(checks.node!.imageId, 'sha256:feedface')
    assert.deepEqual(checks.node!.tools, { rg: true, jq: true, curl: false })
    const runs = readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .filter(l => l.startsWith('run '))
    assert.equal(runs.length, 4, 'shared cat + scratch write + spill read + tool probe')
    for (const r of runs) {
      assert.match(r, /--pull never --network none --user 10001:10001 /)
      assert.match(r, /--read-only --cap-drop ALL --security-opt no-new-privileges /)
    }
  })

  test('Docker leg: worker image absent fails closed as WORKER_IMAGE_MISSING; container legs report the skip', t => {
    const bin = tempDir(t, 'kovo-preflight-docker-')
    writeFileSync(
      join(bin, 'docker'),
      '#!/bin/sh\necho "Error: No such image: kovo-worker:v4" >&2\nexit 1\n',
      { mode: 0o755 },
    )
    const { status, report } = runPreflight(t, ['--no-browser'], { pathPrefix: bin })
    assert.equal(status, 1)
    assert.deepEqual(report.codes, ['WORKER_IMAGE_MISSING'])
    assert.match(report.checks.node.detail ?? '', /kovo-worker:v4: Error: No such image/)
    assert.equal(report.checks.shared.status, 'skipped')
    const scratch = report.checks.scratch as CheckRow & { container?: string }
    assert.equal(scratch.container, 'skipped (worker image missing)')
  })

  test('fail closed: git below --print-git-min (or unparseable) is GIT_BELOW_FLOOR (exit 1), others still pass', t => {
    assert.match(gitMin(), /^\d+\.\d+\.\d+$/)
    const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
    for (const [banner, detail] of [
      ['git version 2.47.9', /git 2\.47\.9 < \d+\.\d+\.\d+; remediation: upgrade git/],
      ['not-a-git-banner', /unparseable git --version: not-a-git-banner/],
    ] as const) {
      const bin = tempDir(t, 'kovo-preflight-git-')
      writeFileSync(
        join(bin, 'git'),
        `#!/bin/sh\n[ "$1" = --version ] && { echo ${JSON.stringify(banner)}; exit 0; }\nexec ${JSON.stringify(realGit)} "$@"\n`,
        { mode: 0o755 },
      )
      const { status, report } = runPreflight(t, ['--no-browser'], null, bin)
      assert.equal(status, 1, JSON.stringify(report))
      assert.deepEqual(report.codes, ['GIT_BELOW_FLOOR'])
      assert.match(report.checks.git.detail ?? '', detail)
      assert.equal(report.checks.node.status, 'pass')
      assert.equal(report.checks.shared.status, 'pass')
    }
  })

  test('FS sentinel read file stays 0444 under umask 0077 (container uid can read the canary)', t => {
    const base = tempDir(t, 'kovo-sentinel-umask-')
    const prev = process.umask(0o077)
    let mount: ReturnType<typeof mintLabFsSentinel>
    try {
      mount = mintLabFsSentinel({ baseDir: base })
    } finally {
      process.umask(prev)
    }
    assert.equal(statSync(join(mount.hostDir, 'read')).mode & 0o777, 0o444)
    assert.equal(statSync(join(mount.hostDir, 'write')).mode & 0o777, 0o777)
    assert.equal(readFileSync(join(mount.hostDir, 'read'), 'utf8'), `${mount.readSecret}\n`)
  })

  test('node pin: the pinned runtime passes; off the pin a pool / train host fails closed, GitHub Actions only warns', t => {
    const pinned = `v${readNodePin()}`
    // The test runner itself runs the pin (gate runners select it via prefer-mise-node.sh).
    const on = runPreflight(t, ['--no-browser'], null, null, { env: { GITHUB_ACTIONS: undefined } })
    assert.equal(on.report.checks.nodePin.status, 'pass', JSON.stringify(on.report.checks.nodePin))
    assert.equal(on.report.checks.nodePin.node, pinned)
    // A real preflight process whose `process.version` is off the pin (the devbox-on-another-node drift).
    const offPin = [
      '--import',
      'data:text/javascript,Object.defineProperty(process,"version",{value:"v1.2.3"})',
    ]
    const noInstall = tempDir(t, 'kovo-preflight-mise-empty-')
    const withInstall = tempDir(t, 'kovo-preflight-mise-')
    const bin = join(withInstall, 'installs', 'node', pinned.slice(1), 'bin')
    mkdirSync(bin, { recursive: true })
    writeFileSync(join(bin, 'node'), '#!/bin/sh\nexit 0\n')
    chmodSync(join(bin, 'node'), 0o755)
    const run = (miseDir: string, githubActions: string | undefined) =>
      runPreflight(t, ['--no-browser'], null, null, {
        env: { MISE_DATA_DIR: miseDir, GITHUB_ACTIONS: githubActions },
        nodeArgs: offPin,
      })
    const missing = run(noInstall, undefined)
    assert.equal(missing.status, 1)
    assert.deepEqual(missing.report.codes, ['NODE_RUNTIME_PIN_MISSING'])
    assert.match(
      missing.report.checks.nodePin.detail ?? '',
      /running=v1\.2\.3 pinned=v\d+\.\d+\.\d+ /,
    )
    const mismatch = run(withInstall, undefined)
    assert.equal(mismatch.status, 1)
    assert.deepEqual(mismatch.report.codes, ['NODE_RUNTIME_MISMATCH'])
    for (const miseDir of [noInstall, withInstall]) {
      const ci = run(miseDir, 'true')
      assert.equal(ci.status, 0, JSON.stringify(ci.report))
      assert.deepEqual(ci.report.codes, [])
      assert.equal(ci.report.checks.nodePin.status, 'drift')
      assert.equal(ci.report.checks.nodePin.reason, 'pin_unenforced')
    }
  })

  test('--require-kvm: a node without snapshot artifacts fails closed; without the flag it only drifts', t => {
    const env = { HOME: tempDir(t, 'kovo-preflight-home-') }
    const advisory = runPreflight(t, ['--no-browser'], null, null, { env }).report
    assert.equal(advisory.checks.snapshotHost.status, 'drift')
    assert.ok(!advisory.codes.some(code => code.startsWith('SNAPSHOT_HOST')), advisory.codes.join())
    const required = runPreflight(t, ['--no-browser', '--require-kvm'], null, null, { env })
    assert.equal(required.status, 1)
    const { snapshotHost } = required.report.checks
    assert.deepEqual([snapshotHost.status, snapshotHost.code], ['fail', 'SNAPSHOT_HOST_REQUIRED'])
    assert.ok(required.report.codes.includes('SNAPSHOT_HOST_REQUIRED'))
    assert.equal(
      snapshotHost.detail,
      advisory.checks.snapshotHost.detail,
      'and says what is missing',
    )
  })

  test('usage errors exit 2', () => {
    for (const bad of [['--bogus'], ['--playwright-exec'], ['--shared-check-dir', '--json']]) {
      const r = spawnSync(process.execPath, [PREFLIGHT, ...bad], { encoding: 'utf8' })
      assert.equal(r.status, 2, bad.join(' '))
      assert.match(r.stderr, /usage: /)
    }
  })
})

const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/** Process env without a host PLAYWRIGHT_BROWSERS_PATH: each test sets the coordinator / node browser roots itself. */
function envWithoutBrowsersPath(): NodeJS.ProcessEnv {
  const env = { ...process.env }
  delete env.PLAYWRIGHT_BROWSERS_PATH
  return env
}

/**
 * Local "node": an ssh shim (drops options, runs the command under FAKE_HOME with the node's PLAYWRIGHT_BROWSERS_PATH =
 * FAKE_NODE_PBP when set), an `npx` shim on the node's `$HOME/.local/bin` (reached only through the script's remote
 * PATH prefix; FAKE_NPX=install materialises the pinned shell, anything else fails) + a local Playwright cache.
 */
function farmNode(t: TestContext) {
  const root = tempDir(t, 'kovo-preflight-farm-')
  const [bin, nodeHome, localHome, local] = ['bin', 'node-home', 'local-home', 'local'].map(d =>
    join(root, d),
  )
  for (const d of [bin, nodeHome, localHome, local]) mkdirSync(d!, { recursive: true })
  writeFileSync(
    join(bin!, 'ssh'),
    [
      '#!/usr/bin/env bash',
      'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done',
      'shift',
      'unset PLAYWRIGHT_BROWSERS_PATH',
      '[ -n "${FAKE_NODE_PBP:-}" ] && export PLAYWRIGHT_BROWSERS_PATH="$FAKE_NODE_PBP"',
      'cd "$FAKE_HOME" && HOME="$FAKE_HOME" exec bash -c "$*"',
      '',
    ].join('\n'),
    { mode: 0o755 },
  )
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
    assert.equal(r.status, 0, r.stderr)
  }
  git(local!, 'init', '-q', '-b', 'main')
  // Stub node-side preflight (the real one needs the full checkout): its verdict comes from FAKE_PREFLIGHT_OK.
  mkdirSync(join(local!, 'scripts'))
  writeFileSync(
    join(local!, 'scripts', 'preflight-node-capabilities.ts'),
    "const ok = process.env.FAKE_PREFLIGHT_OK === '1'\n" +
      "console.log(JSON.stringify({ schema: 'kovo.preflight-node-capabilities/v1', ok, " +
      "codes: ok ? [] : ['SHARED_MOUNT_UNREADABLE', 'PLAYWRIGHT_MISSING'] }))\n" +
      'process.exitCode = ok ? 0 : 1\n',
  )
  // Stub node-side one-container runtime smoke (`--host local --json`): its verdict comes from FAKE_SMOKE_OK.
  writeFileSync(
    join(local!, 'scripts', 'kovo-runtime-smoke.mts'),
    "const ok = process.env.FAKE_SMOKE_OK !== '0'\n" +
      "console.log(JSON.stringify({ ok, runtime: 'podman', image: 'kovo-worker:v4', elapsedMs: 1, " +
      "...(ok ? {} : { reason: 'WORKER_IMAGE_MISSING: absent' }) }))\n" +
      'process.exitCode = ok ? 0 : 1\n',
  )
  git(local!, 'add', '-A')
  git(local!, 'commit', '-q', '-m', 'a')
  const remote = join(nodeHome!, 'guardian-lab', 'repo')
  mkdirSync(dirname(remote), { recursive: true })
  git(root, 'clone', '-q', local!, remote)
  const hsDir = headlessShellDir()
  assert.match(hsDir, /^chromium_headless_shell-\w+$/)
  const localShell = join(
    localHome!,
    '.cache',
    'ms-playwright',
    hsDir,
    'chrome-headless-shell-linux64',
  )
  mkdirSync(localShell, { recursive: true })
  writeFileSync(join(localShell, 'chrome-headless-shell'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
  const nodeBin = join(nodeHome!, '.local', 'bin')
  mkdirSync(nodeBin, { recursive: true })
  const npxLog = join(root, 'npx.log')
  writeFileSync(
    join(nodeBin, 'npx'),
    [
      '#!/bin/sh',
      `echo "$(basename "$PWD"): $*" >> ${JSON.stringify(npxLog)}`,
      '[ "${FAKE_NPX:-}" = install ] || { echo "npm error could not determine executable to run" >&2; exit 1; }',
      `d="\${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}/${hsDir}/chrome-headless-shell-linux64"`,
      'mkdir -p "$d" && printf "#!/bin/sh\\nexit 0\\n" > "$d/chrome-headless-shell" && chmod 755 "$d/chrome-headless-shell"',
      '',
    ].join('\n'),
    { mode: 0o755 },
  )
  const sync = (env: Record<string, string>, ...args: string[]) =>
    spawnSync('bash', [env.SYNC_SH ?? SYNC_SH, '--host', 'node-a', ...args], {
      cwd: local,
      env: {
        ...envWithoutBrowsersPath(),
        ...GIT_ENV,
        HOME: localHome,
        KOVO_SSH_BIN: join(bin!, 'ssh'),
        FAKE_HOME: nodeHome,
        KOVO_TMPDIR: join(root, 'scratch'),
        KOVO_WARM_FARM_HOST: '',
        // The runtime smoke records its verdict into the state dir (hermetic).
        KOVO_STATE_DIR: join(root, 'state'),
        ...env,
      },
      encoding: 'utf8',
      timeout: 30_000,
    })
  const nodeBrowserDir = join(nodeHome!, '.cache', 'ms-playwright', hsDir)
  return {
    root: root!,
    sync,
    hsDir,
    nodeHome: nodeHome!,
    nodeBin,
    nodeBrowserDir,
    npxCalls: () => (existsSync(npxLog) ? readFileSync(npxLog, 'utf8').trim().split('\n') : []),
    localBrowserRoot: join(localHome!, '.cache', 'ms-playwright'),
  }
}

const SHELL_SUFFIX = join('chrome-headless-shell-linux64', 'chrome-headless-shell')
const LOCAL_ARCH = spawnSync('uname', ['-m'], { encoding: 'utf8' }).stdout.trim()

describe(
  'sync-warm-farm.sh --browser-parity / --preflight',
  { skip: spawnSync('rsync', ['--version']).status !== 0 },
  () => {
    test('missing node browser is rsynced from the local cache; node preflight verdict gates the exit', t => {
      const f = farmNode(t)
      const first = f.sync({ FAKE_PREFLIGHT_OK: '1' }, '--preflight')
      assert.equal(first.status, 0, first.stdout + first.stderr)
      assert.deepEqual(first.stdout.trim().split('\n'), [
        first.stdout.split('\n')[0],
        `sync-warm-farm: BROWSER_SYNCED host=node-a dir=${f.hsDir} source=local-ms-playwright`,
        'sync-warm-farm: RUNTIME_SMOKE_OK host=node-a runtime=podman',
        'sync-warm-farm: PREFLIGHT_OK host=node-a',
      ])
      const ledger = JSON.parse(
        readFileSync(join(f.root, 'state', 'runtime-smoke-records.json'), 'utf8'),
      )
      assert.equal(
        ledger.nodes['node-a'].result.ok,
        true,
        'the passing smoke is recorded for placement',
      )
      assert.match(first.stdout, /^sync-warm-farm: ALREADY_SYNCED host=node-a ref=main /)
      const shipped = join(f.nodeBrowserDir, SHELL_SUFFIX)
      assert.ok(statSync(shipped).mode & 0o100, 'shipped headless shell stays executable')
      assert.deepEqual(f.npxCalls(), [], 'matching arch + local cache never installs on the node')

      const failing = f.sync({ FAKE_PREFLIGHT_OK: '0' }, '--preflight')
      assert.equal(failing.status, 1, failing.stdout + failing.stderr)
      assert.match(
        failing.stdout,
        new RegExp(`^sync-warm-farm: BROWSER_OK host=node-a dir=${f.hsDir}$`, 'm'),
      )
      assert.match(
        failing.stdout,
        /^sync-warm-farm: PREFLIGHT_FAILED host=node-a rc=1 codes=SHARED_MOUNT_UNREADABLE,PLAYWRIGHT_MISSING$/m,
      )
      const smokeFail = f.sync({ FAKE_PREFLIGHT_OK: '1', FAKE_SMOKE_OK: '0' }, '--preflight')
      assert.equal(smokeFail.status, 1, smokeFail.stdout + smokeFail.stderr)
      assert.match(
        smokeFail.stdout,
        /^sync-warm-farm: RUNTIME_SMOKE_FAILED host=node-a rc=1 reason=WORKER_IMAGE_MISSING:_absent$/m,
      )
      assert.doesNotMatch(
        smokeFail.stdout,
        /PREFLIGHT_OK/,
        'a failed smoke never ends in PREFLIGHT_OK',
      )
      const failed = JSON.parse(
        readFileSync(join(f.root, 'state', 'runtime-smoke-records.json'), 'utf8'),
      )
      assert.equal(failed.nodes['node-a'].result.ok, false, 'a failed smoke is recorded too')
    })

    test('PLAYWRIGHT_BROWSERS_PATH is honoured on both ends: rsync from the custom local root into the node root', t => {
      const f = farmNode(t)
      const localRoot = join(f.root, 'custom-local-pw')
      mkdirSync(localRoot)
      spawnSync('mv', [join(f.localBrowserRoot, f.hsDir), localRoot])
      const nodeRoot = join(f.nodeHome, 'custom-node-pw')
      const r = f.sync(
        { PLAYWRIGHT_BROWSERS_PATH: localRoot, FAKE_NODE_PBP: nodeRoot },
        '--browser-parity',
      )
      assert.equal(r.status, 0, r.stdout + r.stderr)
      assert.match(r.stdout, /BROWSER_SYNCED host=node-a dir=\S+ source=local-ms-playwright$/m)
      assert.ok(statSync(join(nodeRoot, f.hsDir, SHELL_SUFFIX)).mode & 0o100)
      assert.ok(!existsSync(f.nodeBrowserDir), 'default node cache untouched')
    })

    test('coordinator without the cache: the node installs natively from its checkout via the remote PATH prefix', t => {
      const f = farmNode(t)
      rmSync(f.localBrowserRoot, { recursive: true, force: true })
      const r = f.sync({ FAKE_PREFLIGHT_OK: '1', FAKE_NPX: 'install' }, '--preflight')
      assert.equal(r.status, 0, r.stdout + r.stderr)
      assert.match(
        r.stdout,
        new RegExp(
          `^sync-warm-farm: BROWSER_SYNCED host=node-a dir=${f.hsDir} source=node-playwright-install via=absent-locally$`,
          'm',
        ),
      )
      assert.match(r.stdout, /^sync-warm-farm: PREFLIGHT_OK host=node-a$/m)
      assert.deepEqual(f.npxCalls(), [
        'repo: --no-install playwright install chromium-headless-shell',
      ])
      assert.ok(statSync(join(f.nodeBrowserDir, SHELL_SUFFIX)).mode & 0o100)
    })

    test('architecture mismatch never rsyncs a foreign binary: the node installs natively instead', t => {
      const f = farmNode(t)
      const foreign = LOCAL_ARCH === 'aarch64' ? 'x86_64' : 'aarch64'
      writeFileSync(join(f.nodeBin, 'uname'), `#!/bin/sh\necho ${foreign}\n`, { mode: 0o755 })
      const r = f.sync({ FAKE_NPX: 'install' }, '--browser-parity')
      assert.equal(r.status, 0, r.stdout + r.stderr)
      assert.match(
        r.stdout,
        new RegExp(
          `source=node-playwright-install via=arch-mismatch:${LOCAL_ARCH}:${foreign}$`,
          'm',
        ),
      )
      assert.equal(f.npxCalls().length, 1)
    })

    test('browser absent on the node and locally with a failing node install fails closed before any preflight', t => {
      const f = farmNode(t)
      rmSync(f.localBrowserRoot, { recursive: true, force: true })
      const r = f.sync({ FAKE_PREFLIGHT_OK: '1' }, '--preflight')
      assert.equal(r.status, 1, r.stdout + r.stderr)
      assert.match(
        r.stdout,
        new RegExp(
          `^sync-warm-farm: BROWSER_MISSING host=node-a dir=${f.hsDir} reason=node-install-failed via=absent-locally ` +
            'rc=1 stderr=npm_error_could_not_determine_executable_to_run$',
          'm',
        ),
      )
      assert.doesNotMatch(r.stdout, /PREFLIGHT_/)
      assert.ok(!existsSync(join(f.nodeBrowserDir, SHELL_SUFFIX)))
      const plain = f.sync({})
      assert.equal(plain.status, 0, 'without the opt-in flags the sync never checks browsers')
      assert.equal(plain.stdout.trim().split('\n').length, 1)
    })

    test('an unresolvable local revision surfaces the --print-headless-shell-dir stderr', t => {
      const f = farmNode(t)
      const scripts = join(f.root, 'copy', 'scripts')
      mkdirSync(scripts, { recursive: true })
      copyFileSync(SYNC_SH, join(scripts, 'sync-warm-farm.sh'))
      mkdirSync(join(scripts, 'lib'))
      copyFileSync(
        join(REPO_ROOT, 'scripts/lib/remote-checkout-enter.sh'),
        join(scripts, 'lib/remote-checkout-enter.sh'),
      )
      writeFileSync(
        join(scripts, 'preflight-node-capabilities.ts'),
        'process.stderr.write("Error: Cannot find module \'playwright-core/package.json\'\\n")\n' +
          'process.exitCode = 1\n',
      )
      const r = f.sync({ SYNC_SH: join(scripts, 'sync-warm-farm.sh') }, '--browser-parity')
      assert.equal(r.status, 1, r.stdout + r.stderr)
      assert.match(
        r.stdout,
        /BROWSER_MISSING host=node-a reason=local-revision-unresolved rc=1 stderr=Error:_Cannot_find_module_.playwright-core\/package.json.$/m,
      )
      assert.match(r.stderr, /Cannot find module 'playwright-core\/package\.json'/)
    })

    test('remote PATH prefix matches pool-scheduler.mjs REMOTE_PATH_PREFIX', () => {
      const text = readFileSync(SYNC_SH, 'utf8')
      assert.ok(text.includes(`REMOTE_PATH_PREFIX='${REMOTE_PATH_PREFIX}'`))
    })
  },
)

const BOOTSTRAP_SH = join(REPO_ROOT, 'scripts/dev-bootstrap.sh')

/**
 * A copy of dev-bootstrap.sh in a fake checkout with recording stub scripts, PATH = shim bin (npm, npx, docker,
 * sandbox-dev as requested) + a tools dir holding only the coreutils/node the script needs (no host docker/npm leaks).
 * The npm shim materializes worker/node_modules/just-bash for `--prefix worker` unless FAKE_WORKER_NPM_EMPTY=1.
 * `realPreflight` copies the real preflight script (its `../src` imports resolve through a src symlink) so the
 * WORKER_DEPS_MISSING gate checks this fake checkout.
 */
function bootstrapFixture(
  t: TestContext,
  shims: readonly ('docker' | 'sandbox-dev')[],
  { realPreflight = false } = {},
) {
  const root = tempDir(t, 'kovo-dev-bootstrap-')
  const [repo, bin, tools] = ['repo', 'bin', 'tools'].map(d => join(root, d)) as [
    string,
    string,
    string,
  ]
  for (const d of [join(repo, 'scripts'), bin, tools]) mkdirSync(d, { recursive: true })
  copyFileSync(BOOTSTRAP_SH, join(repo, 'scripts', 'dev-bootstrap.sh'))
  writeFileSync(join(repo, 'package-lock.json'), '{"lockfileVersion":3}\n')
  mkdirSync(join(repo, 'worker'))
  writeFileSync(join(repo, 'worker', 'package-lock.json'), '{"lockfileVersion":3,"name":"w"}\n')
  const log = join(root, 'calls.log')
  const rec = `echo "$(basename "$0") $*" >> ${JSON.stringify(log)}`
  writeFileSync(
    join(repo, 'scripts', 'worker-source-hash.sh'),
    `${rec}\n[ "$1" = --print-hash ] && echo ${'a'.repeat(40)}\nexit 0\n`,
  )
  const nodeStub = (name: string) =>
    `process.getBuiltinModule('node:fs').appendFileSync(${JSON.stringify(log)}, ` +
    `[${JSON.stringify(name)}, ...process.argv.slice(2)].join(' ') + '\\n')\n` +
    `process.exitCode = Number(process.env.FAKE_${name.replace(/\W/g, '_').toUpperCase()}_RC ?? 0)\n`
  if (realPreflight) {
    copyFileSync(PREFLIGHT, join(repo, 'scripts', 'preflight-node-capabilities.ts'))
    symlinkSync(join(REPO_ROOT, 'src'), join(repo, 'src'))
    // Its two libraries; the node-pin one resolves through the symlink to this repo's `mise.toml` pin.
    mkdirSync(join(repo, 'scripts', 'lib'))
    for (const name of ['node-runtime-pin.mts', 'guest-image-gaps.mts']) {
      const lib = join('scripts', 'lib', name)
      symlinkSync(join(REPO_ROOT, lib), join(repo, lib))
    }
  } else
    writeFileSync(
      join(repo, 'scripts', 'preflight-node-capabilities.ts'),
      nodeStub('node-preflight'),
    )
  writeFileSync(join(repo, 'scripts', 'preflight-provider-canary.mjs'), nodeStub('provider'))
  const shim = (name: string, body: string) =>
    writeFileSync(join(bin, name), `#!/bin/sh\n${rec}\n${body}\n`, { mode: 0o755 })
  shim(
    'npm',
    'case " $* " in *" --prefix worker "*) [ "$FAKE_WORKER_NPM_EMPTY" = 1 ] || ' +
      'mkdir -p worker/node_modules/just-bash ;; esac\nexit 0',
  )
  shim('npx', 'exit 0')
  if (shims.includes('sandbox-dev')) shim('sandbox-dev', 'exec "$@"')
  if (shims.includes('docker'))
    shim('docker', '[ "$1" = image ] && echo "${FAKE_IMAGE_HASH:-}"; exit 0')
  for (const tool of [
    'bash',
    'cat',
    'cut',
    'dirname',
    'basename',
    'mkdir',
    'sed',
    'sha256sum',
    'node',
  ]) {
    const which = spawnSync('bash', ['-c', `command -v ${tool}`], {
      encoding: 'utf8',
    }).stdout.trim()
    assert.ok(which, `${tool} on PATH`)
    symlinkSync(which, join(tools, tool))
  }
  const run = (env: Record<string, string>, ...args: string[]) => {
    rmSync(log, { force: true })
    const r = spawnSync(join(tools, 'bash'), [join(repo, 'scripts', 'dev-bootstrap.sh'), ...args], {
      cwd: root,
      env: { HOME: root, PATH: `${bin}:${tools}`, ...env },
      encoding: 'utf8',
      timeout: 20_000,
    })
    const calls = existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : []
    return { ...r, lines: r.stdout.trim().split('\n'), calls }
  }
  return { repo, run }
}

describe('dev-bootstrap.sh', () => {
  test('full run, then an idempotent re-run that skips fresh deps + worker image', t => {
    const fx = bootstrapFixture(t, ['docker', 'sandbox-dev'])
    const first = fx.run({})
    assert.equal(first.status, 0, first.stdout + first.stderr)
    assert.deepEqual(
      first.lines.map(l => l.replace(/ sec=\d+$/, '')),
      [
        'dev-bootstrap: OK step=deps',
        'dev-bootstrap: OK step=worker-deps',
        'dev-bootstrap: OK step=browser',
        'dev-bootstrap: OK step=image',
        'dev-bootstrap: OK step=node',
        'dev-bootstrap: OK step=provider',
        'dev-bootstrap: DONE ran=6 dry_run=0',
      ],
    )
    assert.deepEqual(first.calls, [
      'sandbox-dev npm ci --no-audit --no-fund',
      'npm ci --no-audit --no-fund',
      'sandbox-dev npm ci --prefix worker --no-audit --no-fund',
      'npm ci --prefix worker --no-audit --no-fund',
      'npx --no-install playwright install chromium-headless-shell',
      'worker-source-hash.sh --print-hash',
      'docker image inspect -f {{ index .Config.Labels "kovo.worker.source_hash" }} kovo-worker:v4',
      'worker-source-hash.sh --tag kovo-worker:v4',
      'node-preflight',
      'provider',
    ])
    const sha = spawnSync('sha256sum', [join(fx.repo, 'package-lock.json')], { encoding: 'utf8' })
    const stamp = join(fx.repo, 'node_modules', '.kovo-pool-join-lock.sha256')
    assert.equal(readFileSync(stamp, 'utf8'), `${sha.stdout.split(' ')[0]}\n`)
    const wsha = spawnSync('sha256sum', [join(fx.repo, 'worker', 'package-lock.json')], {
      encoding: 'utf8',
    })
    const wstamp = join(fx.repo, 'worker', 'node_modules', '.kovo-worker-lock.sha256')
    assert.equal(readFileSync(wstamp, 'utf8'), `${wsha.stdout.split(' ')[0]}\n`)

    const again = fx.run({ FAKE_IMAGE_HASH: 'a'.repeat(40) })
    assert.equal(again.status, 0, again.stdout + again.stderr)
    assert.equal(again.lines[0], 'dev-bootstrap: SKIP step=deps reason=lockfile-stamp-fresh')
    assert.equal(again.lines[1], 'dev-bootstrap: SKIP step=worker-deps reason=lockfile-stamp-fresh')
    assert.equal(
      again.lines[3],
      `dev-bootstrap: SKIP step=image reason=source-hash-fresh image=kovo-worker:v4 hash=${'a'.repeat(12)}`,
    )
    assert.equal(again.lines.at(-1), 'dev-bootstrap: DONE ran=3 dry_run=0')
    assert.ok(!again.calls.some(c => /npm ci|--tag/.test(c)))
  })

  test('a failing step stops the run with its exit code; later steps never run', t => {
    const fx = bootstrapFixture(t, ['docker'])
    const r = fx.run({ FAKE_NODE_PREFLIGHT_RC: '1' })
    assert.equal(r.status, 1, r.stdout + r.stderr)
    assert.equal(r.lines.at(-1), 'dev-bootstrap: FAILED step=node rc=1')
    assert.ok(
      r.calls.includes('npm ci --ignore-scripts --no-audit --no-fund'),
      'no sandbox-dev -> scripts off',
    )
    assert.ok(!r.calls.some(c => c.startsWith('provider')))
  })

  test('Docker is required unless --no-docker; --no-docker skips the image and passes it to the node preflight', t => {
    const fx = bootstrapFixture(t, [])
    const missing = fx.run({})
    assert.equal(missing.status, 1)
    assert.match(
      missing.lines.at(-1) ?? '',
      /^dev-bootstrap: FAILED step=image reason=docker-missing /,
    )
    const r = fx.run({}, '--no-docker', '--no-provider-canary')
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.ok(r.lines.includes('dev-bootstrap: SKIP step=image reason=--no-docker'))
    assert.ok(r.lines.includes('dev-bootstrap: SKIP step=provider reason=--no-provider-canary'))
    assert.ok(r.calls.includes('node-preflight --no-docker'))
  })

  test('--dry-run plans every pending command and runs none; unknown flags exit 2', t => {
    const fx = bootstrapFixture(t, ['docker'])
    const r = fx.run({}, '--dry-run')
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.deepEqual(r.lines, [
      'dev-bootstrap: PLAN step=deps cmd=npm ci --ignore-scripts --no-audit --no-fund',
      'dev-bootstrap: PLAN step=worker-deps cmd=npm ci --prefix worker --ignore-scripts --no-audit --no-fund',
      'dev-bootstrap: PLAN step=browser cmd=npx --no-install playwright install chromium-headless-shell',
      'dev-bootstrap: PLAN step=image cmd=bash scripts/worker-source-hash.sh --tag kovo-worker:v4',
      'dev-bootstrap: PLAN step=node cmd=node scripts/preflight-node-capabilities.ts',
      'dev-bootstrap: PLAN step=provider cmd=node scripts/preflight-provider-canary.mjs',
      'dev-bootstrap: DONE ran=0 dry_run=1',
    ])
    assert.ok(!r.calls.some(c => /npm|npx|--tag|preflight|provider/.test(c)), r.calls.join('\n'))
    assert.ok(!existsSync(join(fx.repo, 'node_modules')))
    assert.ok(!existsSync(join(fx.repo, 'worker', 'node_modules')))
    const bad = fx.run({}, '--bogus')
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /unknown argument: --bogus/)
  })

  test('fresh checkout: worker deps land before the real preflight WORKER_DEPS_MISSING gate', t => {
    const fx = bootstrapFixture(t, [], { realPreflight: true })
    const r = fx.run({}, '--no-docker', '--no-provider-canary')
    assert.ok(
      r.lines.some(l => /^dev-bootstrap: OK step=worker-deps sec=\d+$/.test(l)),
      r.stdout + r.stderr,
    )
    assert.ok(existsSync(join(fx.repo, 'worker', 'node_modules', 'just-bash')))
    // The real preflight ran in this checkout; the browser leg may fail on hosts without the headless shell, but the
    // worker-deps gate must pass (it failed every fresh-clone bootstrap before the worker-deps step existed).
    assert.match(r.stderr, /^preflight-node-capabilities: workerDeps PASS$/m, r.stderr)
    assert.doesNotMatch(r.stderr, /WORKER_DEPS_MISSING/)
  })

  test('worker-deps fails closed: no sentinel after npm ci, or no worker lockfile; nothing stamped', t => {
    const fx = bootstrapFixture(t, ['docker'])
    const empty = fx.run({ FAKE_WORKER_NPM_EMPTY: '1' })
    assert.equal(empty.status, 1, empty.stdout + empty.stderr)
    assert.equal(
      empty.lines.at(-1),
      'dev-bootstrap: FAILED step=worker-deps reason=sentinel-missing path=worker/node_modules/just-bash',
    )
    assert.ok(!existsSync(join(fx.repo, 'worker', 'node_modules', '.kovo-worker-lock.sha256')))
    assert.ok(!empty.calls.some(c => /^npx|node-preflight/.test(c)), empty.calls.join('\n'))
    rmSync(join(fx.repo, 'worker', 'package-lock.json'))
    const noLock = fx.run({})
    assert.equal(noLock.status, 1)
    assert.equal(
      noLock.lines.at(-1),
      'dev-bootstrap: FAILED step=worker-deps reason=worker-lock-missing',
    )
  })
})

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
 *
 * Defensive QA verification only: temp dirs, benign canary contents, no external network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const PREFLIGHT = join(REPO_ROOT, 'scripts/preflight-node-capabilities.ts')
const SYNC_SH = join(REPO_ROOT, 'scripts/sync-warm-farm.sh')

interface CheckRow {
  status: 'pass' | 'fail' | 'skipped'
  code?: string
  detail?: string
  umask?: string
  executable?: string
}
interface Report {
  schema: string
  ok: boolean
  codes: string[]
  checks: Record<'shared' | 'scratch' | 'browser' | 'node', CheckRow>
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
): { status: number | null; report: Report; scratch: string } {
  const scratch = tempDir(t, 'kovo-preflight-test-')
  const r = spawnSync(process.execPath, [PREFLIGHT, '--json', '--no-docker', ...args], {
    cwd: REPO_ROOT,
    env: { ...process.env, KOVO_TMPDIR: scratch },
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

/** Local "node": an ssh shim (drops options, runs the command under FAKE_HOME) + a local Playwright cache under HOME. */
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
  const sync = (env: Record<string, string>, ...args: string[]) =>
    spawnSync('bash', [SYNC_SH, '--host', 'node-a', ...args], {
      cwd: local,
      env: {
        ...process.env,
        ...GIT_ENV,
        HOME: localHome,
        KOVO_SSH_BIN: join(bin!, 'ssh'),
        FAKE_HOME: nodeHome,
        KOVO_TMPDIR: join(root, 'scratch'),
        KOVO_WARM_FARM_HOST: '',
        ...env,
      },
      encoding: 'utf8',
      timeout: 30_000,
    })
  const nodeBrowserDir = join(nodeHome!, '.cache', 'ms-playwright', hsDir)
  return {
    sync,
    hsDir,
    nodeBrowserDir,
    localBrowserRoot: join(localHome!, '.cache', 'ms-playwright'),
  }
}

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
        'sync-warm-farm: PREFLIGHT_OK host=node-a',
      ])
      assert.match(first.stdout, /^sync-warm-farm: ALREADY_SYNCED host=node-a ref=main /)
      const shipped = join(
        f.nodeBrowserDir,
        'chrome-headless-shell-linux64',
        'chrome-headless-shell',
      )
      assert.ok(statSync(shipped).mode & 0o100, 'shipped headless shell stays executable')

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
    })

    test('browser absent on the node and locally fails closed before any preflight', t => {
      const f = farmNode(t)
      rmSync(f.localBrowserRoot, { recursive: true, force: true })
      const r = f.sync({ FAKE_PREFLIGHT_OK: '1' }, '--preflight')
      assert.equal(r.status, 1, r.stdout + r.stderr)
      assert.match(
        r.stdout,
        new RegExp(
          `^sync-warm-farm: BROWSER_MISSING host=node-a dir=${f.hsDir} reason=absent-on-node-and-locally$`,
          'm',
        ),
      )
      assert.doesNotMatch(r.stdout, /PREFLIGHT_/)
      assert.ok(!existsSync(f.nodeBrowserDir))
      const plain = f.sync({})
      assert.equal(plain.status, 0, 'without the opt-in flags the sync never checks browsers')
      assert.equal(plain.stdout.trim().split('\n').length, 1)
    })
  },
)

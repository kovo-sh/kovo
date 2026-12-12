/**
 * pool-drift-sync-cron.mts + install-pool-drift-sync-timer.sh (FLEET-OPS-AUTOMATIONS: a). $0, < 5s, zero SSH.
 * Unit cases inject `runCmd`; real-process cases run a COPY of the cron script beside a fake sibling
 * `kovo-pool-sync.mjs` (the script's only wire boundary) and exercise the real flock lock and SIGTERM path.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
  chmodSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'pool-drift-sync-cron.mts')
const INSTALLER = join(REPO_ROOT, 'scripts', 'install-pool-drift-sync-timer.sh')
const cron = await import(pathToFileURL(SCRIPT).href)

const ROOT = mkdtempSync(join(tmpdir(), 'kovo-drift-sync-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let seq = 0
const fresh = (name: string) => {
  const d = join(ROOT, `${name}-${++seq}`)
  mkdirSync(d, { recursive: true })
  return d
}

type Node = { node: string; status: string; error?: string }
const poolDoc = (mode: string, nodes: Node[]) =>
  JSON.stringify({ schema: 'x', mode, ok: nodes.every(n => n.status !== 'error'), nodes })
type Call = { args: string[]; env: Record<string, string | undefined> }

/** Injected runner: answers `--check` with `checkNodes`, sync with every requested node `synced`. */
function fakeRunner(checkNodes: Node[]) {
  const calls: Call[] = []
  const runCmd = async (_cmd: string, args: string[], { env }: { env: Call['env'] }) => {
    calls.push({ args, env })
    if (args.includes('--check'))
      return {
        code: checkNodes.every(n => n.status === 'converged') ? 0 : 1,
        stdout: poolDoc('check', checkNodes),
        stderr: '',
      }
    const names = args[args.indexOf('--nodes') + 1].split(',').map(e => e.split('=')[0])
    return {
      code: 0,
      stdout: poolDoc(
        'sync',
        names.map(node => ({ node, status: 'synced' })),
      ),
      stderr: '',
    }
  }
  return { calls, runCmd }
}
const W = (status: string, n: number, error?: string): Node => ({
  node: `kovo-worker-${n}`,
  status,
  ...(error ? { error } : {}),
})
const HOME_ENV = { HOME: '/nonexistent-home', PATH: process.env.PATH }

describe('runDriftSync (injected runCmd)', () => {
  it('converged check exits 0 without calling sync', async () => {
    const { calls, runCmd } = fakeRunner([1, 2, 3, 4].map(n => W('converged', n)))
    const res = await cron.runDriftSync({ runCmd, nodes: [], dryRun: false, env: HOME_ENV })
    assert.equal(res.exitCode, 0)
    assert.equal(res.status, 'converged')
    assert.equal(calls.length, 1)
    assert.deepEqual(calls[0].args.slice(1), ['--check', '--with-creds', '--with-image', '--json'])
    assert.match(
      res.summary,
      /^POOL_DRIFT_SYNC converged nodes=4 drifted=none errored=none elapsed_ms=\d+$/,
    )
  })

  it('a single drifted node syncs ONLY that node', async () => {
    const { calls, runCmd } = fakeRunner([W('converged', 1), W('drifted', 2), W('converged', 3)])
    const res = await cron.runDriftSync({ runCmd, nodes: [], dryRun: false, env: HOME_ENV })
    assert.equal(calls.length, 2)
    assert.deepEqual(calls[1].args.slice(1), [
      '--nodes',
      'kovo-worker-2',
      '--with-creds',
      '--with-image',
      '--json',
    ])
    assert.equal(res.exitCode, 0)
    assert.equal(res.status, 'synced')
    assert.deepEqual(res.drifted, ['kovo-worker-2'])
    assert.match(
      res.summary,
      /^POOL_DRIFT_SYNC synced drifted=kovo-worker-2 result=kovo-worker-2:synced errored=none/,
    )
  })

  it('--dry-run reports drift and never runs a sync', async () => {
    const { calls, runCmd } = fakeRunner([W('drifted', 1), W('drifted', 4)])
    const res = await cron.runDriftSync({ runCmd, nodes: [], dryRun: true, env: HOME_ENV })
    assert.equal(calls.length, 1)
    assert.ok(calls[0].args.includes('--check'))
    assert.equal(res.exitCode, 0)
    assert.match(res.summary, /^POOL_DRIFT_SYNC dry-run would_sync=kovo-worker-1,kovo-worker-4 /)
  })

  it('errored nodes are reported and never synced; name=host overrides survive narrowing', async () => {
    const { calls, runCmd } = fakeRunner([W('error', 1, 'ssh_unreachable'), W('drifted', 2)])
    const nodes = ['kovo-worker-1', 'kovo-worker-2=10.0.0.2']
    const res = await cron.runDriftSync({ runCmd, nodes, dryRun: false, env: HOME_ENV })
    assert.deepEqual(calls[0].args.slice(-2), ['--nodes', 'kovo-worker-1,kovo-worker-2=10.0.0.2'])
    assert.deepEqual(calls[1].args.slice(1, 3), ['--nodes', 'kovo-worker-2=10.0.0.2'])
    assert.equal(res.exitCode, 1)
    assert.match(res.summary, /errored=kovo-worker-1:error\(ssh_unreachable\)/)
  })

  it('a pool config error (exit 2, no JSON) propagates exit 2 with the pool-sync reason', async () => {
    const runCmd = async () => ({
      code: 2,
      stdout: '',
      stderr: '[kovo-pool-sync] no headless pool nodes configured\n',
    })
    const res = await cron.runDriftSync({ runCmd, nodes: [], dryRun: false, env: HOME_ENV })
    assert.equal(res.exitCode, 2)
    assert.match(
      res.summary,
      /failed stage=check exit=2 reason="\[kovo-pool-sync\] no headless pool nodes configured"/,
    )
  })

  it('KOVO_FOUNDRY_DIR is auto-detected from $HOME/foundry, never overriding an explicit value', () => {
    const home = fresh('home')
    assert.equal(cron.driftSyncEnv({ HOME: home }).KOVO_FOUNDRY_DIR, undefined)
    mkdirSync(join(home, 'foundry'))
    assert.equal(cron.driftSyncEnv({ HOME: home }).KOVO_FOUNDRY_DIR, join(home, 'foundry'))
    assert.equal(cron.driftSyncEnv({ HOME: home, KOVO_FOUNDRY_DIR: '/x' }).KOVO_FOUNDRY_DIR, '/x')
  })
})

// ------------------------------------------------------------------------------------------- real process

/** Fake sibling pool-sync: logs argv + KOVO_FOUNDRY_DIR, answers from FAKE_CHECK_JSON; `hang` sleeps on --check. */
const FAKE_POOL_SYNC = `
import { appendFileSync, writeFileSync } from 'node:fs'
const args = process.argv.slice(2)
appendFileSync(process.env.FAKE_LOG, JSON.stringify({ args, foundry: process.env.KOVO_FOUNDRY_DIR ?? null }) + '\\n')
if (args.includes('--check')) {
  if (process.env.FAKE_HANG) {
    writeFileSync(process.env.FAKE_HANG, String(process.pid))
    setInterval(() => {}, 1000)
  } else {
    const nodes = JSON.parse(process.env.FAKE_CHECK_JSON)
    process.stdout.write(JSON.stringify({ ok: true, nodes }) + '\\n')
    process.exitCode = nodes.every(n => n.status === 'converged') ? 0 : 1
  }
} else {
  const names = args[args.indexOf('--nodes') + 1].split(',')
  process.stdout.write(JSON.stringify({ ok: true, nodes: names.map(node => ({ node, status: 'synced' })) }) + '\\n')
}
`

function fixture(checkNodes: Node[], extra: Record<string, string> = {}) {
  const dir = fresh('fx')
  mkdirSync(join(dir, 'scripts'))
  copyFileSync(SCRIPT, join(dir, 'scripts', 'pool-drift-sync-cron.mts'))
  writeFileSync(join(dir, 'scripts', 'kovo-pool-sync.mjs'), FAKE_POOL_SYNC)
  const home = join(dir, 'home')
  mkdirSync(join(home, 'foundry'), { recursive: true })
  const log = join(dir, 'calls.jsonl')
  const env: Record<string, string | undefined> = {
    PATH: process.env.PATH,
    HOME: home,
    FAKE_LOG: log,
    FAKE_CHECK_JSON: JSON.stringify(checkNodes),
    ...extra,
  }
  const calls = () =>
    existsSync(log)
      ? readFileSync(log, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l) as { args: string[]; foundry: string | null })
      : []
  return {
    script: join(dir, 'scripts', 'pool-drift-sync-cron.mts'),
    env,
    home,
    calls,
    lock: join(home, '.cache', 'kovo', 'pool-drift-sync.lock'),
  }
}
const runScript = (fx: ReturnType<typeof fixture>, args: string[] = []) =>
  spawnSync(process.execPath, [fx.script, ...args], {
    env: fx.env,
    encoding: 'utf8',
    timeout: 10_000,
  })

describe('pool-drift-sync-cron.mts (real process)', () => {
  it('converged pool: exit 0, one check call, foundry auto-detected', () => {
    const fx = fixture([W('converged', 1), W('converged', 2)])
    const r = runScript(fx)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^POOL_DRIFT_SYNC converged nodes=2 /)
    const calls = fx.calls()
    assert.equal(calls.length, 1)
    assert.equal(calls[0].foundry, join(fx.home, 'foundry'))
  })

  it('drifted node: syncs only that node; --dry-run does not', () => {
    const fx = fixture([W('converged', 1), W('drifted', 3)])
    const dry = runScript(fx, ['--dry-run'])
    assert.equal(dry.status, 0, dry.stderr)
    assert.match(dry.stdout, /would_sync=kovo-worker-3 /)
    assert.equal(fx.calls().length, 1)
    const r = runScript(fx)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /synced drifted=kovo-worker-3 result=kovo-worker-3:synced/)
    const sync = fx.calls()[2]
    assert.deepEqual(sync.args.slice(0, 2), ['--nodes', 'kovo-worker-3'])
  })

  it('a held lock skips the run (exit 0) without touching pool-sync', async t => {
    const fx = fixture([W('drifted', 1)])
    mkdirSync(dirname(fx.lock), { recursive: true })
    const { child: holder } = spawnDisposable(
      t,
      'flock',
      ['-n', fx.lock, 'sh', '-c', 'echo held; exec cat >/dev/null'],
      {
        stdio: ['pipe', 'pipe', 'ignore'],
      },
    )
    const { stdin, stdout } = holder
    assert.ok(stdin && stdout)
    await new Promise<void>(ok => stdout.once('data', () => ok()))
    try {
      const r = runScript(fx)
      assert.equal(r.status, 0, r.stderr)
      assert.equal(r.stdout.trim(), 'POOL_DRIFT_SYNC skipped reason=lock_held')
      assert.equal(fx.calls().length, 0)
    } finally {
      stdin.end()
      await new Promise(ok => holder.once('close', ok))
    }
    const after = runScript(fx, ['--dry-run'])
    assert.match(after.stdout, /dry-run would_sync=kovo-worker-1/)
  })

  it('SIGTERM mid-check terminates the pool-sync child, reports, and releases the lock', async t => {
    const dir = fresh('hang')
    const pidFile = join(dir, 'child.pid')
    const fx = fixture([W('converged', 1)], { FAKE_HANG: pidFile })
    const { child } = spawnDisposable(t, process.execPath, [fx.script], {
      env: fx.env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let out = ''
    assert.ok(child.stdout)
    child.stdout.on('data', (d: Buffer) => (out += d))
    const deadline = Date.now() + 4000
    while (!existsSync(pidFile) || !readFileSync(pidFile, 'utf8')) {
      assert.ok(Date.now() < deadline, 'fake pool-sync never started')
      await new Promise(ok => setTimeout(ok, 20))
    }
    const childPid = Number(readFileSync(pidFile, 'utf8'))
    child.kill('SIGTERM')
    const code = await new Promise(ok => child.once('close', ok))
    assert.equal(code, 143)
    assert.match(out, /POOL_DRIFT_SYNC interrupted signal=SIGTERM/)
    await new Promise(ok => setTimeout(ok, 100))
    assert.throws(() => process.kill(childPid, 0), /ESRCH/)
    const next = runScript({ ...fx, env: { ...fx.env, FAKE_HANG: '' } })
    assert.match(next.stdout, /^POOL_DRIFT_SYNC converged/)
  })
})

describe('install-pool-drift-sync-timer.sh (real process)', () => {
  function repoFixture() {
    const repo = fresh('repo')
    execFileSync('git', ['init', '-q', repo])
    mkdirSync(join(repo, 'scripts'))
    copyFileSync(SCRIPT, join(repo, 'scripts', 'pool-drift-sync-cron.mts'))
    const bin = fresh('bin')
    const log = join(bin, 'systemctl.log')
    writeFileSync(join(bin, 'systemctl'), `#!/bin/sh\necho "$*" >> "${log}"\n`)
    chmodSync(join(bin, 'systemctl'), 0o755)
    const home = fresh('home')
    const env = {
      PATH: `${bin}:${process.env.PATH}`,
      HOME: home,
      KOVO_DATA_DIR: join(home, 'data'),
    }
    return { repo, env, home, log, unitDir: join(home, '.config', 'systemd', 'user') }
  }
  const install = (fx: ReturnType<typeof repoFixture>, args: string[]) =>
    spawnSync('bash', [INSTALLER, '--repo', fx.repo, ...args], { env: fx.env, encoding: 'utf8' })

  it('--dry-run prints both units and writes nothing', () => {
    const fx = repoFixture()
    const r = install(fx, ['--dry-run'])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /OnUnitActiveSec=30min/)
    assert.match(r.stdout, /Persistent=true/)
    assert.match(
      r.stdout,
      new RegExp(`ExecStart=\\S+ ${join(fx.repo, 'scripts', 'pool-drift-sync-cron.mts')}`),
    )
    assert.ok(!existsSync(fx.unitDir))
    assert.ok(!existsSync(fx.log))
  })

  it('installs the units and enables the timer', () => {
    const fx = repoFixture()
    const r = install(fx, [])
    assert.equal(r.status, 0, r.stderr)
    const timer = readFileSync(join(fx.unitDir, 'kovo-pool-drift-sync.timer'), 'utf8')
    assert.match(timer, /OnUnitActiveSec=30min\nPersistent=true/)
    const service = readFileSync(join(fx.unitDir, 'kovo-pool-drift-sync.service'), 'utf8')
    assert.match(service, /Type=oneshot/)
    assert.match(service, new RegExp(`Environment="KOVO_DATA_DIR=${join(fx.home, 'data')}"`))
    assert.equal(
      readFileSync(fx.log, 'utf8'),
      '--user daemon-reload\n--user enable --now kovo-pool-drift-sync.timer\n',
    )
  })
})

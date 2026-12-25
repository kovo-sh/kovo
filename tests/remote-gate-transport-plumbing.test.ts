/**
 * Remote gate transport plumbing:
 *   - `gateCmdTypechecks`: a `--shard k/K --shard-role tests` shard never ships tsc seeds (its 0/K check shard owns tsc);
 *   - the shared per-host ssh ControlMaster (gate-ssh-mux.mts): one 0700 `$HOME/.cache/kovo/ssh-mux` socket dir,
 *     `ControlPersist=120s`, a symlinked / foreign dir disables the mux (plain ssh) instead of weakening it;
 *   - real process: `sshExec` (the pool probe path) and `deliverGateBatch` (the sharded gate's side ssh) both reach a
 *     PATH-shim `ssh` (KOVO_SSH_BIN) carrying the shared ControlPath;
 *   - remote JOB worktrees get the gate's dispatch base + warm tsc seed: buildRemoteJobScript exports
 *     `KOVO_GATE_BASE_REF` / `KOVO_CONTRACT_BASE` = "$BASE_SHA" and installs the shipped main seed into
 *     "$WT/.kovo/tsc.tsbuildinfo" (real process: shipTscSeeds over a PATH-shim scp -> the seed lines under `sh` -> the
 *     tsc-seed CLI; a corrupt seed is a cold typecheck, never a failed job); `dispatch-worker.mjs --dry-run` pins the
 *     env dispatch base, else the NEWEST fork point of `main` / `origin/main` (a stale local `main` never wins).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { gateCmdTypechecks } from '../scripts/lib/gate-shard-balance.mts'
import { laneExecCmd } from '../scripts/lib/gate-priority-lane.mts'
import { sharedSshMux, sshMuxOpts, wrapSshMux } from '../scripts/lib/gate-ssh-mux.mts'
import { resolveGateBaseEnv } from '../scripts/lib/dispatch-gate-base.mts'
import {
  remoteJobSeedLines,
  shipTscSeeds,
  TSC_SEED_SLOTS,
} from '../scripts/lib/remote-tsc-seed.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const { buildRemoteJobScript } = (await import(
  pathToFileURL(join(ROOT, 'scripts/pool-scheduler.mjs')).href
)) as {
  buildRemoteJobScript: (opts: Record<string, unknown>) => string
}
const scratch = (t: { after(fn: () => void): void }): string => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-transport-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('gateCmdTypechecks: --shard-role tests shards ship no tsc seeds', () => {
  const gate = 'bash scripts/worker-gate.sh'
  assert.equal(gateCmdTypechecks(`${gate} --shard 1/3 --shard-role tests`), false)
  assert.equal(gateCmdTypechecks(`${gate} --shard 2/3 --shard-role tests --base main`), false)
  assert.equal(gateCmdTypechecks(`${gate} --shard 0/3`), true, 'the check lane typechecks')
  assert.equal(gateCmdTypechecks(`${gate} --shard 1/3`), true, 'the shared layout lead typechecks')
  assert.equal(gateCmdTypechecks(`${gate} --shard 2/3`), false)
  assert.equal(gateCmdTypechecks(gate), true, 'unsharded')
  assert.equal(
    gateCmdTypechecks(`${gate} --shard-role testsuite --shard 1/3`),
    true,
    'role must be exactly tests',
  )
})

test('gateCmdTypechecks: a pre-enqueue test-only shard ships no tsc seeds, its typechecking halves do', () => {
  const tree = 'node scripts/lib/pre-enqueue-check.mts tree --main a1 --tip b2'
  const files = `--files '["tests/a.test.ts"]'`
  assert.equal(gateCmdTypechecks(`${tree} ${files} --test-only`), false)
  assert.equal(gateCmdTypechecks(`${tree} ${files} --test-only --files-stream /tmp/s`), false)
  assert.equal(gateCmdTypechecks(laneExecCmd('advisory', `${tree} ${files} --test-only`)), false)
  assert.equal(gateCmdTypechecks(`${tree} --checks-only`), true)
  assert.equal(gateCmdTypechecks(tree), true, 'the whole tree typechecks')
  const plan = 'node scripts/lib/pre-enqueue-remote-plan.mts --main a1 --tip b2 --checks'
  assert.equal(gateCmdTypechecks(plan), true, 'the plan node runs the checks')
  assert.equal(gateCmdTypechecks(`${tree} ${files} --test-only-x`), true, 'the flag must be exact')
})

test('sharedSshMux: a private 0700 socket dir under $HOME, tightened, never a symlink', t => {
  const home = scratch(t)
  const mux = sharedSshMux({ HOME: home })
  const dir = join(home, '.cache', 'kovo', 'ssh-mux')
  assert.equal(mux.kind, 'shared')
  assert.equal(statSync(dir).mode & 0o777, 0o700)
  const opts = sshMuxOpts(mux)
  assert.ok(opts.includes('ControlMaster=auto'))
  assert.ok(opts.includes(`ControlPath=${join(dir, '%r@%h:%p')}`))
  assert.ok(opts.includes('ControlPersist=120s'))

  chmodSync(dir, 0o755)
  assert.equal(sharedSshMux({ HOME: home }).kind, 'shared')
  assert.equal(statSync(dir).mode & 0o777, 0o700, 'a loosened dir is tightened back to 0700')

  const evil = scratch(t)
  const target = join(evil, 'elsewhere')
  mkdirSync(target)
  mkdirSync(join(evil, '.cache', 'kovo'), { recursive: true })
  symlinkSync(target, join(evil, '.cache', 'kovo', 'ssh-mux'))
  const refused = sharedSshMux({ HOME: evil })
  assert.equal(refused.kind, 'unavailable')
  assert.deepEqual(sshMuxOpts(refused), [], 'no mux: plain ssh, never a socket in a redirected dir')
})

test('wrapSshMux: prepends the mux opts to ssh / scp only', t => {
  const mux = sharedSshMux({ HOME: scratch(t) })
  const seen: [string, string[]][] = []
  const run = wrapSshMux(mux, { sshBin: 'ssh', scpBin: 'scp' }, (cmd: string, args: string[]) => {
    seen.push([cmd, args])
    return 0
  })
  run('ssh', ['--', 'node-a', 'true'], {})
  run('scp', ['-q', 'a', 'node-a:b'], {})
  run('git', ['status'], {})
  assert.deepEqual(seen[0]![1].slice(0, sshMuxOpts(mux).length), [...sshMuxOpts(mux)])
  assert.deepEqual(seen[1]![1].slice(0, sshMuxOpts(mux).length), [...sshMuxOpts(mux)])
  assert.deepEqual(seen[2]![1], ['status'])
})

test('real process: sshExec probes and deliverGateBatch ride the shared ControlPath', t => {
  const dir = scratch(t)
  const home = join(dir, 'home')
  mkdirSync(home)
  const log = join(dir, 'ssh.log')
  const shim = join(dir, 'ssh')
  // The PATH-shim boundary: one JSON argv line per call, stdin appended, then a probe-shaped reply.
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const fs = require('node:fs')
let input = ''
try { input = fs.readFileSync(0, 'utf8') } catch {}
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ argv: process.argv.slice(2), input }) + '\\n')
process.stdout.write('ok\\n')
`,
  )
  chmodSync(shim, 0o755)
  const scheduler = pathToFileURL(join(ROOT, 'scripts/pool-scheduler.mjs')).href
  const dispatch = pathToFileURL(join(ROOT, 'scripts/lib/gate-batch-dispatch.mts')).href
  const script = `
    const { sshExec } = await import(${JSON.stringify(scheduler)})
    const { deliverGateBatch } = await import(${JSON.stringify(dispatch)})
    const probe = await sshExec('node-a', 'true', { sshTimeoutMs: 3000 })
    const shard = { token: 't1', logPath: '/dev/null', host: 'node-a' }
    const delivered = await deliverGateBatch(shard, '/w/.kovo/gate-batches/t1', 1, ['tests/a.test.ts'])
    console.log(JSON.stringify({ probe: probe.code, delivered }))
  `
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: ROOT,
    env: { ...process.env, HOME: home, KOVO_SSH_BIN: shim, KOVO_POOL_LEASES_OFF: '1' },
    encoding: 'utf8',
  })
  assert.deepEqual(JSON.parse(out.trim().split('\n').pop()!), { probe: 0, delivered: true })
  const calls = readFileSync(log, 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as { argv: string[]; input: string })
  assert.equal(calls.length, 2)
  const path = `ControlPath=${join(home, '.cache', 'kovo', 'ssh-mux', '%r@%h:%p')}`
  for (const c of calls) {
    assert.ok(c.argv.includes(path), `muxed: ${c.argv.join(' ')}`)
    assert.ok(c.argv.includes('ControlPersist=120s'))
    assert.equal(c.argv[c.argv.indexOf('--') + 1], 'node-a')
  }
  assert.equal(calls[1]!.input, 'tests/a.test.ts\n', 'the batch body rides ssh stdin')
  assert.equal(statSync(join(home, '.cache', 'kovo', 'ssh-mux')).mode & 0o777, 0o700)
})

const SHA = 'a'.repeat(40)
const TS = '7.1.1-fixture'
const MAIN_SEED = TSC_SEED_SLOTS.find(s => s.slot === 'main')!.stagedName
const PIN_LINE = 'export KOVO_GATE_BASE_REF="$BASE_SHA" KOVO_CONTRACT_BASE="$BASE_SHA"'
const jobScript = (tscSeedNames: string[]): string[] =>
  buildRemoteJobScript({
    remoteTmp: '/tmp/kovo-job-x',
    runId: 'r1',
    baseSha: SHA,
    cmd: 'true',
    tscSeedNames,
  }).split('\n')

test('buildRemoteJobScript pins the dispatch base and installs the shipped tsc seed before the job launches', () => {
  const lines = jobScript([MAIN_SEED])
  assert.ok(lines.includes(`BASE_SHA='${SHA}'`))
  const worktreeAt = lines.findIndex(l => l.startsWith('remote_worktree add'))
  const pinAt = lines.indexOf(PIN_LINE)
  const installAt = lines.findIndex(l => l.includes('scripts/lib/tsc-seed.mts" install'))
  assert.ok(worktreeAt >= 0 && pinAt > worktreeAt, 'base pinned inside the job worktree setup')
  assert.ok(installAt > pinAt, 'seed installed after node_modules are linked')
  assert.match(
    lines[installAt]!,
    /--local "\$WT\/\.kovo\/tsc\.tsbuildinfo" "\$KOVO_GATE_TSC_CACHE"/,
  )
  assert.ok(lines.findIndex(l => l.includes('cmd_rc')) > installAt, 'the job runs warm')
  const cold = jobScript([]) // no seed shipped: no unpack / install, the base is still pinned
  assert.ok(!cold.some(l => l.includes('tsc-seed.mts')))
  assert.ok(cold.includes(PIN_LINE))
})

/** The SeedIo exec port over a synchronous child (runs to exit, so no handle outlives the call). */
async function runSync(
  cmd: string,
  args: string[],
  opts: { env: Record<string, string | undefined> },
) {
  return { code: spawnSync(cmd, args, { env: opts.env, stdio: 'ignore' }).status }
}

function tsCheckout(dir: string): string {
  mkdirSync(join(dir, 'node_modules', 'typescript'), { recursive: true })
  mkdirSync(join(dir, 'src'), { recursive: true })
  writeFileSync(join(dir, 'node_modules/typescript/package.json'), JSON.stringify({ version: TS }))
  writeFileSync(join(dir, 'src/a.ts'), 'export const a = 1\n')
  return dir
}

function jobWorktree(dir: string): string {
  tsCheckout(dir)
  symlinkSync(join(ROOT, 'scripts'), join(dir, 'scripts'))
  return dir
}

const runSeedLines = (remoteTmp: string, wt: string, names: string[]) =>
  spawnSync(
    'sh',
    [
      '-c',
      [
        'set -eu',
        `REMOTE_TMP='${remoteTmp}'`,
        `WT='${wt}'`,
        ...remoteJobSeedLines(names),
        'echo ok',
      ].join('\n'),
    ],
    {
      encoding: 'utf8',
    },
  )

test('real process: a shipped host seed lands warm in the job worktree; a corrupt one is a cold typecheck', async t => {
  const dir = scratch(t)
  const host = tsCheckout(join(dir, 'host'))
  mkdirSync(join(host, '.kovo'))
  writeFileSync(
    join(host, '.kovo/tsc.tsbuildinfo'),
    JSON.stringify({ version: TS, fileNames: ['../src/a.ts'] }),
  )
  const seed = join(dir, 'cache', 'main.tsbuildinfo')
  const publish = [
    'publish',
    '--root',
    host,
    '--from',
    join(host, '.kovo/tsc.tsbuildinfo'),
    '--to',
    seed,
    '--sha',
    SHA,
  ]
  execFileSync(process.execPath, [join(ROOT, 'scripts/lib/tsc-seed.mts'), ...publish])
  // PATH-shim scp: copy the last argument pair, dropping the `host:` prefix of the destination.
  const scp = join(dir, 'scp')
  writeFileSync(scp, '#!/bin/sh\nfor a; do src=$dst; dst=$a; done\nexec cp "$src" "${dst#*:}"\n')
  chmodSync(scp, 0o755)
  const [remoteTmp, localTmp] = [join(dir, 'remote'), join(dir, 'stage')]
  mkdirSync(remoteTmp)
  mkdirSync(localTmp)
  const env = {
    ...process.env,
    KOVO_TSC_CACHE_FILE: seed,
    KOVO_STRICT_CACHE_FILE: join(dir, 'none'),
  }
  const seeds = await shipTscSeeds({
    host: 'node-a',
    remoteTmp,
    localTmp,
    connectSec: '5',
    scpBin: scp,
    env,
    execCmd: runSync,
  })
  assert.deepEqual(seeds.shipped, [MAIN_SEED], seeds.notes.join(','))

  const wt = jobWorktree(join(dir, 'wt'))
  const warm = runSeedLines(remoteTmp, wt, seeds.shipped)
  assert.equal(warm.status, 0, warm.stderr)
  assert.match(warm.stderr, /installed=/)
  assert.equal(JSON.parse(readFileSync(join(wt, '.kovo/tsc.tsbuildinfo'), 'utf8')).version, TS)

  const wt2 = jobWorktree(join(dir, 'wt2'))
  writeFileSync(join(localTmp, MAIN_SEED), 'not json')
  writeFileSync(join(localTmp, `${MAIN_SEED}.origin.json`), '{}')
  execFileSync('tar', [
    '-C',
    localTmp,
    '-cf',
    join(remoteTmp, 'tsc-seeds.tar'),
    MAIN_SEED,
    `${MAIN_SEED}.origin.json`,
  ])
  const cold = runSeedLines(remoteTmp, wt2, [MAIN_SEED])
  assert.equal(cold.status, 0, cold.stderr)
  assert.match(cold.stdout, /^ok$/m, 'fail-open: the job still starts')
  assert.match(cold.stderr, /tsc seed install failed; worker typechecks cold/)
  assert.equal(existsSync(join(wt2, '.kovo/tsc.tsbuildinfo')), false)
})

test('dispatch-worker pins the exported dispatch base, never a stale local main (real process: --dry-run)', t => {
  const dir = join(scratch(t), 'repo')
  const git = (...args: string[]): string =>
    execFileSync('git', ['-C', dir, '-c', 'user.email=q@a', '-c', 'user.name=q', ...args], {
      encoding: 'utf8',
    }).trim()
  mkdirSync(dir)
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'root')
  const stale = git('rev-parse', 'HEAD')
  git('commit', '-q', '--allow-empty', '-m', 'fresh')
  const fresh = git('rev-parse', 'HEAD')
  git('update-ref', 'refs/remotes/origin/main', fresh)
  git('checkout', '-q', '-b', 'job')
  git('update-ref', 'refs/heads/main', stale) // the node's local main sits at the root commit
  git('commit', '-q', '--allow-empty', '-m', 'work')
  const pair = (sha: string) => ({ KOVO_GATE_BASE_REF: sha, KOVO_CONTRACT_BASE: sha })

  // Real process: the remote job script's exported $BASE_SHA reaches every worker child unchanged.
  const args = [
    join(ROOT, 'scripts/dispatch-worker.mjs'),
    '--dry-run',
    '--worktree',
    dir,
    '--prompt',
    'p',
  ]
  const plan = execFileSync(process.execPath, args, {
    env: { ...process.env, ...pair(stale) },
    encoding: 'utf8',
  })
  assert.deepEqual(JSON.parse(plan).gateEnv, pair(stale))

  const gitOut = (cwd: string, a: string[]): string | null => {
    const r = spawnSync('git', ['-C', cwd, ...a], { encoding: 'utf8' })
    return r.status === 0 ? r.stdout.trim() : null
  }
  // No explicit base: the newest fork point (origin/main), never the stale local main.
  assert.deepEqual(resolveGateBaseEnv(dir, {}, gitOut), pair(fresh))
  // A non-SHA value is never honored (no option-like env reaches git).
  assert.deepEqual(resolveGateBaseEnv(dir, { KOVO_GATE_BASE_REF: '--all' }, gitOut), pair(fresh))
  // An explicit base that is not an ancestor resolves to its fork point with HEAD.
  git('checkout', '-q', '-b', 'side', stale)
  git('commit', '-q', '--allow-empty', '-m', 'side')
  const side = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'job')
  assert.deepEqual(resolveGateBaseEnv(dir, { KOVO_GATE_BASE_REF: side }, gitOut), pair(stale))
  assert.deepEqual(resolveGateBaseEnv(undefined, pair(fresh), gitOut), {})
})

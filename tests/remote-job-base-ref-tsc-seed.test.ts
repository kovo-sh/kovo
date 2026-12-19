/**
 * Remote job worktrees get the dispatch base + a warm tsc seed (the same two facts a remote gate already receives):
 *   - buildRemoteJobScript exports `KOVO_GATE_BASE_REF` / `KOVO_CONTRACT_BASE` = "$BASE_SHA" (the dispatch base) and
 *     installs the shipped main tsc seed into "$WT/.kovo/tsc.tsbuildinfo" before the job launches;
 *   - real process: host seed -> shipTscSeeds (PATH-shim scp) -> the job script's seed lines under `sh` -> the real
 *     tsc-seed CLI installs a warm worktree buildinfo; a corrupt seed is a cold typecheck, never a failed job;
 *   - real process: `dispatch-worker.mjs --dry-run` pins the env dispatch base, else the NEWEST fork point of
 *     `main` / `origin/main` (a stale local `main` never wins).
 */
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'

import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { remoteJobSeedLines, shipTscSeeds, TSC_SEED_SLOTS } from '../scripts/lib/remote-tsc-seed.mts'
import { buildRemoteJobScript } from '../scripts/pool-scheduler.mjs'

const ROOT = resolve('.')
const TS = '7.1.1-fixture'
const SHA = 'a'.repeat(40)
const MAIN_SEED = TSC_SEED_SLOTS.find(s => s.slot === 'main')!.stagedName
const root = mkdtempSync(join(resolveKovoTmpDir(), 'remote-job-seed-'))
after(() => rmSync(root, { recursive: true, force: true }))

const jobScript = (tscSeedNames: string[]): string =>
  buildRemoteJobScript({ remoteTmp: '/tmp/kovo-job-x', runId: 'r1', baseSha: SHA, cmd: 'true', tscSeedNames })

test('buildRemoteJobScript pins the dispatch base and installs the shipped seed before the job launches', () => {
  const script = jobScript([MAIN_SEED])
  const lines = script.split('\n')
  assert.ok(lines.includes(`BASE_SHA='${SHA}'`))
  const exportAt = lines.indexOf('export KOVO_GATE_BASE_REF="$BASE_SHA" KOVO_CONTRACT_BASE="$BASE_SHA"')
  const worktreeAt = lines.findIndex(l => l.startsWith('remote_worktree add'))
  const installAt = lines.findIndex(l => l.includes('scripts/lib/tsc-seed.mts" install'))
  assert.ok(worktreeAt >= 0 && exportAt > worktreeAt, 'base exported inside the job worktree setup')
  assert.ok(installAt > exportAt, 'seed installed after node_modules are linked')
  assert.match(lines[installAt]!, /--local "\$WT\/\.kovo\/tsc\.tsbuildinfo" "\$KOVO_GATE_TSC_CACHE"/)
  assert.ok(lines.findIndex(l => l.includes('$CMD_PID') || l.includes('cmd_rc')) > installAt, 'job runs warm')
  // No seed shipped: no unpack / install, the base is still pinned.
  const cold = jobScript([])
  assert.ok(!cold.includes('tsc-seed.mts'))
  assert.ok(cold.includes('export KOVO_GATE_BASE_REF="$BASE_SHA" KOVO_CONTRACT_BASE="$BASE_SHA"'))
})

function run(cmd: string, args: string[], env: NodeJS.ProcessEnv): Promise<{ code: number | null }> {
  return new Promise(res => spawn(cmd, args, { env, stdio: 'ignore' }).on('close', code => res({ code })))
}

function checkout(dir: string): string {
  mkdirSync(join(dir, 'node_modules', 'typescript'), { recursive: true })
  mkdirSync(join(dir, 'src'), { recursive: true })
  writeFileSync(join(dir, 'node_modules/typescript/package.json'), JSON.stringify({ version: TS }))
  writeFileSync(join(dir, 'src/a.ts'), 'export const a = 1\n')
  return dir
}

function runSeedLines(remoteTmp: string, wt: string, names: string[]) {
  const body = ['set -eu', `REMOTE_TMP='${remoteTmp}'`, `WT='${wt}'`, ...remoteJobSeedLines(names), 'echo ok']
  return spawnSync('sh', ['-c', body.join('\n')], { encoding: 'utf8' })
}

test('real process: a shipped host seed lands warm in the job worktree; a corrupt one is a cold typecheck', async () => {
  const host = checkout(join(root, 'host'))
  mkdirSync(join(host, '.kovo'), { recursive: true })
  writeFileSync(join(host, '.kovo/tsc.tsbuildinfo'), JSON.stringify({ version: TS, fileNames: ['../src/a.ts'] }))
  const cache = join(root, 'cache')
  const tscSeed = join(ROOT, 'scripts/lib/tsc-seed.mts')
  const pub = spawnSync(process.execPath, [tscSeed, 'publish', '--root', host, '--from', join(host, '.kovo/tsc.tsbuildinfo'),
    '--to', join(cache, 'main.tsbuildinfo'), '--sha', SHA], { encoding: 'utf8' })
  assert.equal(pub.status, 0, pub.stderr)

  // PATH-shim scp: copy the last arg pair, dropping the `host:` prefix of the destination.
  const scp = join(root, 'scp')
  writeFileSync(scp, '#!/bin/sh\nfor a; do src=$dst; dst=$a; done\nexec cp "$src" "${dst#*:}"\n')
  chmodSync(scp, 0o755)
  const remoteTmp = join(root, 'remote')
  const localTmp = join(root, 'stage')
  mkdirSync(remoteTmp)
  mkdirSync(localTmp)
  const env = { ...process.env, KOVO_TSC_CACHE_FILE: join(cache, 'main.tsbuildinfo'), KOVO_STRICT_CACHE_FILE: join(cache, 'none') }
  const io = { host: 'node-a', remoteTmp, localTmp, connectSec: '5', scpBin: scp, env, execCmd: run }
  const seeds = await shipTscSeeds(io)
  assert.deepEqual(seeds.shipped, [MAIN_SEED], seeds.notes.join(','))

  const wt = checkout(join(root, 'wt'))
  symlinkSync(join(ROOT, 'scripts'), join(wt, 'scripts'))
  const warm = runSeedLines(remoteTmp, wt, seeds.shipped)
  assert.equal(warm.status, 0, warm.stderr)
  assert.match(warm.stderr, /installed=/)
  const installed = JSON.parse(readFileSync(join(wt, '.kovo/tsc.tsbuildinfo'), 'utf8'))
  assert.equal(installed.version, TS)

  // Corrupt seed: the job still starts (fail-open), cold, with the reason on stderr.
  const wt2 = checkout(join(root, 'wt2'))
  symlinkSync(join(ROOT, 'scripts'), join(wt2, 'scripts'))
  writeFileSync(join(localTmp, MAIN_SEED), 'not json')
  writeFileSync(join(localTmp, `${MAIN_SEED}.origin.json`), '{}')
  spawnSync('tar', ['-C', localTmp, '-cf', join(remoteTmp, 'tsc-seeds.tar'), MAIN_SEED, `${MAIN_SEED}.origin.json`])
  const cold = runSeedLines(remoteTmp, wt2, [MAIN_SEED])
  assert.equal(cold.status, 0, cold.stderr)
  assert.match(cold.stdout, /^ok$/m)
  assert.match(cold.stderr, /tsc seed install failed; worker typechecks cold/)
  assert.equal(existsSync(join(wt2, '.kovo/tsc.tsbuildinfo')), false)
})

function gitFixture(): { dir: string; stale: string; fresh: string } {
  const dir = join(root, 'repo')
  const git = (...args: string[]) =>
    spawnSync('git', ['-C', dir, '-c', 'user.email=q@a', '-c', 'user.name=q', ...args], { encoding: 'utf8' }).stdout.trim()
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
  return { dir, stale, fresh }
}

function dryRunGateEnv(worktree: string, extra: Record<string, string>): Record<string, string> {
  const env: NodeJS.ProcessEnv = { ...process.env, ...extra }
  for (const k of ['KOVO_GATE_BASE_REF', 'KOVO_CONTRACT_BASE']) if (!(k in extra)) delete env[k]
  const args = [join(ROOT, 'scripts/dispatch-worker.mjs'), '--dry-run', '--worktree', worktree, '--prompt', 'p']
  const r = spawnSync(process.execPath, args, { env, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout).gateEnv
}

test('real process: dispatch-worker pins the exported dispatch base, never a stale local main', () => {
  const { dir, stale, fresh } = gitFixture()
  // No explicit base: the newest fork point (origin/main), not the stale local main.
  assert.deepEqual(dryRunGateEnv(dir, {}), { KOVO_GATE_BASE_REF: fresh, KOVO_CONTRACT_BASE: fresh })
  // The remote job script's exported $BASE_SHA wins.
  assert.deepEqual(dryRunGateEnv(dir, { KOVO_GATE_BASE_REF: stale, KOVO_CONTRACT_BASE: stale }), {
    KOVO_GATE_BASE_REF: stale,
    KOVO_CONTRACT_BASE: stale,
  })
  // A non-SHA value is never honored (no option-like env reaches git).
  assert.deepEqual(dryRunGateEnv(dir, { KOVO_GATE_BASE_REF: '--all' }), { KOVO_GATE_BASE_REF: fresh, KOVO_CONTRACT_BASE: fresh })
})

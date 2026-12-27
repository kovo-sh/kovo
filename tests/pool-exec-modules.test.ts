/**
 * pool-exec's modules, imported directly: argv (`scripts/lib/pool-exec-args.mts`), dirty patch and remote script
 * (`scripts/lib/pool-exec-remote.mts`) and the 2-box shard helpers (`scripts/lib/pool-exec-shards.mts`). The real
 * CLI / remote leg runs in tests/pool-exec-transport-exit.test.ts and tests/pool-off-switch-scripts.test.ts.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import {
  formatCommandForShell,
  isShellCommandLine,
  parseCliArgs,
} from '../scripts/lib/pool-exec-args.mts'
import { buildRemoteExecScript, computeDirtyPatch } from '../scripts/lib/pool-exec-remote.mts'
import {
  aggregateFastTestShards,
  parseShardJsonOutput,
  planPoolShards,
  probeRemoteNodeModules,
  selectFastTestsPoolTarget,
} from '../scripts/lib/pool-exec-shards.mts'
import { PoolConfigError } from '../scripts/lib/pool-registry.mts'

const SHA = 'a'.repeat(40)
const CMD = ['--', 'node', '--test']

test('argv: spaced and inline options, repeatable artifacts, the command after "--"', () => {
  const o = parseCliArgs([
    '--job=worker-gate',
    '--node',
    'w1',
    '--repo',
    'x',
    '--remote-repo=~/r',
    '--ttl-sec=12.6',
    '--wait-sec',
    '1.5',
    '--ssh-timeout-ms=500',
    '--no-dirty',
    '--no-daemon',
    '--pull-artifact',
    'a/b:/out/b',
    '--pull-artifact=c:/out/c',
    '--oss-mirror',
    `https://example.test/o/r@${SHA}`,
    ...CMD,
  ])
  assert.equal(o.job, 'worker-gate')
  assert.equal(o.node, 'w1')
  assert.equal(o.repoDir, resolve('x'))
  assert.equal(o.remoteRepoDir, '~/r')
  assert.deepEqual([o.ttlSec, o.waitSec, o.sshTimeoutMs], [13, 1.5, 500])
  assert.deepEqual([o.shipDirty, o.useDaemon, o.help], [false, false, false])
  assert.deepEqual(o.pullArtifacts, [
    { remoteRel: 'a/b', localPath: '/out/b' },
    { remoteRel: 'c', localPath: '/out/c' },
  ])
  assert.deepEqual(o.ossMirror, { url: 'https://example.test/o/r', sha: SHA, slug: 'o-r' })
  assert.deepEqual(o.command, ['node', '--test'])
})

test('argv: every malformed value is a usage error (PoolConfigError)', () => {
  const bad: readonly (readonly [string[], RegExp])[] = [
    [[], /missing command after "--"/],
    [['--job'], /--job requires a value/],
    [['--job', 'nope', ...CMD], /unknown job kind "nope"/],
    [['--node', '-x', ...CMD], /invalid --node "-x"/],
    [['--ttl-sec', '0', ...CMD], /--ttl-sec must be 1\.\.3600/],
    [['--wait-sec', '3601', ...CMD], /--wait-sec must be 0\.\.3600/],
    [['--ssh-timeout-ms', '99', ...CMD], /--ssh-timeout-ms must be 100\.\.999999/],
    [['--remote-repo', 'rel', ...CMD], /invalid remote repo dir/],
    [['--pull-artifact', '../a:b', ...CMD], /--pull-artifact needs/],
    [['--oss-mirror', 'x', ...CMD], /--oss-mirror needs/],
    [['--wat', ...CMD], /unknown option --wat/],
  ]
  for (const [argv, message] of bad)
    assert.throws(
      () => parseCliArgs(argv),
      (e: unknown) => e instanceof PoolConfigError && message.test(e.message),
      argv.join(' '),
    )
})

test('command shell: one word with shell syntax stays verbatim, an argv is quoted word by word', () => {
  assert.equal(isShellCommandLine(['a && b']), true)
  assert.equal(isShellCommandLine(['a', '&&']), false)
  assert.equal(formatCommandForShell(['a && b']), 'a && b')
  assert.equal(formatCommandForShell(['ls']), "'ls'")
  assert.equal(formatCommandForShell(['echo', "it's", '$X']), `'echo' 'it'\\''s' '$X'`)
  assert.throws(() => formatCommandForShell([]), PoolConfigError)
})

test('dirty patch: staged, unstaged and untracked changes, with the real index untouched', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-pool-exec-patch-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a'), '1\n')
  writeFileSync(join(repo, 'b'), '1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  assert.deepEqual(await computeDirtyPatch(repo, root), {
    hasPatch: false,
    patchPath: null,
    bytes: 0,
  })
  writeFileSync(join(repo, 'a'), '2\n')
  git('add', 'a')
  writeFileSync(join(repo, 'b'), '2\n')
  writeFileSync(join(repo, 'new'), '1\n')
  const before = git('status', '--porcelain')
  const dirty = await computeDirtyPatch(repo, root)
  assert.ok(dirty.hasPatch)
  assert.equal(dirty.bytes, readFileSync(dirty.patchPath).length)
  const clone = join(root, 'clone')
  execFileSync('git', ['clone', '-q', repo, clone])
  execFileSync('git', ['-C', clone, 'apply', '--binary', dirty.patchPath])
  assert.deepEqual(
    ['a', 'b', 'new'].map(f => readFileSync(join(clone, f), 'utf8')),
    ['2\n', '2\n', '1\n'],
  )
  assert.equal(git('status', '--porcelain'), before)
  const none = join(root, 'not-a-repo')
  assert.equal((await computeDirtyPatch(none, root)).hasPatch, false)
  assert.ok((await computeDirtyPatch(none, root)).error)
  assert.equal(existsSync(none), false)
})

test('remote script: valid sh, each optional step only when asked for, bad input refused', () => {
  const base = { remoteTmp: '/t/kovo-remote-x', runId: 'r1', sha: SHA, commandShell: 'exit 3' }
  const plain = buildRemoteExecScript(base)
  const steps = [/in\.bundle/, /dirty\.patch/, /KOVO_OSS_MIRROR_DIR/, /kovo_stage/, /slot_root/]
  for (const step of steps) assert.doesNotMatch(plain, step)
  assert.match(plain, /rm -rf "\$REMOTE_TMP"/)
  const full = buildRemoteExecScript({
    ...base,
    hasBundle: true,
    hasDirtyPatch: true,
    poolEnv: { KOVO_POOL_NODE: 'w1', KOVO_POOL_JOB_KIND: 'worker-gate', A_B: "it's", 'bad-k': '1' },
    artifacts: [{ remoteRel: 'out.txt', localPath: '/x' }],
    mirror: { url: 'https://example.test/o/r', sha: SHA, slug: 'o-r' },
  })
  for (const step of steps) assert.match(full, step)
  assert.ok(full.includes(`export A_B='it'\\''s'`))
  assert.doesNotMatch(full, /bad-k/)
  assert.doesNotMatch(full, /then rm -rf "\$REMOTE_TMP"/, 'staged artifacts outlive the script')
  for (const script of [plain, full]) execFileSync('/bin/sh', ['-n'], { input: script })
  assert.throws(() => buildRemoteExecScript({ ...base, remoteTmp: 'rel' }), /invalid remoteTmp/)
  assert.throws(() => buildRemoteExecScript({ ...base, sha: 'zz' }), /invalid sha/)
  assert.throws(() => buildRemoteExecScript({ ...base, commandShell: ' ' }), /must be non-empty/)
})

test('shard plan: every file lands once, both boxes get work, the freer box gets more', () => {
  const files = Array.from({ length: 20 }, (_, i) => `t${i}`)
  const plan = planPoolShards(files, { localHeadroom: 1, remoteHeadroom: 3 })
  assert.deepEqual([...plan.localFiles, ...plan.remoteFiles].sort(), [...files].sort())
  assert.deepEqual([plan.localShare, plan.remoteShare], [0.25, 0.75])
  assert.deepEqual([plan.localFiles.length, plan.remoteFiles.length], [5, 15])
  const two = planPoolShards(['a', 'b'], {
    localHeadroom: { effectiveFreeRatio: 0, usableCores: 1 },
    remoteHeadroom: { effectiveFreeRatio: 1, usableCores: 64 },
  })
  assert.deepEqual([two.localFiles.length, two.remoteFiles.length], [1, 1])
  assert.deepEqual(planPoolShards(['a']).localFiles, ['a'])
})

test('remote target: the freer remote with node_modules, else a named local reason', async () => {
  const node = (name: string, free: number) => ({
    name,
    host: `${name}.invalid`,
    local: name === 'local',
    interactive: false,
    online: true,
    headroom: { effectiveFreeRatio: free },
  })
  const pick = (local: number, remote: number, stdout = '__KOVO_REMOTE_NM__=READY') =>
    selectFastTestsPoolTarget({
      env: {},
      remoteRepoDir: '~/r',
      deps: {
        getDaemonStatus: async () => ({ nodes: [node('local', local), node('w1', remote)] }),
        sshExec: async () => ({ code: 0, stdout }),
      },
    })
  const hit = await pick(0.2, 0.9)
  assert.ok(hit.usePool)
  assert.equal(hit.remoteNode.name, 'w1')
  assert.equal(hit.remoteRepoDir, '~/r')
  const refused = async (...a: Parameters<typeof pick>) => {
    const r = await pick(...a)
    return r.usePool ? null : r.reason
  }
  assert.equal(await refused(0.9, 0.2), 'local_has_higher_or_equal_headroom')
  assert.equal(await refused(0.01, 0.05), 'remote_saturated')
  assert.equal(await refused(0.2, 0.9, 'other'), 'remote_node_modules_missing')
  const down = await probeRemoteNodeModules('w1', {
    deps: { sshExec: async () => ({ code: null, stdout: '', error: 'timeout' }) },
  })
  assert.deepEqual(down, { ready: false, reason: 'timeout' })
})

test('shard aggregation: green only when both shards and every expected file are', () => {
  const report = (file: string, ok = true) => ({
    ok,
    passedFiles: ok ? 1 : 0,
    files: [{ file }],
    failedFiles: ok ? [] : [{ file }],
  })
  const green = { exitCode: 0, stdout: `banner\n${JSON.stringify(report('a'))}` }
  const opts = { expectedFiles: ['a', 'b'] }
  const pass = aggregateFastTestShards(green, { exitCode: 0, report: report('b') }, opts)
  assert.deepEqual([pass.ok, pass.exitCode, pass.passedFiles], [true, 0, 2])
  const missing = aggregateFastTestShards(green, { exitCode: 0, report: report('c') }, opts)
  assert.deepEqual([missing.exitCode, missing.missingFiles], [1, ['b']])
  const failed = aggregateFastTestShards(green, { exitCode: 1, report: report('b', false) }, opts)
  assert.equal(failed.exitCode, 1)
  assert.deepEqual(failed.failedFiles, [{ file: 'b', shard: 'remote', node: 'remote' }])
  const lost = aggregateFastTestShards(green, { exitCode: INFRA_FAULT_EXIT, stdout: '' }, opts)
  assert.deepEqual([lost.ok, lost.exitCode], [false, INFRA_FAULT_EXIT])
  assert.equal(parseShardJsonOutput('no json'), null)
})

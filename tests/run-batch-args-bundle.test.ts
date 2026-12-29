/**
 * run-batch's command line (`scripts/lib/run-batch-args.mts`) and git-bundle dispatch argv
 * (`scripts/lib/run-batch-remote-bundle.mts`), plus the real `scripts/run-batch.mjs` process using them.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import {
  BatchUsageError,
  MAX_JOB_TIMEOUT_SEC,
  USAGE,
  USAGE_EXIT_CODE,
  parseArgs,
  poolOffByEnv,
} from '../scripts/lib/run-batch-args.mts'
import {
  buildRemoteExecArgs,
  resolveRemoteBundleConfig,
} from '../scripts/lib/run-batch-remote-bundle.mts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const RUN_BATCH = join(REPO_ROOT, 'scripts', 'run-batch.mjs')
const JOB = ['--job', 'a=true']
const fromFile = (job: unknown, ...extra: string[]) =>
  parseArgs(['--jobs-file', 'jobs.json', ...extra], { readFile: () => JSON.stringify([job]) })

test('argv: every option is parsed, in both the spaced and the inline form', () => {
  const opts = parseArgs([
    '--job=a=echo x=1',
    '--max-parallel=2',
    '--pool',
    'local',
    '--job-kind=bench-scan',
    '--pool-poll-sec',
    '7',
    '--remote-repo-dir',
    '~/r',
    '--log-dir=/l',
    '--on-job-done',
    'true',
    '--job-timeout-sec',
    String(MAX_JOB_TIMEOUT_SEC),
  ])
  assert.deepEqual(opts, {
    jobs: [{ name: 'a', cmd: 'echo x=1' }],
    maxParallel: 2,
    logDir: '/l',
    onJobDone: 'true',
    jobTimeoutSec: MAX_JOB_TIMEOUT_SEC,
    help: false,
    pool: 'local',
    jobKind: 'bench-scan',
    poolPollSec: 7,
    remoteRepoDir: '~/r',
  })
  assert.equal(parseArgs(['-h']).help, true)
})

test('pool mode: KOVO_POOL_OFF=1 turns the default off, an explicit --pool wins', () => {
  assert.equal(poolOffByEnv({ KOVO_POOL_OFF: '1' }), true)
  assert.equal(poolOffByEnv({ KOVO_POOL_OFF: '0' }), false)
  assert.equal(parseArgs(JOB).pool, 'auto')
  assert.equal(parseArgs(JOB, { env: { KOVO_POOL_OFF: '1' } }).pool, 'off')
  assert.equal(parseArgs([...JOB, '--pool=auto'], { env: { KOVO_POOL_OFF: '1' } }).pool, 'auto')
})

test('jobs file: every field is kept, with cwd and repoDir made absolute', () => {
  const spill = { afterMs: 1, cmd: 's', kind: 'bench-scan', nodes: ['w2'], from: 'x', to: 'y' }
  const job = {
    name: 'j',
    cmd: 'c',
    kind: 'bench-scan',
    remoteCmd: 'rc',
    remoteBundle: false,
    remoteBranch: 'agents/x',
    remoteBaseRef: 'main',
    remoteExtraRefs: ['agents/y'],
    remoteRepoDir: '~/r',
    lightweight: true,
    cpuFloor: true,
    nodes: ['w1'],
    spill,
  }
  const [parsed] = fromFile({ ...job, cwd: 'd', repoDir: 'e', priority: 'p0' }).jobs
  assert.deepEqual(parsed, {
    ...job,
    cwd: resolve('d'),
    repoDir: resolve('e'),
    priority: 'critical',
  })
})

test('every bad job field or option value is a usage error naming it', () => {
  const badJobs: [object | null, RegExp][] = [
    [null, /^invalid job name undefined/],
    [{ name: '../x', cmd: 'c' }, /^invalid job name "..\/x"/],
    [{ cmd: ' ' }, /empty command$/],
    [{ cwd: '' }, /invalid cwd$/],
    [{ kind: 'nope' }, /unknown kind "nope"$/],
    [{ remoteCmd: '' }, /empty remoteCmd$/],
    [{ remoteBundle: 'yes' }, /non-boolean remoteBundle$/],
    [{ remoteBranch: 'a..b' }, /^job "j": invalid git branch name/],
    [{ remoteBaseRef: '' }, /invalid remoteBaseRef$/],
    [{ remoteExtraRefs: ['a..b'] }, /^job "j": /],
    [{ remoteRepoDir: 'rel' }, /^job "j": invalid remote repo dir/],
    [{ lightweight: 1 }, /non-boolean lightweight$/],
    [{ cpuFloor: 1 }, /non-boolean cpuFloor$/],
    [{ repoDir: '' }, /invalid repoDir$/],
    [{ priority: 'soon' }, /invalid priority "soon"/],
    [{ nodes: [] }, /invalid nodes/],
  ]
  for (const [job, message] of badJobs)
    assert.throws(
      () => fromFile(job && { name: 'j', cmd: 'c', ...job }),
      err => err instanceof BatchUsageError && message.test(err.message),
      String(message),
    )
  const badArgs: [string[], RegExp][] = [
    [[], /^at least one --job/],
    [['--job'], /^--job requires a value$/],
    [['--job', '=x'], /^--job expects/],
    [[...JOB, ...JOB], /^duplicate job name "a"$/],
    [[...JOB, '--max-parallel', '0'], /^--max-parallel must be/],
    [[...JOB, '--pool', 'x'], /^--pool must be one of auto\|local\|remote\|off/],
    [[...JOB, '--job-kind', 'x'], /^--job-kind must be one of/],
    [[...JOB, '--pool-poll-sec', '0'], /^--pool-poll-sec must be/],
    [[...JOB, '--remote-repo-dir', 'rel'], /^--remote-repo-dir: invalid remote repo dir/],
    [[...JOB, '--on-job-done', ' '], /^--on-job-done requires/],
    [
      [...JOB, '--job-timeout-sec', String(MAX_JOB_TIMEOUT_SEC + 1)],
      /^--job-timeout-sec must be an integer 1\.\.604800/,
    ],
    [[...JOB, '--nope'], /^unknown option --nope$/],
    [[...JOB, 'stray'], /^unexpected argument "stray"$/],
    [[...JOB, '--pool', 'remote'], /^--pool remote needs .* missing: a$/],
  ]
  for (const [argv, message] of badArgs)
    assert.throws(
      () => parseArgs(argv),
      err => err instanceof BatchUsageError && message.test(err.message),
      String(message),
    )
  const read = (text: string) => () => parseArgs(['--jobs-file', 'f'], { readFile: () => text })
  assert.throws(read('{'), /^Error: cannot read --jobs-file f: /)
  assert.throws(read('{}'), /must be a JSON array/)
  assert.equal(parseArgs([...JOB, '--pool', 'remote', '--remote-repo-dir', '~/r']).pool, 'remote')
})

test('remote bundle: only a configured job without remoteCmd ships, with all its refs in the argv', () => {
  const job = { name: 'j', cmd: 'c' }
  assert.equal(resolveRemoteBundleConfig(job), null)
  assert.equal(resolveRemoteBundleConfig({ ...job, remoteCmd: 'r', remoteBundle: true }), null)
  assert.equal(
    resolveRemoteBundleConfig({ ...job, remoteBundle: false }, { remoteRepoDir: '~/r' }),
    null,
  )
  assert.deepEqual(resolveRemoteBundleConfig(job, { remoteRepoDir: '~/r' }), {
    remoteRepoDir: '~/r',
    baseRef: 'HEAD',
  })
  assert.deepEqual(resolveRemoteBundleConfig({ ...job, remoteBundle: true, cwd: '/w' }), {
    baseRef: 'HEAD',
    repoDir: '/w',
  })

  const full = {
    ...job,
    kind: 'bench-scan',
    remoteBranch: 'agents/x',
    remoteBaseRef: 'main',
    remoteExtraRefs: ['agents/y'],
    remoteAttach: ['/f'],
    remoteRepoDir: '~/own',
    repoDir: '/repo',
  }
  const cfg = resolveRemoteBundleConfig(full, { remoteRepoDir: '~/r' })
  assert.ok(cfg)
  const [script, ...argv] = buildRemoteExecArgs(full, { name: 'w1', host: 'h1' }, cfg)
  assert.equal(script, join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs'))
  assert.ok(existsSync(script))
  assert.equal(
    argv.join(' '),
    'remote-exec --host h1 --repo /repo --remote-repo ~/own --base-ref main --extra-ref agents/y --attach /f' +
      ' --job-name j --job-kind bench-scan --node-name w1 --branch agents/x --cmd c',
  )
  const bare = buildRemoteExecArgs(job, { name: 'w1' }, {})
  assert.equal(bare[bare.indexOf('--host') + 1], 'w1')
  assert.equal(bare[bare.indexOf('--repo') + 1], process.cwd())
  assert.equal(bare[bare.indexOf('--base-ref') + 1], 'HEAD')
})

test('real process: help, a usage error and a failing batch keep their streams and exit codes', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-rb-args-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [RUN_BATCH, ...args], {
      encoding: 'utf8',
      env: { ...env, KOVO_STATE_DIR: dir, KOVO_POOL_OFF: '1' },
    })
  const help = run('--help')
  assert.deepEqual([help.status, help.stdout, help.stderr], [0, USAGE, ''])
  const bad = run('--nope')
  assert.deepEqual(
    [bad.status, bad.stdout, bad.stderr],
    [USAGE_EXIT_CODE, '', `[run-batch] error: unknown option --nope\n\n${USAGE}`],
  )
  const batch = run('--log-dir', dir, '--job', 'ok=echo fine', '--job', 'ko=exit 3')
  assert.equal(batch.status, 3, batch.stderr)
  assert.match(batch.stdout, /^ok .*fine/m)
})

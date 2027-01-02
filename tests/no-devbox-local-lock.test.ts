/**
 * NO-DEVBOX-WORK a: (1) a registry that parks `local` hard-locks `--pool local` / KOVO_POOL_OFF=1 (LOCAL_POOL_DISABLED,
 * exit 2; only KOVO_ALLOW_DEVBOX_LOCAL_EMERGENCY=1 opens it), (2) `--attach <file>` ships read-only inputs to
 * `$REMOTE_TMP/attachments/<basename>` and lists them in the prompt, (3) SIGHUP / `exit` reap every job group.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { test } from 'node:test'
import {
  ATTACH_MAX_BYTES,
  ATTACHMENTS_DIR_ENV,
  normalizeAttachments,
  shipAttachments,
  withAttachedFiles,
  type AttachIo,
} from '../scripts/lib/dispatch-attachments.mts'
import {
  LOCAL_EMERGENCY_ENV,
  LOCAL_POOL_DISABLED_FIX_HINT,
  localOnlyJobs,
  readLocalPoolLock,
} from '../scripts/lib/dispatch-local-lock.mts'
import {
  installHangupAsTerm,
  sweepGroupOnExit,
  sweepLiveGroups,
} from '../scripts/lib/dispatch-teardown.mts'
import {
  isPreflightOnlyError,
  validateDispatchInvocation,
  type DispatchPreflightPorts,
  type PreflightParsedOpts,
} from '../scripts/lib/kovo-dispatch-preflight.mts'
import { POST_JOB_KIND, withPostJobPlacement } from '../scripts/lib/post-job-placement.mts'
import {
  isLocalNodeDisabled,
  runOffloadedPostJobCommand,
} from '../scripts/lib/post-job-remote-offload.mts'
import { signalGroup } from '../scripts/lib/process-group-reaper.mts'

const REPO_ROOT = join(import.meta.dirname, '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const {
  buildRemoteExecArgs,
  parseArgs: parseBatchArgs,
  resolveRemoteBundleConfig,
} = await load('scripts/run-batch.mjs')

const PARKED = JSON.stringify({
  nodes: [
    { name: 'local', disabled: true },
    { name: 'w1', host: 'w1' },
  ],
})
const OPEN = JSON.stringify({ nodes: [{ name: 'local' }, { name: 'w1', host: 'w1' }] })
class UsageError extends Error {}

test('a parked local is locked even under KOVO_POOL_OFF=1; only the emergency env opens it', () => {
  const quiet = { KOVO_COMPUTE_POOL: PARKED, HOME: '/nonexistent' }
  assert.equal(readLocalPoolLock({ ...quiet, KOVO_POOL_OFF: '1' }).kind, 'locked')
  assert.equal(readLocalPoolLock({ ...quiet, [LOCAL_EMERGENCY_ENV]: '1' }).kind, 'emergency')
  assert.equal(readLocalPoolLock({ ...quiet, [LOCAL_EMERGENCY_ENV]: 'yes' }).kind, 'locked')
  assert.equal(readLocalPoolLock({ KOVO_COMPUTE_POOL: OPEN }).kind, 'open')
  const pinned = [
    { stream: 'a', placement: { candidates: ['local'], pinnedLocal: 'dirty resume' } },
    { stream: 'b', placement: { candidates: ['local', 'remote'], pinnedLocal: null } },
  ]
  assert.deepEqual(localOnlyJobs(pinned), ['a (dirty resume)'])
})

test('KOVO_POOL_OFF=1 keeps batch, dispatcher, post-job placement and offload local; CI alone changes nothing', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pool-off-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(join(dir, 'brief.md'), 'Read the report.\n')
  const base = {
    HOME: dir,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_COMPUTE_POOL: PARKED,
  }
  const off = { ...base, KOVO_POOL_OFF: '1' }
  const ci = { ...base, CI: 'true' }
  const { parseDispatchArgs } = await load('scripts/kovo-dispatch.mjs')
  const dispatchPool = (env: object) =>
    parseDispatchArgs(['--stream', 's', '--prompt-file', 'brief.md', '--mode', 'research'], {
      cwd: dir,
      env,
    }).pool
  const batchPool = (env: object) => parseBatchArgs(['--job', 'a=true'], { env }).pool
  assert.deepEqual([dispatchPool(off), batchPool(off)], ['local', 'off'])
  assert.deepEqual([dispatchPool(ci), batchPool(ci)], ['auto', 'auto'])
  assert.deepEqual(
    [isLocalNodeDisabled(undefined, off), isLocalNodeDisabled(undefined, ci)],
    [false, true],
  )

  const lines: string[] = []
  const say = (line: string) => void lines.push(line)
  const noScheduler = (): never => assert.fail('the pool scheduler was spawned')
  const where = withPostJobPlacement(
    { stream: 's', branch: 'agents/s', localWorktree: dir },
    POST_JOB_KIND.session,
    { repoRoot: REPO_ROOT, env: off, say, spawnSync: noScheduler },
    p => p.where,
  )
  assert.equal(where, 'local')
  assert.match(lines.join('\n'), /KOVO_POOL_OFF=1/)
  const outcome = runOffloadedPostJobCommand({
    label: 'pool-off',
    cwd: dir,
    argv: ['true'],
    writes: [],
    jobKind: 'static-check',
    requiredCap: null,
    wait: null,
    timeoutMs: 1_000,
    env: off,
    runLocal: () => ({ status: 0, stdout: '', stderr: '' }),
    scheduler: noScheduler,
    say,
  })
  assert.equal(outcome.where === 'local' && outcome.route, 'pool_off')
})

function ports(pool: PreflightParsedOpts['pool'], locked: boolean): DispatchPreflightPorts {
  const job = { stream: 's', promptFile: '/brief.md', model: 'opus' }
  return {
    parseArgs: () => ({ help: false, jobs: [job], dag: null, pool }),
    isUsageError: () => false,
    lintJobs: () => ({ ok: true, jobs: [{ ...job, status: 'pass', findings: [] }] }),
    readFile: () => 'brief',
    runModels: () => ['opus'],
    localPoolLocked: () => locked,
  }
}

test('--validate: pool local against a parked local is a preflight-only LOCAL_POOL_DISABLED', () => {
  const res = validateDispatchInvocation({
    argv: [],
    cwd: '/',
    env: {},
    ports: ports('local', true),
  })
  assert.equal(res.ok, false)
  const [err] = res.ok ? [] : res.errors
  assert.equal(err?.code, 'LOCAL_POOL_DISABLED')
  assert.equal(err?.fixHint, LOCAL_POOL_DISABLED_FIX_HINT)
  assert.ok(err && isPreflightOnlyError(err))
  assert.equal(
    validateDispatchInvocation({ argv: [], cwd: '/', env: {}, ports: ports('auto', true) }).ok,
    true,
  )
  assert.equal(
    validateDispatchInvocation({ argv: [], cwd: '/', env: {}, ports: ports('local', false) }).ok,
    true,
  )
})

test('real process: kovo-dispatch --validate --pool local exits 2 with LOCAL_POOL_DISABLED', () => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-local-lock-'))
  try {
    writeFileSync(join(home, 'brief.md'), 'Summarize the attached report.\n')
    const argv = [
      '--validate',
      '--stream',
      'lock-probe',
      '--prompt-file',
      join(home, 'brief.md'),
      '--pool',
      'local',
    ]
    const env = {
      PATH: process.env.PATH ?? '',
      HOME: home,
      KOVO_STATE_DIR: join(home, 'state'),
      KOVO_COMPUTE_POOL: PARKED,
    }
    const r = spawnSync(process.execPath, [join(REPO_ROOT, 'scripts/kovo-dispatch.mjs'), ...argv], {
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stdout, /"code":"LOCAL_POOL_DISABLED"/)
    assert.match(r.stderr, /PREFLIGHT_FAIL code=LOCAL_POOL_DISABLED/)
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

function fakeIo(files: Record<string, number>, links: Record<string, string> = {}): AttachIo {
  return {
    home: '/h',
    realpath: p => {
      const real = links[p] ?? p
      if (!(real in files)) throw Object.assign(new Error('missing'), { code: 'ENOENT' })
      return real
    },
    stat: p => ({ isFile: () => true, size: files[p] ?? 0 }),
  }
}

test('--attach validation: missing, duplicate basename, credential paths (incl. via symlink), size cap', () => {
  const at = (value: unknown, io: AttachIo) =>
    normalizeAttachments(value, { baseDir: '/w', where: 'job (s)', UsageError, io })
  const io = fakeIo({ '/w/a.csv': 10, '/x/a.csv': 10, '/w/big.json': ATTACH_MAX_BYTES + 1 })
  assert.deepEqual(at(['a.csv'], io), ['/w/a.csv'])
  assert.throws(() => at(['nope.csv'], io), /unreadable \(ENOENT\)/)
  assert.throws(() => at(['a.csv', '/x/a.csv'], io), /share the basename a\.csv/)
  assert.throws(() => at('big.json', io), /max 5242880/)
  assert.throws(() => at([], io), /non-empty/)
  const secrets = fakeIo(
    { '/h/.config/guardian-fixtures/k.txt': 1, '/d/credentials/p': 1 },
    { '/w/ok.txt': '/d/credentials/p' },
  )
  assert.throws(
    () => at('/h/.config/guardian-fixtures/k.txt', secrets),
    /credential files are never shipped/,
  )
  assert.throws(() => at('ok.txt', secrets), /under a credentials\/ directory/)
})

test('--attach prompt section: shipped remote paths, local originals, fail closed when a remote lacks them', () => {
  const remote = withAttachedFiles('Brief.\n', ['/w/a.csv'], {
    [ATTACHMENTS_DIR_ENV]: '/r/tmp/attachments',
  })
  assert.equal(
    remote,
    'Brief.\n\n## Attached Input Files\n' +
      'Read-only input files shipped with this job (not in the repo); read them at these exact paths:\n' +
      '- `/r/tmp/attachments/a.csv`\n',
  )
  assert.match(withAttachedFiles('Brief.', ['/w/a.csv'], {}), /- `\/w\/a\.csv`/)
  assert.equal(withAttachedFiles('Brief.', [], {}), 'Brief.')
  assert.throws(
    () => withAttachedFiles('B', ['/w/a.csv'], { KOVO_POOL_REMOTE: '1' }),
    /were not shipped/,
  )
})

test('--attach transport: run-batch forwards remote-exec --attach; shipAttachments mkdirs + scps into attachments/', async () => {
  const cfg = resolveRemoteBundleConfig({
    remoteBundle: true,
    remoteAttach: ['/w/a.csv'],
    repoDir: '/repo',
  })
  assert.deepEqual(cfg?.attach, ['/w/a.csv'])
  const argv = buildRemoteExecArgs({ name: 'j', cmd: 'true' }, { name: 'w1', host: 'w1' }, cfg)
  assert.deepEqual(argv.slice(argv.indexOf('--attach'), argv.indexOf('--attach') + 2), [
    '--attach',
    '/w/a.csv',
  ])
  const calls: string[][] = []
  const execCmd = async (cmd: string, args: string[]) => (calls.push([cmd, ...args]), { code: 0 })
  const io = {
    host: 'w1',
    remoteTmp: '/r/tmp',
    connectSec: '5',
    sshBin: 'ssh',
    scpBin: 'scp',
    env: {},
    execCmd,
  }
  const res = await shipAttachments({ ...io, files: ['/w/a.csv', '/w/b.json'] })
  assert.deepEqual(res, { ok: true, dir: '/r/tmp/attachments' })
  assert.equal(calls[0]?.at(-1), "mkdir -p '/r/tmp/attachments'")
  assert.deepEqual(calls[1]?.slice(-3), ['/w/a.csv', '/w/b.json', 'w1:/r/tmp/attachments/'])
  const failing = async () => ({ code: 1, stderr: 'denied' })
  assert.deepEqual(await shipAttachments({ ...io, execCmd: failing, files: ['/w/a.csv'] }), {
    ok: false,
    detail: 'attachments mkdir: denied',
  })
})

test('teardown: SIGHUP re-delivers SIGTERM to self; exit sweep SIGTERMs live groups; signalGroup uses -pid + ESRCH', t => {
  const kills: [number, string][] = []
  const proc = Object.assign(new EventEmitter(), {
    pid: 4242,
    kill: (pid: number, sig: string) => kills.push([pid, sig]),
  })
  const unbind = installHangupAsTerm(proc)
  proc.emit('SIGHUP')
  unbind()
  proc.emit('SIGHUP')
  assert.deepEqual(kills, [[4242, 'SIGTERM']])

  const unregister = sweepGroupOnExit(990001)
  sweepGroupOnExit(990002)
  unregister()
  assert.deepEqual(
    sweepLiveGroups(() => true),
    [990002],
  )
  assert.deepEqual(
    sweepLiveGroups(() => true),
    [],
  )

  const seen: [number, unknown][] = []
  t.mock.method(process, 'kill', (pid: number, sig: unknown) => {
    seen.push([pid, sig])
    throw Object.assign(new Error('gone'), { code: 'ESRCH' })
  })
  assert.equal(signalGroup(31337, 'SIGTERM'), false)
  assert.deepEqual(seen, [[-31337, 'SIGTERM']])
})

test('kovo-dispatch: --attach rides the job + worker-exec argv; --dag rejects the single-job flag', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-attach-'))
  try {
    mkdirSync(join(dir, 'in'))
    writeFileSync(join(dir, 'brief.md'), 'Read the report.\n')
    writeFileSync(join(dir, 'in', 'report.csv'), 'a,b\n')
    const { buildJobCommand, parseDispatchArgs } = await load('scripts/kovo-dispatch.mjs')
    const opts = parseDispatchArgs(
      [
        '--stream',
        's',
        '--prompt-file',
        'brief.md',
        '--mode',
        'research',
        '--attach',
        'in/report.csv',
      ],
      {
        cwd: dir,
      },
    )
    assert.deepEqual(opts.jobs[0].attach, [join(dir, 'in', 'report.csv')])
    const cmd = buildJobCommand({
      stream: 's',
      mode: 'research',
      model: 'opus',
      baseSha: 'a'.repeat(40),
      localWorktree: null,
      promptB64: 'eA==',
      attach: opts.jobs[0].attach,
    })
    assert.match(cmd, new RegExp(`'--attach' '${join(dir, 'in', 'report.csv')}'`))
    writeFileSync(
      join(dir, 'dag.json'),
      JSON.stringify([{ stream: 's', promptFile: 'brief.md', mode: 'research' }]),
    )
    assert.throws(
      () => parseDispatchArgs(['--dag', 'dag.json', '--attach', 'in/report.csv'], { cwd: dir }),
      /--dag cannot be combined with --attach/,
    )
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

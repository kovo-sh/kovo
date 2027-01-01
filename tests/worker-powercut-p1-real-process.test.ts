/**
 * Real process: `pool-scheduler.mjs remote-exec` end to end over PATH-shim `ssh` / `scp` (KOVO_SSH_BIN /
 * KOVO_SCP_BIN) that run the "remote" side on this host, pinning the power-cut recovery P1 paths:
 *   - G1: the job ran, the ssh session died (exit 255) and the node answered the re-probe with a NEW boot id (a power
 *     cut shorter than the ssh keepalive): `node_lost` exit 75, retried elsewhere, never a job failure;
 *   - G6: the remote preflight starts the detached GC, which removes provably dead `kovo-remote-*` dirs (prior boot,
 *     dead owner, pre-record dirs older than the boot) with their git worktrees and keeps live / young / held /
 *     stranded / in-use ones;
 *   - G7: a result stranded by a failed pull-back (REMOTE_BUNDLE_KEPT, exit 76) stays on the node and is fetched by the next
 *     job's preflight on that node;
 *     re-dispatched stream continues from the recovered commits, and one planned on another base never drops them;
 *   - G8: a result kept by a failed out-bundle step (REMOTE_JOB_KEPT) carries the `out.kept` marker, and the next
 *     preflight GC keeps its dir, worktree and job branch;
 *   - G9: the job trap's stale-ref sweep never prunes the branch a kept dir's marker names (QA 518c92719).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  globSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir, uptime } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const NODE = 'kovo-test-a'
const BOOT_ID_PATH = '/proc/sys/kernel/random/boot_id'
/** This boot's id as the scripts tell it. */
const BOOT = spawnSync(
  process.execPath,
  ['-p', `require(${JSON.stringify(join(ROOT, 'scripts/lib/file-lock.mts'))}).currentBootId()`],
  { encoding: 'utf8' },
).stdout.trim()
assert.match(
  BOOT,
  /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/,
  'this host has a readable boot id',
)
const OTHER_BOOT = '00000000-1111-2222-3333-444444444444'
const HOURS = 3600 * 1000
const BRANCH = 'agents/p1-job'

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

/** A pid that existed and is gone now (a reaped child). */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  return Number(r.stdout)
}

function sandbox(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'powercut-p1-exec-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const local = join(dir, 'local')
  mkdirSync(local)
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'a.txt'), 'a\n')
  symlinkSync(join(ROOT, 'scripts'), join(local, 'scripts'))
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'base')
  const remote = join(dir, 'remote-repo')
  git(dir, 'clone', '-q', local, remote)
  const ctl = join(dir, 'ctl') // control files: drop (session dies after the job), fake-boot, fail-pull
  mkdirSync(ctl)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  writeFileSync(
    ssh,
    [
      '#!/bin/sh',
      'while [ "$1" != -- ]; do shift; done',
      'shift 2',
      `case "$*" in *job.sh*) sh -c "$*"; rc=$?; if [ -e '${ctl}/drop' ]; then exit 255; fi; exit $rc ;; esac`,
      // After the "reboot" the node answers with a new boot id.
      `case "$*" in *__KOVO_NODE_IDENTITY__*) if [ -e '${ctl}/fake-boot' ]; then`,
      `  exec sh -c "$(printf '%s' "$*" | sed "s#${BOOT_ID_PATH}#${ctl}/fake-boot#g")"; fi ;; esac`,
      'exec sh -c "$*"',
      '',
    ].join('\n'),
  )
  const scp = join(bin, 'scp')
  writeFileSync(
    scp,
    [
      '#!/bin/sh',
      'while [ "$1" != -- ]; do shift; done',
      'shift',
      `case "$1" in ${NODE}:*out.bundle) if [ -e '${ctl}/fail-pull' ]; then echo 'Connection reset' >&2; exit 1; fi ;; esac`,
      `exec cp "\${1#${NODE}:}" "\${2#${NODE}:}"`,
      '',
    ].join('\n'),
  )
  chmodSync(ssh, 0o755)
  chmodSync(scp, 0o755)
  const kt = join(dir, 'tmp')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_TMPDIR: kt,
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_TSC_CACHE_FILE: join(dir, 'no-seed'),
    KOVO_STRICT_CACHE_FILE: join(dir, 'no-strict-seed'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: NODE, repoDir: remote },
      ],
    }),
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: scp,
  }
  delete env.NODE_TEST_CONTEXT
  const run = (cmd: string) => {
    const argv = [
      'remote-exec',
      '--host',
      NODE,
      '--node-name',
      NODE,
      '--branch',
      BRANCH,
      '--cmd',
      cmd,
      '--json',
    ]
    const r = spawnSync(process.execPath, [join(ROOT, 'scripts/pool-scheduler.mjs'), ...argv], {
      cwd: local,
      env,
      encoding: 'utf8',
    })
    const out = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as Record<string, unknown>
    return { ...r, out }
  }
  /** What the node holds: every finished result, as its own `out.json` tells it. */
  const results = () =>
    globSync(join(kt, 'kovo-remote-??????', 'out.json')).map(f => {
      const note = JSON.parse(readFileSync(f, 'utf8')) as Record<string, string>
      return { ...note, remoteTmp: dirname(f) } as Record<string, string>
    })
  const ledger = join(dir, 'state', 'remote-stranded-bundles.jsonl')
  return { dir, local, remote, kt, ctl, run, results, ledger }
}

test('G1 real process: a node that rebooted under the job reports node_lost exit 75, not a job failure', t => {
  const { ctl, run } = sandbox(t)
  writeFileSync(join(ctl, 'drop'), '')
  // Same boot: the job's own trap ran (exit record, REMOTE_TMP removed), so the 255 is the job's.
  const own = run('true')
  assert.equal(own.out.reason, 'job_failed', own.stderr)
  assert.notEqual(own.out.exitCode, 75)
  assert.doesNotMatch(own.stderr, /REMOTE_NODE_LOST/)
  // The node is back (sshd answers) with a new boot id before the re-probe: node_lost, retried on a sibling.
  writeFileSync(join(ctl, 'fake-boot'), `${OTHER_BOOT}\n`)
  const lost = run('true')
  assert.equal(lost.status, 75, lost.stderr)
  assert.equal(lost.out.exitCode, 75)
  assert.equal(lost.out.reason, 'node_lost')
  assert.match(
    lost.stderr,
    /REMOTE_NODE_LOST host=kovo-test-a exit=75 detail=".*rebooted \(boot_id /,
  )
})

test('G6 real process: the preflight GC removes dead kovo-remote-* dirs + worktrees and keeps every live one', async t => {
  const { remote, kt, run } = sandbox(t)
  mkdirSync(kt)
  const bootMs = Date.now() - uptime() * 1000
  const make = (
    name: string,
    owner: string | null,
    o: { mtimeMs?: number; bundle?: boolean } = {},
  ) => {
    const d = join(kt, `kovo-remote-${name}`)
    mkdirSync(d)
    git(remote, 'worktree', 'add', '-q', '-b', `kovo-job-${name}`, join(d, 'wt'), 'HEAD')
    if (owner !== null) writeFileSync(join(d, 'kovo-owner'), `${owner}\n`)
    if (o.bundle) writeFileSync(join(d, 'out.bundle'), 'bundle')
    const when = new Date(o.mtimeMs ?? Date.now() - 3 * HOURS)
    utimesSync(d, when, when)
    return d
  }
  const dead = {
    PRIOR1: make('PRIOR1', `${OTHER_BOOT} 4242`),
    DEAD01: make('DEAD01', `${BOOT} ${deadPid()}`),
    LEGACY: make('LEGACY', null, { mtimeMs: bootMs - 3 * HOURS }), // written before owner records existed
  }
  const kept = {
    LIVE01: make('LIVE01', `${BOOT} ${process.pid}`),
    YOUNG1: make('YOUNG1', `${OTHER_BOOT} 4242`, { mtimeMs: Date.now() - 60_000 }),
    STRAND: make('STRAND', `${OTHER_BOOT} 4242`, { bundle: true }), // a stranded result: G7 collects it
    HELD01: make('HELD01', `${BOOT} -`), // preflight allocated it, the coordinator is still shipping
    CWDIN1: make('CWDIN1', `${OTHER_BOOT} 4242`),
  }
  // A live process (this test) works inside CWDIN1: never collected, whatever its record says.
  const home = process.cwd()
  process.chdir(join(kept.CWDIN1, 'wt'))
  t.after(() => process.chdir(home))
  const r = run('true')
  assert.equal(r.out.reason, 'pass', r.stderr)
  const log = join(kt, '.kovo-remote-gc.log')
  for (let i = 0; i < 100 && !existsSync(log); i++) await new Promise(res => setTimeout(res, 50))
  const report = readFileSync(log, 'utf8')
  process.chdir(home)
  assert.match(report, /^remote-tmp-gc: scanned=\d+ removed=3 .*stranded=1 failed=0 boot=/m)
  assert.match(report, /removed .*kovo-remote-PRIOR1 \(prior boot 00000000-/)
  assert.match(report, /removed .*kovo-remote-DEAD01 \(owner pid \d+ dead\)/)
  assert.match(
    report,
    /removed .*kovo-remote-LEGACY \(no owner record, last modified before this boot\)/,
  )
  for (const d of Object.values(dead)) assert.equal(existsSync(d), false, `${d} collected`)
  for (const d of Object.values(kept))
    assert.ok(existsSync(join(d, 'wt', 'a.txt')), `${d} kept intact`)
  const list = git(remote, 'worktree', 'list', '--porcelain')
  for (const name of Object.keys(dead))
    assert.ok(!list.includes(`kovo-remote-${name}`), `${name} pruned`)
  for (const name of Object.keys(kept))
    assert.ok(list.includes(`kovo-remote-${name}/wt`), `${name} registered`)
  assert.equal(
    readFileSync(join(kt, '.kovo-remote-gc.err'), 'utf8'),
    '',
    'the GC wrote no crash output',
  )
})

test('G7 real process: a REMOTE_BUNDLE_KEPT result stays on the node and is fetched on its next preflight', t => {
  const { local, ctl, run, results, ledger } = sandbox(t)
  writeFileSync(join(ctl, 'fail-pull'), '')
  const first = run("git -c user.name=t -c user.email=t@t commit -q --allow-empty -m 'job result'")
  assert.equal(first.out.reason, 'pull_bundle_failed', first.stderr)
  assert.equal(first.out.exitCode, 76)
  assert.match(first.stderr, /REMOTE_BUNDLE_KEPT /)
  const [row, ...others] = results()
  assert.deepEqual(others, [])
  assert.equal(row?.repoDir, local)
  assert.equal(row?.branch, BRANCH)
  assert.ok(existsSync(join(row?.remoteTmp ?? '', 'out.bundle')), 'the only copy stays on the node')
  assert.equal(
    spawnSync('git', ['-C', local, 'rev-parse', '-q', '--verify', `refs/heads/${BRANCH}`]).status,
    1,
  )

  // The node answers again: the next job's preflight collects the stranded result before shipping its own.
  rmSync(join(ctl, 'fail-pull'))
  const second = run('true')
  assert.equal(second.out.reason, 'pass', second.stderr)
  assert.match(
    second.stderr,
    /REMOTE_BUNDLE_RECOVERED host=kovo-test-a .* outcome=fetched ref=refs\/heads\/agents\/p1-job/,
  )
  assert.equal(git(local, 'rev-parse', `refs/heads/${BRANCH}`), row?.sha)
  assert.equal(existsSync(row?.remoteTmp ?? ''), false, 'the remote dir is removed after the fetch')
  assert.deepEqual(results(), [])
  assert.equal(existsSync(ledger), false, 'the host keeps no list')
  // Exactly once: a third visit finds nothing pending.
  assert.doesNotMatch(run('true').stderr, /REMOTE_BUNDLE_RECOVERED/)
})

const commit = (file: string) =>
  `echo ${file} > ${file} && git add ${file} && git -c user.name=t -c user.email=t@t commit -qm ${file}`
const filesOf = (repo: string, ref: string) =>
  git(repo, 'ls-tree', '--name-only', ref)
    .split('\n')
    .filter(f => f.startsWith('run-'))

test('G7 real process: a re-dispatched stream continues from the commits it recovers', t => {
  const { local, ctl, run } = sandbox(t)
  writeFileSync(join(ctl, 'fail-pull'), '')
  assert.equal(run(commit('run-1')).out.reason, 'pull_bundle_failed')
  rmSync(join(ctl, 'fail-pull'))
  const second = run(commit('run-2'))
  assert.equal(second.out.reason, 'pass', second.stderr)
  assert.match(second.stderr, /REMOTE_JOB_CONTINUES_RECOVERED branch=agents\/p1-job /)
  assert.deepEqual(filesOf(local, BRANCH), ['run-1', 'run-2'], second.stderr)
})

test('G7 real process: a re-dispatch planned on another base keeps the recovered commits under a ref', t => {
  const { local, ctl, run, results } = sandbox(t)
  writeFileSync(join(ctl, 'fail-pull'), '')
  assert.equal(run(commit('run-1')).out.reason, 'pull_bundle_failed')
  const sha = results()[0]?.sha
  rmSync(join(ctl, 'fail-pull'))
  git(local, 'commit', '-q', '--allow-empty', '-m', 'main moved on')
  const second = run(commit('run-2'))
  assert.equal(second.out.reason, 'pass', second.stderr)
  assert.deepEqual(filesOf(local, BRANCH), ['run-2'])
  const kept = /REMOTE_PULL_REPLACES .* kept=(\S+) /.exec(second.stderr)?.[1]
  assert.ok(kept, second.stderr)
  assert.equal(git(local, 'rev-parse', kept), sha)
})

test('G8 real process: a REMOTE_JOB_KEPT dir is marked kept and the next preflight GC never collects it', async t => {
  const { remote, kt, run } = sandbox(t)
  // The job commits, then blocks refs/kovo-out/<runId> (a D/F ref conflict) so the out-ref / bundle step fails.
  const first = run(
    "git -c user.name=t -c user.email=t@t commit -q --allow-empty -m 'job result' && " +
      'b=$(git rev-parse --abbrev-ref HEAD) && git update-ref "refs/kovo-out/${b#kovo-job-}/block" HEAD',
  )
  assert.equal(first.out.reason, 'out_bundle_failed', first.stderr)
  const keptDir = String(first.out.remoteKept).replace(`${NODE}:`, '')
  const branch = readFileSync(join(keptDir, 'out.kept'), 'utf8').trim()
  assert.match(branch, /^refs\/heads\/kovo-job-\d{13}-\d+-[0-9a-f]+$/)
  const sha = git(join(keptDir, 'wt'), 'rev-parse', 'HEAD')
  assert.equal(git(remote, 'rev-parse', branch), sha)
  // Past the grace margin, owner shell gone: only the kept state protects it now.
  const when = new Date(Date.now() - 3 * HOURS)
  utimesSync(keptDir, when, when)
  const log = join(kt, '.kovo-remote-gc.log')
  rmSync(log, { force: true })
  const second = run('true')
  assert.equal(second.out.reason, 'pass', second.stderr)
  for (let i = 0; i < 100 && !existsSync(log); i++) await new Promise(res => setTimeout(res, 50))
  const report = readFileSync(log, 'utf8')
  assert.match(report, /^remote-tmp-gc: .* kept=1 .*failed=0 boot=/m)
  assert.doesNotMatch(report, /removed .*kovo-remote-/)
  assert.ok(existsSync(join(keptDir, 'wt')), 'kept worktree survives the GC')
  assert.equal(git(remote, 'rev-parse', branch), sha, 'job branch still holds the finished commit')
})

test("G9 real process: a job's stale-ref sweep keeps the branch of a kept job dir and prunes unkept ones", t => {
  const { remote, kt, run } = sandbox(t)
  mkdirSync(kt)
  const stamp = String(Date.now() - 3 * HOURS) // past the stale-ref TTL
  const keptBranch = `kovo-job-${stamp}-11-aa`
  const staleBranch = `kovo-job-${stamp}-22-bb`
  // Both unattached (worst case: the worktree is gone); only the kept dir's marker protects its branch.
  git(remote, 'branch', keptBranch, 'HEAD')
  git(remote, 'branch', staleBranch, 'HEAD')
  const keptDir = join(kt, 'kovo-remote-KEPT01')
  mkdirSync(keptDir)
  writeFileSync(join(keptDir, 'out.kept'), `refs/heads/${keptBranch}\n`)
  const has = (b: string) =>
    spawnSync('git', ['-C', remote, 'rev-parse', '-q', '--verify', `refs/heads/${b}`]).status === 0
  const r = run('true')
  assert.equal(r.out.reason, 'pass', r.stderr)
  assert.match(r.stderr, /KOVO_STALE_JOB_REFS_PRUNED 1/)
  assert.ok(has(keptBranch), 'kept job branch survives the sweep')
  assert.equal(has(staleBranch), false, 'an unkept stale job branch is still pruned')
  // Consumed: once the host takes the result (dir removed), the branch is ordinary stale garbage again.
  rmSync(keptDir, { recursive: true })
  assert.match(run('true').stderr, /KOVO_STALE_JOB_REFS_PRUNED 1/)
  assert.equal(has(keptBranch), false)
})

test('G9 real process: the sweep also removes what a killed run was shipped, never those of a live or kept one', t => {
  const { remote, kt, run } = sandbox(t)
  mkdirSync(kt)
  const old = String(Date.now() - 3 * HOURS)
  const [killed, live, kept] = [`${old}-11-aa`, `${old}-22-bb`, `${old}-33-cc`]
  const sent = (id: string) => ['', '-base', '-x0'].map(s => `refs/kovo-transfer/${id}${s}`)
  const others = [`refs/kovo-transfer/${Date.now()}-44-dd`, 'refs/kovo-transfer/by-hand']
  for (const ref of [killed, live, kept].flatMap(sent).concat(others))
    git(remote, 'update-ref', ref, 'HEAD')
  git(remote, 'worktree', 'add', '-q', '-b', `kovo-job-${live}`, join(kt, 'live-wt'))
  git(remote, 'branch', `kovo-job-${kept}`, 'HEAD')
  mkdirSync(join(kt, 'kovo-remote-KEPT01'))
  writeFileSync(join(kt, 'kovo-remote-KEPT01', 'out.kept'), `refs/heads/kovo-job-${kept}\n`)
  const r = run('true')
  assert.equal(r.out.reason, 'pass', r.stderr)
  assert.match(r.stderr, /KOVO_STALE_JOB_REFS_PRUNED 3/)
  const left = git(remote, 'for-each-ref', '--format=%(refname)', 'refs/kovo-transfer').split('\n')
  assert.deepEqual(left.sort(), [...sent(live), ...sent(kept), ...others].sort())
})

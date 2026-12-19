/**
 * Power-cut recovery P1: G1 (boot-id fast-reboot race), G5 (offline != missing capability), G6 (remote
 * `kovo-remote-*` GC) and G7 (stranded REMOTE_BUNDLE_KEPT results collected when the node answers again).
 * Real processes throughout: the generated remote sh scripts run under /bin/sh on this host, the GC runs as the real
 * detached `node -e` launched by the preflight, and `pool-scheduler.mjs remote-exec` runs end to end over PATH-shim
 * `ssh` / `scp` (KOVO_SSH_BIN / KOVO_SCP_BIN) that execute the "remote" side locally.
 */
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  BOOT_ID_PATH,
  REMOTE_EXIT_FILE,
  REMOTE_OWNER_FILE,
  buildNodeIdentityProbeScript,
  classifyPostStartIdentity,
  parseNodeIdentity,
} from '../scripts/lib/node-boot-identity.mts'
import { attributePostStartExit } from '../scripts/lib/remote-job-launch.mts'
import { REMOTE_TMP_GC_JS, REMOTE_TMP_GC_LOG } from '../scripts/lib/remote-tmp-gc.mts'
import {
  pendingStrandedBundles,
  recordStrandedBundle,
  recoverStrandedBundles,
} from '../scripts/lib/remote-stranded-bundles.mts'
import { execFilePromise } from '../scripts/lib/pool-remote-run.mts'

type Row = Record<string, unknown>
type Decision = { action: string; reason?: string; rejected?: { node: string; reason: string }[] }
const sched = (await import('../scripts/pool-scheduler.mjs' as string)) as {
  selectNode: (nodes: Row[], job: string, inflight: Row, opts: Row) => Decision
  buildRemotePreflightScript: (o: Row) => string
  parseRemotePreflight: (s: string) => (Row & { bootId: string | null; remoteTmp: string }) | null
}

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const NODE = 'kovo-test-a'
const BOOT = readFileSync(BOOT_ID_PATH, 'utf8').trim()
const OTHER_BOOT = '00000000-1111-2222-3333-444444444444'
const HOURS = 3600 * 1000

function scratch(t: TestContext, tag: string): string {
  const dir = mkdtempSync(join(tmpdir(), `powercut-p1-${tag}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

/** A pid that existed and is now gone (a reaped child). */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  return Number(r.stdout)
}

// --- G1 --------------------------------------------------------------------------------------------------------

const stream = (code: number | null) => ({ code, error: undefined, stdinError: undefined }) as never

test('G1: a node that answers with a NEW boot id after a post-start ssh 255 is node_lost (exit 75)', async () => {
  let probes = 0
  const identity = `__KOVO_NODE_IDENTITY__=${OTHER_BOOT} gone gone\n`
  const probe = async () => (probes++, { code: 0, stdout: identity })
  const lost = await attributePostStartExit(stream(255), true, NODE, probe, BOOT)
  assert.equal(lost.kind, 'node_lost')
  assert.equal(lost.kind === 'node_lost' && lost.exitCode, 75)
  assert.match(lost.kind === 'node_lost' ? lost.detail : '', /rebooted \(boot_id /)
  // The same answer on the same boot (the trap removed REMOTE_TMP) leaves the job's own 255 standing.
  const same = `__KOVO_NODE_IDENTITY__=${BOOT} gone gone\n`
  const own = await attributePostStartExit(stream(255), true, NODE, async () => ({ code: 0, stdout: same }), BOOT)
  assert.deepEqual(own, { kind: 'job_exit' })
  // Unreachable stays node_lost; a non-255 exit is never probed.
  const gone = await attributePostStartExit(stream(255), true, NODE, async () => ({ code: null, stdout: '', error: 'timeout' }), BOOT)
  assert.equal(gone.kind, 'node_lost')
  assert.deepEqual(await attributePostStartExit(stream(1), true, NODE, probe, BOOT), { kind: 'job_exit' })
  assert.equal(probes, 1)
})

test('G1: classifyPostStartIdentity — dead owner without exit record is node_lost; exit record / live owner stand', () => {
  const id = (owner: string, exit: string, boot = BOOT) => parseNodeIdentity(`__KOVO_NODE_IDENTITY__=${boot} ${owner} ${exit}`)
  assert.equal(classifyPostStartIdentity(BOOT, id('dead', 'none')).kind, 'node_lost')
  assert.equal(classifyPostStartIdentity(BOOT, id('dead', 'rc:255')).kind, 'job_exit')
  assert.equal(classifyPostStartIdentity(BOOT, id('alive', 'none')).kind, 'job_exit')
  assert.equal(classifyPostStartIdentity(null, id('gone', 'gone', OTHER_BOOT)).kind, 'job_exit', 'no preflight boot id: no reboot claim')
  assert.equal(classifyPostStartIdentity(BOOT, parseNodeIdentity('garbage')).kind, 'job_exit')
})

test('G1: the real identity probe script reports boot id, owner liveness and the exit record', t => {
  const dir = scratch(t, 'probe')
  const run = (tmp: string) => parseNodeIdentity(spawnSync('sh', ['-c', buildNodeIdentityProbeScript(tmp)], { encoding: 'utf8' }).stdout)
  const tmp = join(dir, 'kovo-remote-AAAAAA')
  mkdirSync(tmp)
  writeFileSync(join(tmp, REMOTE_OWNER_FILE), `${BOOT} ${deadPid()}\n`)
  assert.deepEqual(run(tmp), { bootId: BOOT, owner: 'dead', exit: { kind: 'none' } })
  writeFileSync(join(tmp, REMOTE_OWNER_FILE), `${BOOT} ${process.pid}\n`)
  writeFileSync(join(tmp, REMOTE_EXIT_FILE), '255\n')
  assert.deepEqual(run(tmp), { bootId: BOOT, owner: 'alive', exit: { kind: 'recorded', code: 255 } })
  assert.deepEqual(run(join(dir, 'kovo-remote-gone00')), { bootId: BOOT, owner: 'gone', exit: { kind: 'gone' } })
})

// --- G5 --------------------------------------------------------------------------------------------------------

const GB = 1024 * 1024
const poolNode = (name: string, over: Row = {}): Row => ({
  name,
  host: name,
  local: false,
  interactive: false,
  online: true,
  load1: 2,
  load5: 2,
  nproc: 32,
  memTotalKb: 128 * GB,
  memAvailKb: 110 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  diskAvailGb: 500,
  activeContainers: 0,
  activeEphemeralContainers: 0,
  ...over,
})

test('G5: an offline node is a transient `offline` wait, never a permanent requires_<cap> refusal', () => {
  // An offline probe advertises no capability flags at all.
  const offline = { name: 'kvm-node', host: 'kvm-node', local: false, online: false, offlineReason: 'timeout' }
  const d = sched.selectNode([offline], 'coding-worker', {}, { requiredCap: 'kvm' })
  assert.equal(d.action, 'wait', JSON.stringify(d))
  assert.equal(d.reason, 'nodes_unavailable')
  assert.deepEqual(d.rejected?.map(r => r.reason), ['offline'])
  // An online node that truly lacks the capability still refuses permanently.
  const noKvm = poolNode('plain', { hasKvm: false })
  const both = sched.selectNode([offline, noKvm], 'coding-worker', {}, { requiredCap: 'kvm' })
  const reasons = Object.fromEntries((both.rejected ?? []).map(r => [r.node, r.reason]))
  assert.deepEqual(reasons, { plain: 'requires_kvm', 'kvm-node': 'offline' })
  assert.equal(both.reason, 'nodes_unavailable')
})

// --- G6 --------------------------------------------------------------------------------------------------------

function gcFixture(t: TestContext) {
  const dir = scratch(t, 'gc')
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'commit', '-q', '--allow-empty', '-m', 'base')
  const kt = join(dir, 'tmp')
  mkdirSync(kt)
  const btimeMs = Number(/^btime (\d+)$/m.exec(readFileSync('/proc/stat', 'utf8'))?.[1]) * 1000
  const make = (name: string, owner: string | null, opts: { ageMs?: number; mtimeMs?: number; bundle?: boolean } = {}) => {
    const d = join(kt, `kovo-remote-${name}`)
    mkdirSync(d)
    git(repo, 'worktree', 'add', '-q', '-b', `kovo-job-${name}`, join(d, 'wt'), 'main')
    if (owner !== null) writeFileSync(join(d, REMOTE_OWNER_FILE), `${owner}\n`)
    if (opts.bundle) writeFileSync(join(d, 'out.bundle'), 'bundle')
    const when = new Date(opts.mtimeMs ?? Date.now() - (opts.ageMs ?? 3 * HOURS))
    utimesSync(d, when, when)
    return d
  }
  const worktrees = () => git(repo, 'worktree', 'list', '--porcelain')
  return { dir, repo, kt, btimeMs, make, worktrees }
}

test('G6: GC removes prior-boot / dead-owner kovo-remote-* dirs + worktrees and keeps live, young and stranded ones', t => {
  const { kt, btimeMs, make, worktrees } = gcFixture(t)
  const priorBoot = make('PRIOR1', `${OTHER_BOOT} 4242`)
  const deadOwner = make('DEAD01', `${BOOT} ${deadPid()}`)
  const legacy = make('LEGACY', null, { mtimeMs: btimeMs - 3 * HOURS })
  const live = make('LIVE01', `${BOOT} ${process.pid}`)
  const young = make('YOUNG1', `${OTHER_BOOT} 4242`, { ageMs: 60_000 })
  const stranded = make('STRAND', `${OTHER_BOOT} 4242`, { bundle: true })
  const held = make('HELD01', `${BOOT} -`) // preflight allocated, coordinator still shipping
  const cwdInside = make('CWDIN1', `${OTHER_BOOT} 4242`)
  const sleeper = spawn('sleep', ['30'], { cwd: join(cwdInside, 'wt'), stdio: 'ignore' })
  t.after(() => sleeper.kill('SIGKILL'))
  // Re-age the cwd dir: nothing in it changed, the sleeper only holds it as cwd.
  utimesSync(cwdInside, new Date(Date.now() - 3 * HOURS), new Date(Date.now() - 3 * HOURS))

  const r = spawnSync(process.execPath, ['-e', REMOTE_TMP_GC_JS, '--', kt, String(2 * HOURS), '-'], {
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  for (const d of [priorBoot, deadOwner, legacy]) assert.equal(existsSync(d), false, `${d} collected`)
  for (const d of [live, young, stranded, held, cwdInside]) assert.equal(existsSync(join(d, 'wt')), true, `${d} kept`)
  assert.match(r.stdout, /^remote-tmp-gc: scanned=8 removed=3 young=1 live=3 stranded=1 failed=0 /m)
  assert.match(r.stdout, /removed .*kovo-remote-PRIOR1 \(prior boot /)
  assert.match(r.stdout, /removed .*kovo-remote-DEAD01 \(owner pid \d+ dead\)/)
  const list = worktrees()
  for (const name of ['PRIOR1', 'DEAD01', 'LEGACY']) assert.ok(!list.includes(`kovo-remote-${name}`), `${name} pruned`)
  for (const name of ['LIVE01', 'YOUNG1', 'STRAND', 'HELD01', 'CWDIN1']) assert.ok(list.includes(`kovo-remote-${name}`))
})

test('G6 real process: the remote preflight launches the GC detached and still returns its marker at once', async t => {
  const { repo, kt, make, worktrees } = gcFixture(t)
  const stale = make('STALE1', `${OTHER_BOOT} 4242`)
  const sha = git(repo, 'rev-parse', 'HEAD')
  const script = sched.buildRemotePreflightScript({ remoteRepoDir: repo, sha, layout: { tmp: kt } })
  const r = spawnSync('sh', ['-c', script], { encoding: 'utf8', timeout: 10_000 })
  assert.equal(r.status, 0, r.stderr)
  const pre = sched.parseRemotePreflight(r.stdout)
  assert.equal(pre?.bootId, BOOT, 'preflight reports the node boot id')
  assert.equal(readFileSync(join(pre?.remoteTmp ?? '', REMOTE_OWNER_FILE), 'utf8'), `${BOOT} -\n`)
  const log = join(kt, REMOTE_TMP_GC_LOG)
  for (let i = 0; i < 100 && !existsSync(log); i++) await new Promise(res => setTimeout(res, 50))
  assert.match(readFileSync(log, 'utf8'), /^remote-tmp-gc: scanned=2 removed=1 young=1 /m)
  assert.equal(existsSync(stale), false)
  assert.ok(!worktrees().includes('kovo-remote-STALE1'))
  assert.equal(statSync(join(kt, '.kovo-remote-gc.err')).size, 0, 'the GC wrote no crash output')
})

// --- G1 + G7 end to end ----------------------------------------------------------------------------------------

function remoteExecSandbox(t: TestContext) {
  const dir = scratch(t, 'exec')
  const local = join(dir, 'local')
  mkdirSync(local)
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'a.txt'), 'a\n')
  symlinkSync(join(ROOT, 'scripts'), join(local, 'scripts'))
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'base')
  const remote = join(dir, 'remote-repo')
  git(dir, 'clone', '-q', local, remote)
  const ctl = join(dir, 'ctl') // control files: drop-after-job, fake-boot, fail-pull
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
      // The job ran, then the session died (power cut): ssh exits 255.
      `case "$*" in *job.sh*) sh -c "$*"; if [ -e '${ctl}/drop' ]; then exit 255; fi; exit ;; esac`,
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
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_TMPDIR: join(dir, 'tmp'),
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
    const argv = ['remote-exec', '--host', NODE, '--node-name', NODE, '--branch', 'agents/p1-job', '--cmd', cmd, '--json']
    const r = spawnSync(process.execPath, [join(ROOT, 'scripts/pool-scheduler.mjs'), ...argv], {
      cwd: local,
      env,
      encoding: 'utf8',
    })
    const out = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as Row
    return { ...r, out }
  }
  return { dir, local, ctl, env, run }
}

test('G1 real process: remote-exec whose node rebooted under the job reports node_lost exit 75, not a job failure', t => {
  const { ctl, run } = remoteExecSandbox(t)
  writeFileSync(join(ctl, 'drop'), '')
  // Same boot: the job's own trap ran and removed REMOTE_TMP, so the 255 is the job's.
  const own = run('true')
  assert.notEqual(own.out.exitCode, 75, own.stderr)
  assert.equal(own.out.reason, 'job_failed', own.stderr)
  assert.doesNotMatch(own.stderr, /REMOTE_NODE_LOST/)
  // The node came back (sshd answers) with a new boot id before the re-probe: node_lost, retried elsewhere.
  writeFileSync(join(ctl, 'fake-boot'), `${OTHER_BOOT}\n`)
  const lost = run('true')
  assert.equal(lost.out.exitCode, 75, lost.stderr)
  assert.equal(lost.out.reason, 'node_lost')
  assert.equal(lost.status, 75)
  assert.match(lost.stderr, /REMOTE_NODE_LOST host=kovo-test-a exit=75 detail=".*rebooted \(boot_id /)
})

test('G7 real process: a REMOTE_BUNDLE_KEPT result is recorded and fetched on the node\'s next preflight', t => {
  const { local, ctl, env, run } = remoteExecSandbox(t)
  const commit = "git -c user.name=t -c user.email=t@t commit -q --allow-empty -m 'job result'"
  writeFileSync(join(ctl, 'fail-pull'), '')
  const first = run(commit)
  assert.equal(first.out.reason, 'pull_bundle_failed', first.stderr)
  assert.equal(first.out.exitCode, 76)
  assert.match(first.stderr, /REMOTE_BUNDLE_KEPT /)
  const { pending } = pendingStrandedBundles(env)
  assert.equal(pending.length, 1)
  assert.ok(existsSync(join(pending[0]?.remoteTmp ?? '', 'out.bundle')))
  assert.equal(spawnSync('git', ['-C', local, 'rev-parse', '--verify', '-q', 'refs/heads/agents/p1-job']).status, 1)

  // The node answers again: the next job's preflight collects the stranded result first.
  rmSync(join(ctl, 'fail-pull'))
  const second = run('true')
  assert.equal(second.out.reason, 'pass', second.stderr)
  assert.match(second.stderr, /REMOTE_BUNDLE_RECOVERED host=kovo-test-a .* outcome=fetched ref=refs\/heads\/agents\/p1-job/)
  assert.equal(git(local, 'rev-parse', 'refs/heads/agents/p1-job'), pending[0]?.sha)
  assert.equal(existsSync(pending[0]?.remoteTmp ?? ''), false, 'the remote dir is removed after the fetch')
  assert.equal(pendingStrandedBundles(env).pending.length, 0)
})

test('G7: recovery never rewinds a branch that moved meanwhile (parks it) and resolves a vanished bundle as gone', async t => {
  const dir = scratch(t, 'park')
  const local = join(dir, 'local')
  mkdirSync(local)
  git(local, 'init', '-q', '-b', 'main')
  git(local, 'commit', '-q', '--allow-empty', '-m', 'base')
  git(local, 'commit', '-q', '--allow-empty', '-m', 'result')
  const sha = git(local, 'rev-parse', 'HEAD')
  const remoteTmp = join(dir, 'tmp', 'kovo-remote-PARK01')
  mkdirSync(remoteTmp, { recursive: true })
  git(local, 'update-ref', 'refs/kovo-out/run-park', sha)
  git(local, 'bundle', 'create', '-q', join(remoteTmp, 'out.bundle'), 'refs/kovo-out/run-park')
  git(local, 'update-ref', '-d', 'refs/kovo-out/run-park')
  git(local, 'branch', 'agents/moved', 'HEAD~1') // the branch went elsewhere meanwhile (not an ancestor-of path)
  git(local, 'checkout', '-q', 'agents/moved')
  git(local, 'commit', '-q', '--allow-empty', '-m', 'other work')
  git(local, 'checkout', '-q', 'main')
  const moved = git(local, 'rev-parse', 'agents/moved')
  const env = { ...process.env, KOVO_STATE_DIR: join(dir, 'state') }
  recordStrandedBundle(env, { runId: 'run-park', host: NODE, remoteTmp, branch: 'agents/moved', repoDir: local, sha })
  recordStrandedBundle(env, { runId: 'run-gone', host: NODE, remoteTmp: join(dir, 'tmp', 'kovo-remote-GONE01'), branch: 'x', repoDir: local, sha })
  recordStrandedBundle(env, { runId: 'run-other', host: 'kovo-test-b', remoteTmp, branch: 'y', repoDir: local, sha })
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'ssh'), '#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\nshift 2\nexec sh -c "$*"\n')
  writeFileSync(join(bin, 'scp'), `#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\nshift\nexec cp "\${1#${NODE}:}" "$2"\n`)
  chmodSync(join(bin, 'ssh'), 0o755)
  chmodSync(join(bin, 'scp'), 0o755)
  const said: string[] = []
  const localTmp = join(dir, 'ltmp')
  mkdirSync(localTmp)
  const io = { host: NODE, repoDir: local, localTmp, sshTimeoutMs: 3000, sshBin: join(bin, 'ssh'), scpBin: join(bin, 'scp'), execCmd: execFilePromise, env, say: (l: string) => said.push(l) }
  assert.equal(await recoverStrandedBundles(io), 2)
  assert.equal(git(local, 'rev-parse', 'agents/moved'), moved, 'the moved branch is never rewound')
  assert.equal(git(local, 'rev-parse', 'refs/kovo-stranded/run-park'), sha)
  assert.ok(said.some(l => /REMOTE_BUNDLE_RECOVERED .*outcome=parked ref=refs\/kovo-stranded\/run-park/.test(l)), said.join('\n'))
  assert.ok(said.some(l => /REMOTE_BUNDLE_GONE host=kovo-test-a run=run-gone/.test(l)), said.join('\n'))
  assert.deepEqual(pendingStrandedBundles(env).pending.map(p => p.runId), ['run-other'], 'another host stays pending')
  assert.equal(await recoverStrandedBundles(io), 0)
})

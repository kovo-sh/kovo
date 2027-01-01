/**
 * The result of a remote job has one owner, the node that holds it. Real process: `pool-scheduler.mjs remote-exec` is
 * stopped with SIGKILL between each pair of writes, on the host and on the node, and the next job on that node brings
 * the commits home. `ssh`, `scp` and `git` are stand-ins that run on this machine and stop the process at a named step.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  chmodSync,
  existsSync,
  globSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { runRemoteJob } from '../scripts/lib/pool-remote-job.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const NODE = 'kovo-test-a'
const BRANCH = 'agents/result'

const sh = (...args: string[]) => spawnSync(args[0]!, args.slice(1), { encoding: 'utf8' })
function git(cwd: string, ...args: string[]): string {
  const r = sh('git', '-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args)
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
const commit = (file: string) =>
  `echo ${file} > ${file} && git add ${file} && git -c user.name=t -c user.email=t@t commit -qm ${file}`

function sandbox(t: TestContext) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-result-crash-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [local, remote, bin, ctl, kt] = ['local', 'remote-repo', 'bin', 'ctl', 'tmp'].map(d =>
    join(dir, d),
  ) as [string, string, string, string, string]
  for (const d of [local, bin, ctl]) mkdirSync(d)
  git(local, 'init', '-q', '-b', 'main')
  symlinkSync(join(ROOT, 'scripts'), join(local, 'scripts'))
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'base')
  git(dir, 'clone', '-q', local, remote)

  // `at <step>`: when this is the step to stop at, SIGKILL the process that started this command, once.
  const at = `at() { [ "$(cat '${ctl}/stop' 2>/dev/null)" = "$1" ] || return 0; rm '${ctl}/stop'; kill -9 $PPID; exit 1; }`
  const shim = (name: string, ...body: string[]) => {
    writeFileSync(join(bin, name), ['#!/bin/sh', at, ...body, ''].join('\n'))
    chmodSync(join(bin, name), 0o755)
    return join(bin, name)
  }
  const realGit = sh('sh', '-c', 'command -v git').stdout.trim()
  const realRm = sh('sh', '-c', 'command -v rm').stdout.trim()
  shim(
    'git',
    'case "$*" in',
    `  *" fetch "*out.bundle*|*" fetch "*stranded-*) '${realGit}' "$@" || exit; at fetched ;;`,
    `  *" bundle create "*out.bundle*) at bundle; '${realGit}' "$@" || exit; at bundled ;;`,
    `  *) exec '${realGit}' "$@" ;;`,
    'esac',
  )
  shim(
    'rm',
    `'${realRm}' "$@" || exit`,
    'case "$*" in *out.kept) at unmarked ;; *out.bundle) at unbundled ;; esac',
  )
  const ssh = shim(
    'ssh',
    'while [ "$1" != -- ]; do shift; done; shift 2',
    `[ ! -e '${ctl}/offline' ] || { echo 'Connection timed out' >&2; exit 255; }`,
    `HOME='${dir}' KOVO_TMPDIR='${kt}' sh -c "$*"; rc=$?`,
    `case "$*" in *"rm -rf '${kt}/"*) at removed ;; esac`,
    'exit $rc',
  )
  const scp = shim(
    'scp',
    'while [ "$1" != -- ]; do shift; done; shift',
    `case "$1" in *out.bundle) [ ! -e '${ctl}/fail-pull' ] || exit 1; at pull ;; esac`,
    `cp "\${1#${NODE}:}" "\${2#${NODE}:}" || exit`,
    'case "$1" in *out.bundle) at pulled ;; esac',
  )
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: `${bin}:${process.env.PATH}`,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_CACHE_DIR: join(dir, 'cache'),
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
  const hasBranch = () =>
    sh('git', '-C', local, 'rev-parse', '-q', '--verify', `refs/heads/${BRANCH}`).status === 0
  /** One job. Like the dispatcher, it is planned on the branch when there is one. */
  const run = async (cmd: string, stop?: string, to: readonly string[] = ['--branch', BRANCH]) => {
    if (stop) writeFileSync(join(ctl, 'stop'), stop)
    const args = ['remote-exec', '--host', NODE, '--node-name', NODE, ...to, '--json']
    args.push('--base-ref', hasBranch() ? BRANCH : 'HEAD', '--cmd', cmd)
    const argv = [join(ROOT, 'scripts/pool-scheduler.mjs'), ...args]
    const r = await spawnAsync(t, process.execPath, argv, { cwd: local, env, signal: t.signal })
    if (stop) assert.equal(existsSync(join(ctl, 'stop')), false, `never came to ${stop}`)
    return r
  }
  const bundles = () => globSync(join(kt, 'kovo-remote-??????', 'out.bundle'))
  const files = () => {
    const r = sh('git', '-C', local, 'ls-tree', '--name-only', `refs/heads/${BRANCH}`)
    return r.status === 0 ? r.stdout.split('\n').filter(f => f.startsWith('run-')) : []
  }
  /** A finished result whose dispatcher is gone: its folder on the node. */
  const strand = async () => {
    assert.equal((await run(commit('run-1'), 'pull')).signal, 'SIGKILL')
    const [bundle, ...others] = bundles()
    assert.ok(bundle && others.length === 0)
    return dirname(bundle)
  }
  const parked = () => git(local, 'for-each-ref', '--format=%(refname)', 'refs/kovo-stranded')
  return { dir, local, kt, ctl, env, run, strand, bundles, files, parked, hasBranch }
}

const HOST_STEPS = ['pull', 'pulled', 'fetched', 'removed'] as const

describe('a stop between two writes', { concurrency: 4 }, () => {
  for (const step of HOST_STEPS)
    it(`the dispatcher dies at "${step}": the next job on the node has the commits`, async t => {
      const s = sandbox(t)
      assert.equal((await s.run(commit('run-1'), step)).signal, 'SIGKILL')
      const next = await s.run('true')
      assert.equal(next.status, 0, next.stderr)
      assert.deepEqual(s.files(), ['run-1'], next.stderr)
      assert.deepEqual(s.bundles(), [], 'nothing is left on the node')
      assert.equal(s.parked(), '', 'no second copy')
    })

  for (const step of HOST_STEPS)
    it(`who collects it dies at "${step}" too: the one after has the commits`, async t => {
      const s = sandbox(t)
      await s.strand()
      assert.equal((await s.run('true', step)).signal, 'SIGKILL')
      const next = await s.run(commit('run-2'))
      assert.equal(next.status, 0, next.stderr)
      assert.deepEqual(s.files(), ['run-1', 'run-2'], next.stderr)
      assert.deepEqual(s.bundles(), [])
      assert.equal(s.parked(), '')
    })

  for (const step of ['bundled', 'unmarked'])
    it(`the job's shell on the node dies at "${step}": the finished bundle is collected`, async t => {
      const s = sandbox(t)
      assert.notEqual((await s.run(commit('run-1'), step)).status, 0)
      assert.equal(s.bundles().length, 1)
      const next = await s.run('true')
      assert.equal(next.status, 0, next.stderr)
      assert.deepEqual(s.files(), ['run-1'], next.stderr)
      assert.deepEqual(s.bundles(), [])
    })

  it('the node stops between the two halves of a removal: what is left is no result', async t => {
    const s = sandbox(t)
    const first = await s.run(commit('run-1'), 'unbundled')
    assert.equal(first.status, 0, first.stderr)
    assert.equal(globSync(join(s.kt, 'kovo-remote-??????', 'out.json')).length, 1)
    assert.deepEqual(s.bundles(), [])
    const next = await s.run('true')
    assert.equal(next.status, 0, next.stderr)
    assert.doesNotMatch(next.stderr, /REMOTE_BUNDLE_RECOVERED|REMOTE_RESULT_LEFT/)
    assert.deepEqual(s.files(), ['run-1'])
  })

  it("the job's shell on the node dies before the bundle: the folder is kept, and is no result", async t => {
    const s = sandbox(t)
    assert.notEqual((await s.run(commit('run-1'), 'bundle')).status, 0)
    const next = await s.run('true')
    assert.equal(next.status, 0, next.stderr)
    const [mark] = globSync(join(s.kt, 'kovo-remote-??????', 'out.kept'))
    assert.ok(mark, 'the folder with the only copy stays')
    assert.match(readFileSync(mark, 'utf8'), /^refs\/heads\/kovo-job-/)
    assert.ok(existsSync(join(dirname(mark), 'wt', 'run-1')))
    assert.deepEqual(s.files(), [])
  })

  it('the branch landed and went before the folder was removed: it does not come back', async t => {
    const s = sandbox(t)
    assert.equal((await s.run(commit('run-1'), 'fetched')).signal, 'SIGKILL')
    git(s.local, 'merge', '-q', '--no-ff', '-m', 'landed', BRANCH)
    git(s.local, 'branch', '-D', BRANCH)
    const next = await s.run('true')
    assert.equal(next.status, 0, next.stderr)
    assert.equal(s.hasBranch(), false, next.stderr)
    assert.deepEqual(s.bundles(), [])
  })
})

/** Changes what the result says of itself. */
const edit = (change: (note: Record<string, unknown>) => object) => (dir: string) => {
  const file = join(dir, 'out.json')
  const note = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>
  writeFileSync(file, `${JSON.stringify(change(note))}\n`)
}
const LEFT_ALONE: Record<string, (dir: string) => void> = {
  'its dispatcher runs': edit(n => ({ ...n, pid: process.pid, owner: bootIdentity(process.pid) })),
  // Our workers share one host name, and a dispatcher of another machine has another boot id.
  'its dispatcher is on another machine': edit(n => ({
    ...n,
    machine: 'another',
    owner: { host: hostname(), bootId: 'another', pidStart: null },
  })),
  'it does not say on which machine its dispatcher is': edit(({ machine: _, ...n }) => n),
  'it names no dispatcher': edit(({ pid: _, owner: __, ...n }) => n),
  'its dispatcher has no identity': edit(n => ({ ...n, owner: null })),
  'it belongs to another checkout': edit(n => ({ ...n, repoDir: '/elsewhere' })),
  'its note names a branch no job works on': edit(n => ({ ...n, branch: 'main' })),
  'its note is torn': dir => writeFileSync(join(dir, 'out.json'), '{"pid":1,"own'),
  'its note is empty': dir => writeFileSync(join(dir, 'out.json'), ''),
  'nothing says whose it is': dir => rmSync(join(dir, 'out.json')),
}

describe('a result that is not ours to take', { concurrency: 4 }, () => {
  for (const [why, change] of Object.entries(LEFT_ALONE))
    it(`${why}: it stays as it is`, async t => {
      const s = sandbox(t)
      const dir = await s.strand()
      const main = git(s.local, 'rev-parse', 'main')
      change(dir)
      const next = await s.run('true')
      assert.equal(next.status, 0, next.stderr)
      assert.deepEqual(s.bundles(), [join(dir, 'out.bundle')])
      assert.equal(s.hasBranch(), false)
      assert.equal(git(s.local, 'rev-parse', 'main'), main)
      // One line says why, except where nothing of ours is involved.
      const silent = why === 'it belongs to another checkout' || why === 'nothing says whose it is'
      assert.equal(/REMOTE_RESULT_LEFT \S+ \(its? /.test(next.stderr), !silent, next.stderr)
    })

  it('a process that dispatches many jobs collects what its own earlier job left; others wait for it', async t => {
    const s = sandbox(t)
    let log = ''
    const sink = { write: (c: unknown) => ((log += String(c)), true) }
    const here = (cmd: string) =>
      runRemoteJob({
        ...{ host: NODE, nodeName: NODE, repoDir: s.local, branch: BRANCH, env: s.env },
        ...{ cmd, stdout: sink, stderr: sink },
      })
    writeFileSync(join(s.ctl, 'fail-pull'), '')
    assert.equal((await here(commit('run-1'))).reason, 'pull_bundle_failed', log)
    rmSync(join(s.ctl, 'fail-pull'))
    const other = await s.run('true')
    assert.equal(other.status, 0, other.stderr)
    assert.equal(s.bundles().length, 1, 'this process still runs')
    assert.equal((await here('true')).reason, 'pass', log)
    assert.deepEqual(s.files(), ['run-1'], log)
    assert.deepEqual(s.bundles(), [])
  })

  it('the result of a repair session comes home to the branch of that session', async t => {
    const s = sandbox(t)
    const session = 'kovo-post-job/result/1-2-abc'
    edit(n => ({ ...n, branch: session }))(await s.strand())
    const next = await s.run('true')
    assert.equal(next.status, 0, next.stderr)
    assert.deepEqual(s.bundles(), [], next.stderr)
    assert.match(git(s.local, 'ls-tree', '--name-only', session), /^run-1$/m)
  })

  it('a job without a branch of its own runs the commit it was asked for, whatever was collected', async t => {
    const s = sandbox(t)
    const shared = 'kovo-remote/check'
    edit(n => ({ ...n, branch: shared }))(await s.strand())
    const note = join(s.dir, 'ran')
    const check = `git rev-parse HEAD > '${note}' && ${commit('run-2')}`
    const next = await s.run(check, undefined, ['--job-name', 'check'])
    assert.equal(next.status, 0, next.stderr)
    assert.equal(readFileSync(note, 'utf8').trim(), git(s.local, 'rev-parse', 'main'))
    assert.deepEqual(s.bundles(), [])
    // Its own result takes the shared name; the collected commits keep a ref.
    assert.match(git(s.local, 'ls-tree', '--name-only', shared), /^run-2$/m)
    assert.match(git(s.local, 'ls-tree', '--name-only', s.parked()), /^run-1$/m)
  })

  it('the node does not answer: no job runs, and the result stays', async t => {
    const s = sandbox(t)
    await s.strand()
    writeFileSync(join(s.ctl, 'offline'), '')
    const off = await s.run(`touch '${s.dir}/ran'`)
    assert.equal(off.status, 75, off.stderr)
    assert.match(off.stdout, /"reason":"ssh_unreachable"/)
    assert.equal(existsSync(join(s.dir, 'ran')), false)
    assert.equal(s.bundles().length, 1)
  })

  it('a row of an old dispatcher still brings its bundle home', async t => {
    const s = sandbox(t)
    const dir = await s.strand()
    const { runId, branch, repoDir, sha } = JSON.parse(
      readFileSync(join(dir, 'out.json'), 'utf8'),
    ) as Record<string, string>
    rmSync(join(dir, 'out.json'))
    const row = {
      kind: 'kept',
      runId,
      host: NODE,
      remoteTmp: dir,
      branch,
      repoDir,
      sha,
      at: 'then',
    }
    const ledger = join(s.dir, 'state', 'remote-stranded-bundles.jsonl')
    mkdirSync(dirname(ledger), { recursive: true })
    appendFileSync(ledger, `${JSON.stringify(row)}\n`)
    const next = await s.run('true')
    assert.equal(next.status, 0, next.stderr)
    assert.deepEqual(s.files(), ['run-1'], next.stderr)
    assert.deepEqual(s.bundles(), [])
    assert.match(readFileSync(ledger, 'utf8'), /\n\{"kind":"resolved",.*"outcome":"fetched"/)
  })
})

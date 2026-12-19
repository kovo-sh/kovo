/**
 * Orphan repair of a ticket whose recorded landing lease names a merge-regenerated file (`scripts/kernel-manifest.json`):
 * kovo-dispatch refuses a DAG lease naming one (dispatch-lease-rules.mts `autofixOwnedLeaseRefusal`), so the sweep's
 * replayed one-node `--dag` lease drops it (the train regenerates it without a lease) and the real dispatcher's
 * `--dag --dry-run` accepts the repair. Negative control: the unfiltered recorded lease is refused by the same real
 * dispatcher, and that refusal, read back by the sweep from the dispatch log, ledgers the dispatcher's own `error:`
 * line in the failure reason (not only `usage`). Real processes, temp git repo + queue; < 5s.
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const q = (await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)) as Rec
const sweep = (await import(pathToFileURL(join(LIB, 'merge-train-orphan-sweep.mts')).href)) as Rec
const { KERNEL_MANIFEST_LEASE_PATH } = (await import(
  pathToFileURL(join(LIB, 'dispatch-lease-rules.mts')).href
)) as Rec

const MINUTE = 60_000
const BRANCH = 'agents/regen-lease'
const STREAM = 'regen-lease'
const RECORDED = ['docs/**', KERNEL_MANIFEST_LEASE_PATH as string]
const DEAD_PID = 2 ** 22 + 11 // never in the injected (empty) process table: the dispatch has exited
const cliEnv = { ...process.env, KOVO_POOL_OFF: '1', CI: '' }
const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))
const tmp = (prefix: string) => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}

function repoWithBranch() {
  const dir = tmp('kovo-orphan-regen-repo-')
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  const commit = (file: string) => {
    mkdirSync(dirname(join(dir, file)), { recursive: true })
    writeFileSync(join(dir, file), `${file}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', file)
  }
  git('init', '-q', '-b', 'main')
  commit('README.md')
  git('checkout', '-q', '-b', BRANCH)
  commit('docs/guide.md')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  return { dir, sha }
}

const dispatch = (cwd: string, argv: readonly string[]) =>
  spawnSync(process.execPath, [SCRIPT, ...argv], { cwd, encoding: 'utf8', env: cliEnv })

/** One sweep over the failed ticket recorded with `RECORDED`; `logLines` is what the spawned dispatch writes. */
function sweepOnce(repo: string, sha: string, state: string, logLines: () => string) {
  const file = join(state, 'merge-train-queue.json')
  if (!existsSync(file)) {
    q.enqueueBranch(
      { branch: BRANCH, sha, stream: STREAM, lease: RECORDED, allowLedgers: true },
      { file },
    )
    q.markFailed(BRANCH, sha, { file, status: 'CONFLICT_DEFERRED', reason: 'conflict' })
  }
  const launched: { args: string[] }[] = []
  const says: string[] = []
  sweep.sweepOrphanRepairs({
    file,
    env: { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
    repo,
    intervalMs: MINUTE,
    now: () => Date.now() + 2 * MINUTE,
    say: (l: string) => says.push(l),
    processTable: () => [],
    acquireClaim: () => ({ release() {} }),
    kernelDiff: () => [],
    spawnDispatch: (launch: { args: string[]; logFile: string }) => {
      launched.push(launch)
      const logOffset = existsSync(launch.logFile) ? statSync(launch.logFile).size : 0
      appendFileSync(launch.logFile, logLines())
      return { pid: DEAD_PID, logOffset }
    },
  })
  return { launched, says }
}

describe('orphan repair replays a lease naming a merge-regenerated file', () => {
  test('the repair DAG drops scripts/kernel-manifest.json and kovo-dispatch --dag --dry-run accepts it', () => {
    const { dir, sha } = repoWithBranch()
    const state = tmp('kovo-orphan-regen-state-')
    const { launched } = sweepOnce(dir, sha, state, () => '[kovo-dispatch] DAG_START repair\n')
    assert.equal(launched.length, 1, 'the orphan sweep dispatches the repair')
    const dagFile = launched[0]!.args[launched[0]!.args.indexOf('--dag') + 1]!
    const [job] = JSON.parse(readFileSync(dagFile, 'utf8')).jobs
    assert.deepEqual(job.lease, ['docs/**'], 'the regenerated manifest left the replayed lease')
    assert.equal(job.allowLedgers, true)
    const r = dispatch(dir, [...launched[0]!.args, '--dry-run', '--json'])
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(JSON.parse(r.stdout).jobs[0].lease, ['docs/**'])
  })

  test('negative control: the unfiltered lease is refused, and the failure reason carries the error: line', () => {
    const { dir, sha } = repoWithBranch()
    const side = tmp('kovo-orphan-regen-side-')
    const brief = join(side, 'brief.md')
    writeFileSync(brief, 'Resolve the conflict.\n')
    const dag = join(side, 'dag.json')
    writeFileSync(dag, JSON.stringify([{ stream: STREAM, promptFile: brief, lease: RECORDED }]))
    const refused = dispatch(dir, ['--dag', dag, '--dry-run', '--json'])
    assert.notEqual(refused.status, 0, 'kovo-dispatch accepted a lease naming the kernel manifest')
    const errorLine = refused.stderr.split('\n').find(l => l.startsWith('[kovo-dispatch] error: '))
    assert.ok(errorLine?.includes(KERNEL_MANIFEST_LEASE_PATH), refused.stderr)

    // The sweep reads that real dispatcher output back from the repair's log slice.
    const state = tmp('kovo-orphan-regen-state-')
    const realOutput = () =>
      `${errorLine}\n[kovo-dispatch] DISPATCH_REJECTED stream=${STREAM} reason=usage\n`
    sweepOnce(dir, sha, state, realOutput) // dispatch
    const { says } = sweepOnce(dir, sha, state, realOutput) // reconcile the exited, rejected dispatch
    const failed = says.find(l =>
      l.startsWith(`merge-train: ORPHAN_REPAIR_FAILED branch=${BRANCH} `),
    )
    assert.ok(failed, says.join('\n'))
    const printed = JSON.parse(failed.slice(failed.indexOf('reason=') + 'reason='.length)) as string
    assert.equal(printed, `dispatch_rejected:usage ${errorLine!.slice('[kovo-dispatch] '.length)}`)
  })
})

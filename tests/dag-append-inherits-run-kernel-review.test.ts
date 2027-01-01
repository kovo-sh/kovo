/**
 * An appended job runs under the live run's `--kernel-review` / `--allow-kernel`, so the kernel-lease check
 * (`KERNEL_LEASE_NEEDS_FLAG`) reads them too: at the appender from `meta.json`, and again at the runner's pickup. A run
 * without a kernel flag still refuses the append, unless the job names its own flag. Every dispatcher is a real
 * `kovo-dispatch.mjs` process; the appended job waits on a cmd node that fails, so no coding session ever starts.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { spawnAsync, startForTest } from './helpers/spawn-async.ts'

/** This checkout: an append to any other repo skips the kernel check. All dispatcher state is scratch. */
const REPO = join(import.meta.dirname, '..')
const DISPATCH = join(REPO, 'scripts', 'kovo-dispatch.mjs')
const KERNEL_FILE = 'src/server/protocol/codecs/graphql.ts'
const REFUSED = /KERNEL_LEASE_NEEDS_FLAG: job late leases kernel file/

/** A real live `--dag` run started with `runFlags`. */
async function liveRun(t: TestContext, runFlags: readonly string[]) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'append-kernel-')))
  const env = hermeticHostEnv(join(root, 'host'), { KOVO_WORKTREES_DIR: join(root, 'worktrees') })
  // Just ran: the dispatcher must not start its `--apply` cleanup of this real repository.
  writeFileSync(join(env.KOVO_STATE_DIR, 'housekeeping.last-run'), '')
  const brief = join(root, 'brief.md')
  writeFileSync(brief, '# Task\n\n## Goal\nAdd a small helper and one focused test.\n')
  // The run's only launch node: holds the run open until `release` exists, then fails.
  const release = join(root, 'release')
  const hold = `until [ -e '${release}' ]; do sleep 0.05; done; exit 1`
  const dag = join(root, 'dag.json')
  writeFileSync(dag, JSON.stringify([{ id: 'hold', cmd: hold }]))
  const launch = [DISPATCH, '--dag', dag, '--pool', 'local', ...runFlags]
  const run = startForTest(t, process.execPath, launch, { cwd: REPO, env })
  t.after(() => rmSync(root, { recursive: true, force: true })) // after the run's own teardown
  /** The first whole output line matching `re`; throws with the output once the run ended without one. */
  const seen = async (re: RegExp): Promise<RegExpExecArray> => {
    for (;;) {
      const ended = run.child.exitCode !== null || run.child.signalCode !== null
      for (const line of run.output().split('\n').slice(0, -1)) {
        const m = re.exec(line)
        if (m) return m
      }
      assert.ok(!ended, `no ${re} in:\n${run.output()}`)
      await delay(20, undefined, { signal: t.signal })
    }
  }
  const runId = (await seen(/DAG_RUN run_id=(\S+)/))[1]
  await seen(/DAG_START id=hold/)
  assert.doesNotMatch(run.output(), /HOUSEKEEPING_SPAWNED/)
  const job = ['--stream', 'late', '--prompt-file', brief, '--mode', 'implement']
  const late = [...job, '--lease', KERNEL_FILE, '--depends-on', 'hold']
  const append = (...flags: string[]) =>
    spawnAsync(t, process.execPath, [DISPATCH, '--append', runId, ...late, ...flags], {
      cwd: REPO,
      env,
      signal: t.signal,
    })
  const meta = join(env.KOVO_STATE_DIR, 'dag-runs', runId, 'meta.json')
  return { meta, append, seen, release: () => writeFileSync(release, '') }
}

describe('a kernel file leased by an appended job', { concurrency: true }, () => {
  for (const flag of ['--kernel-review', '--allow-kernel'])
    it(`a run under ${flag} admits it, at the appender and at pickup`, async t => {
      const { append, seen, release } = await liveRun(t, [flag])
      const own = await append(`${flag}=false`, '--dry-run')
      assert.equal(own.status, 2, own.stdout)
      assert.match(own.stderr, REFUSED, "a job's own value wins over the run's")
      const r = await append()
      assert.equal(r.status, 0, r.stderr)
      const [line] = await seen(/DAG_APPEND(?:_REJECTED)? run_id=.*/)
      assert.match(line, /DAG_APPEND run_id=\S+ id=late /)
      release()
      await seen(/DAG_SKIP id=late reason=upstream-failed upstream=hold/)
    })

  it('a run without a kernel flag refuses it; the job can name its own flag', async t => {
    const { meta, append } = await liveRun(t, [])
    const r = await append()
    assert.equal(r.status, 2, r.stdout)
    assert.match(r.stderr, REFUSED)
    for (const flag of ['--kernel-review', '--allow-kernel']) {
      const own = await append(flag, '--dry-run')
      assert.equal(own.status, 0, own.stderr)
    }
    // A descriptor written before runs recorded their kernel flags reads as both off.
    const { kernelFlags, ...older } = JSON.parse(readFileSync(meta, 'utf8'))
    assert.deepEqual(kernelFlags, { allowKernel: false, kernelReview: false })
    writeFileSync(meta, JSON.stringify(older))
    const old = await append()
    assert.equal(old.status, 2, old.stdout)
    assert.match(old.stderr, REFUSED)
  })
})

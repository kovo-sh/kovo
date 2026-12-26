/**
 * A failed upstream's retry lands while the early-started dependent is still working (or just after it read the
 * failure): the dependent goes on from the landed state, never recorded as failed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { runDag, type DagNodeStart } from '../scripts/lib/kovo-dispatch-dag-run.mts'
import { DOWN, fixture, row, run, UP, whenLine, writes } from './helpers/dag-early-start-fixture.ts'

const FAIL = { exit: 1, status: 'DROPPED', line: 'merge-train: DROPPED agents/up' }

/** `up` fails after `down` started on it; `afterFailure` runs inside the still-working `down`. */
async function scenario(retryLands: boolean) {
  const f = fixture()
  const started = whenLine(/DAG_EARLY_START id=down/)
  const failed = whenLine(/DAG_DONE id=up exit=1/)
  const r = await run(f, {
    jobs: [UP, DOWN],
    work: {
      up: writes({ 'docs/up.md': 'up\n', 'docs/dropped.md': 'x\n' }, 'up'),
      down: async (wt, fx) => {
        fx.put(wt, { 'docs/down.md': 'down\n' }, 'down')
        await failed.seen
        await new Promise(done => setImmediate(done)) // the failure has settled everywhere
        if (!retryLands) return
        fx.git(fx.repo, 'checkout', '-q', '-b', 'agents/up-r2')
        fx.put(fx.repo, { 'docs/up.md': 'retried\n' }, 'up retry')
        fx.git(fx.repo, 'checkout', '-q', 'main')
        const msg = 'Merge agents/up-r2 (merge batch)'
        fx.git(fx.repo, 'merge', '-q', '--no-ff', '-m', msg, 'agents/up-r2')
      },
    },
    landing: { up: { when: started.seen, fail: FAIL } },
    onLine: l => (started.onLine(l), failed.onLine(l)),
  })
  return { f, r }
}

describe('a retry of the failed upstream lands mid-run', { concurrency: true }, () => {
  it('the dependent replays onto it and lands', async () => {
    const { r } = await scenario(true)
    assert.match(r.log, /DAG_PREREQ_SATISFIED_BY_RETRY id=up branch=agents\/up-r2/)
    assert.match(row(r, 'down'), /\| ok \| 0 \|/, r.log)
    assert.deepEqual(r.enqueued.down?.files, ['docs/down.md'])
    assert.equal(r.events.filter(e => e === 'work:down').length, 1, 'the finished work is kept')
  })

  it('control: without a retry it ends skipped and is never enqueued', async () => {
    const { r } = await scenario(false)
    assert.match(row(r, 'down'), /skipped-upstream-failed .*upstream up: own change kept on main/)
    assert.equal(r.enqueued.down, undefined)
  })

  it('a retry landing after the job read the failure starts it again', async () => {
    let landed = false
    let reread = ''
    let failUp = () => {}
    const upFails = new Promise<void>(r => (failUp = r))
    const starts: number[] = []
    const results = await runDag(
      [
        { id: 'up', kind: 'job', dependsOn: [] },
        { id: 'down', kind: 'job', dependsOn: ['up'] },
      ],
      {
        runNode: async (n, start: DagNodeStart) => {
          if (n.id === 'up') {
            start.setChecked({ branch: 'agents/up', sha: 'a'.repeat(40) })
            await upFails
            return { exit: 1, detail: 'merge-failed' }
          }
          starts.push(start.unlanded.length)
          failUp()
          const seen = await start.upstreams
          if (seen.kind === 'landed') return { exit: 0 }
          landed = true
          reread = (await start.upstreams).kind
          return { exit: 1, detail: 'skipped-upstream-failed' }
        },
        retryLanded: () => (landed ? 'agents/up-r2' : null),
        earlyStart: { mayStart: () => true, mayRelease: () => true },
      },
    )
    assert.equal(reread, 'landed', 'each read is the current state')
    assert.deepEqual(starts, [1, 0])
    assert.equal(results.get('down')?.status, 'ok')
  })
})

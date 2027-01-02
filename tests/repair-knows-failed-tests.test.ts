/**
 * A repair runs the tests its own pre-queue check failed on. A failed check leaves no merge-train ticket, so its failing
 * files used to be unknown to the repair's self-check, which deferred them (they rank past its budget) and ended clean.
 *
 * Real steps: the verdict writer (`recordPreEnqueueVerdict`) on a coordinator state dir -> the job-command lines of the
 * repair (`jobGateFailureLines`, evaluated by bash) -> the self-check's selector CLI, in a git checkout.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { runAutoRepair } from '../scripts/lib/kovo-dispatch-auto-repair.mts'
import { preEnqueueMerge } from '../scripts/lib/kovo-dispatch-merge-failure.mts'
import { dropBranch } from '../scripts/lib/merge-train-queue-store.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  deferredResult,
  recordFlakeRecheckOutcome,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'
import { resolveSentGateFailures } from '../scripts/lib/pre-enqueue-gate-failures.mts'
import {
  workerGateFailuresEnv,
  jobGateFailureLines,
} from '../scripts/lib/worker-gate-failures-env.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SELECT = join(ROOT, 'scripts/lib/worker-self-check-select.mts')
const BRANCH = 'agents/feature'
const CHANGED = 'scripts/lib/a.mts'
const NEAR = 'tests/near.test.ts'
/** Two hops from the change: past the budget that NEAR fills. */
const [FAR, FAR_B] = ['tests/far.test.ts', 'tests/far-b.test.ts']
const RECORDS = 'pre-enqueue-open-failures'

type Failed = Extract<PreEnqueueResult, { ok: false }>
const STATS = { elapsedMs: 1, selected: 3, deferredBuild: 0, selection: 'test' }

describe('a repair knows the tests its pre-queue check failed on', () => {
  let dir = ''
  let wt = ''
  let env: Record<string, string> = {}
  let main = ''
  let tip = ''
  let n = 0
  const put = (root: string, rel: string, body: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: wt, env, encoding: 'utf8' }).trim()
  const suite = (from: string) => `import '../scripts/lib/${from}'\n`

  before(() => {
    dir = realpathSync(mkdtempSync(join(tmpdir(), 'repair-knows-')))
    env = hermeticHostEnv(dir, { KOVO_FAST_TEST_JOBS: '1', KOVO_FAST_TEST_TIMINGS: 'off' })
    wt = join(dir, 'wt')
    put(wt, CHANGED, 'export const a = 1\n')
    put(wt, 'scripts/lib/b.mts', "import { a } from './a.mts'\nexport const b = a\n")
    put(wt, 'scripts/lib/other.mts', 'export const o = 1\n')
    put(wt, NEAR, suite('a.mts'))
    for (const t of [FAR, FAR_B]) put(wt, t, suite('b.mts'))
    git('init', '-q', '-b', 'main')
    git('add', '-A')
    git('commit', '-qm', 'base')
    main = git('rev-parse', 'HEAD')
    git('switch', '-qc', BRANCH)
    put(wt, CHANGED, 'export const a = 2\n')
    git('commit', '-qam', 'change')
    tip = git('rev-parse', 'HEAD')
  })
  after(() => rmSync(dir, { recursive: true, force: true }))

  const failed = (failedFiles: string[], reason: Failed['reason'] = 'fast-test'): Failed => ({
    ok: false,
    reason,
    detail: failedFiles.map(f => `  FAIL ${f}`).join('\n'),
    failedFiles,
    firstError: '- [unlisted] first case',
    ...STATS,
  })
  const PASSED: PreEnqueueResult = { ok: true, tsc: 'ok', ran: [NEAR], ...STATS }

  /** A coordinator state dir on which `results` were recorded for the branch, in order. */
  const train = (...results: readonly PreEnqueueResult[]): string => {
    const state = join(dir, `state-${n++}`)
    mkdirSync(state)
    for (const r of results) check(state, r)
    return state
  }
  const check = (state: string, result: PreEnqueueResult, sha = tip) =>
    recordPreEnqueueVerdict(state, {
      branch: BRANCH,
      sha,
      result: { ...result, testedMain: main },
      askedAt: new Date().toISOString(),
    })
  const sent = (state: string, branch = BRANCH, changed = [CHANGED]) =>
    resolveSentGateFailures(wt, { KOVO_STATE_DIR: state }, branch, changed)
  const overlap = (state: string) => sent(state).overlap

  /** The worker's selection when `state`'s coordinator dispatches the branch again. */
  const repairSelection = (state: string) => {
    const sent = jobGateFailureLines({
      ...{ repoRoot: wt, env: { ...env, KOVO_STATE_DIR: state }, branch: BRANCH, main, tip },
      git: (cwd, args) => {
        const r = spawnSync('git', args, { cwd, env, encoding: 'utf8' })
        return { code: r.status ?? 1, stdout: r.stdout.trim() }
      },
    })
    assert.ok(sent.kind === 'lines')
    const print = `${sent.lines.join('\n')}\nprintf %s "\${KOVO_JOB_GATE_FAILURES:-}"`
    const value = execFileSync('bash', ['-c', print], { env, encoding: 'utf8' })
    const list = join(state, 'changed-files.txt')
    writeFileSync(list, `${CHANGED}\n`)
    const r = spawnSync(
      process.execPath,
      [SELECT, '--changed-from', list, '--budget-ms', '1000'], // an untimed suite counts as 1 s: NEAR alone fits
      {
        cwd: wt,
        env: { ...env, ...workerGateFailuresEnv({ KOVO_JOB_GATE_FAILURES: value }) },
        encoding: 'utf8',
      },
    )
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout) as {
      classByTest: Record<string, string>
      deferredTests: string[]
    }
  }

  test('the files of a failed check are must-run in the repair, whatever the budget defers', () => {
    const without = repairSelection(train())
    assert.deepEqual([...without.deferredTests].sort(), [FAR_B, FAR])
    const repair = repairSelection(train(failed([FAR])))
    assert.equal(repair.classByTest[FAR], 'must-run')
    assert.equal(repair.classByTest[NEAR], without.classByTest[NEAR])
    assert.deepEqual(repair.deferredTests, [FAR_B])
  })

  test('one record per branch: the last failed check counts; a pass closes it', () => {
    const state = train(failed([FAR, FAR_B]))
    check(state, failed([FAR_B]), main)
    // The record is keyed by the diff of its own head, which is empty here: nothing overlaps.
    assert.deepEqual(overlap(state), [])
    check(state, failed([FAR_B]))
    assert.deepEqual(overlap(state), [FAR_B])
    assert.equal(readdirSync(join(state, RECORDS)).length, 1)
    check(state, PASSED)
    assert.deepEqual(overlap(state), [])
  })

  test('a check without a verdict, or one that failed on something else, leaves the record open', () => {
    const state = train(failed([FAR]), deferredResult('timeout', 'node lost', 1))
    assert.deepEqual(overlap(state), [FAR])
    check(state, failed([CHANGED], 'tsc'))
    assert.deepEqual(overlap(state), [FAR])
  })

  test('files the red main owns, and files that passed the isolated second run, are left out', () => {
    const red = train()
    put(red, 'main-red.lock', `sha=${main}\nfailed_tests=${FAR}\n`)
    check(red, failed([FAR, FAR_B]))
    assert.deepEqual(overlap(red), [FAR_B])
    const unnamed = train()
    put(unnamed, 'main-red.lock', `sha=${main}\nreason=manual\n`)
    check(unnamed, failed([FAR]))
    assert.deepEqual(overlap(unnamed), [])

    const recovered = train(failed([FAR]))
    const head = { branch: BRANCH, sha: tip }
    const outcome = recordFlakeRecheckOutcome(recovered, head, { files: [FAR] }, { kind: 'passed' })
    assert.equal(outcome.kind, 'ledgered')
    assert.deepEqual(overlap(recovered), [])
  })

  test('a landing or a drop after the check closes the record; an earlier landing does not', () => {
    const landed = (updatedAt: string) => {
      const state = train(failed([FAR]))
      const ticket = { branch: BRANCH, sha: tip, state: 'landed', updatedAt }
      put(state, 'merge-train-queue.json', JSON.stringify({ entries: [ticket] }))
      return overlap(state)
    }
    assert.deepEqual(landed(new Date(Date.now() + 60_000).toISOString()), [])
    assert.deepEqual(landed('2026-01-01T00:00:00.000Z'), [FAR])
    // The branch has no ticket: the check refused it before the queue.
    const dropped = train(failed([FAR]))
    dropBranch(BRANCH, 'not needed', join(dropped, 'merge-train-queue.json'))
    assert.deepEqual(overlap(dropped), [])
  })

  test('a damaged record is counted as unreadable and hides no other', () => {
    const state = train(failed([FAR]))
    put(state, `${RECORDS}/agents%2Ftorn.json`, '{"at":')
    put(state, `${RECORDS}/agents%2Fshape.json`, '{"failedTests":[1]}')
    const none = { kind: 'sent', recent: [], recentOnce: [] }
    assert.deepEqual(sent(state), { ...none, overlap: [FAR], unreadable: 2 })
    // The head is gone from the repository.
    const gone = train()
    check(gone, failed([FAR]), 'f'.repeat(40))
    assert.deepEqual(sent(gone), { ...none, overlap: [], unreadable: 1 })
  })

  test('another branch gets the files only when it changes the same files', () => {
    const state = train(failed([FAR]))
    const other = sent(state, 'agents/other', ['scripts/lib/other.mts'])
    assert.deepEqual([other.overlap, other.recent, other.recentOnce], [[], [], []])
    assert.deepEqual(sent(state, 'agents/feature-v2').overlap, [FAR])
  })

  /** The brief `runAutoRepair` hands the repair of a check that failed with `pre`. */
  const briefOf = async (pre: Failed): Promise<string> => {
    const briefs: string[] = []
    const merge = preEnqueueMerge('feature', pre)
    await runAutoRepair(
      { stream: 'feature', branch: BRANCH, exit: 1, detail: 'merge-failed', merge },
      {
        attempts: 1,
        rebase: () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
        remerge: async () => assert.fail('no re-merge'),
        redispatch: async (_row, prompt) => {
          briefs.push(prompt)
          return { exit: 0, detail: null }
        },
        reformat: async () => null,
        kernelScope: { touchesKernel: false },
        branchFiles: () => ({ kind: 'known', files: [CHANGED] }),
        deriveLease: () => assert.fail('no derived lease'),
        leaseHolders: async files => new Map(files.map(f => [f, []])),
        mainRedLocked: () => false,
      },
    )
    assert.equal(briefs.length, 1)
    return briefs[0]!
  }

  test('the repair brief names every failed file in one command, past the summary cut', async () => {
    // The summary line names six files and a count.
    const files = Array.from({ length: 9 }, (_, i) => `tests/suite-${i}.test.ts`)
    const brief = await briefOf(failed(files))
    const command = `node --test ${files.map(f => `'${f}'`).join(' ')}`
    assert.ok(brief.includes(`\n\`\`\`\n${command}\n\`\`\`\n`), brief)
    assert.match(brief, /All of them must pass before you commit/)
    assert.doesNotMatch(await briefOf(failed([CHANGED], 'tsc')), /node --test/)
  })
})

/**
 * The early-start replay resolves a generated-JSON / plans-ledger conflict as the pre-enqueue check and the merge train
 * do, instead of reporting it as the branch's own conflict. Real git and the real dispatcher (fixture:
 * helpers/dag-early-start-fixture.ts); only the trusted kernel review and the row check are stubbed.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { preEnqueueMergedCommit } from '../scripts/lib/pre-enqueue-merged-commit.mts'
import {
  DOWN,
  fixture,
  gitPort,
  run,
  UP,
  whenLine,
  writes,
  type Fixture,
} from './helpers/dag-early-start-fixture.ts'

const SEED = 'scripts/fast-test-timings.json'
const LEDGER = 'plans/ledger.md'
const B = 'agents/down'
const seed = (files: Record<string, number>) =>
  `${JSON.stringify({ version: 1, files }, null, 1)}\n`
const show = (f: Fixture, rev: string, path: string) => f.git(f.repo, 'show', `${rev}:${path}`)

/** The fixture with a tracked timing seed and ledger; `check` is the exit of the seed row's own check. */
function generatedFixture(check: 'true' | 'false' | 'missing-tool') {
  const f = fixture()
  f.env.KOVO_MANIFEST_REVIEW_CMD = JSON.stringify(['true'])
  f.env.KOVO_MANIFEST_TIMINGS_CHECK_CMD = JSON.stringify([check])
  const base = { [SEED]: seed({ 'tests/m.test.ts': 5 }), [LEDGER]: '# Ledger\n\nA\n' }
  f.put(f.repo, { ...base, 'tests/m.test.ts': '// m\n' }, 'seed')
  return f
}

/** `down` starts on the checked `up`; before `up` lands, `other` lands on main. */
async function replayAfter(
  f: Fixture,
  files: {
    readonly up: Record<string, string>
    readonly down: Record<string, string>
    readonly other: Record<string, string>
  },
) {
  const started = whenLine(/DAG_EARLY_START id=down/)
  return run(f, {
    jobs: [UP, DOWN],
    work: { up: writes(files.up, 'up'), down: writes(files.down, 'down\n\nReviewed-by: x') },
    landing: {
      up: { when: started.seen, before: fx => void fx.put(fx.repo, files.other, 'other') },
    },
    argv: ['--auto-repair', '0'],
    onLine: started.onLine,
  })
}

const SEEDS = {
  up: { 'docs/up.md': 'up\n' },
  down: {
    'tests/d.test.ts': '// d\n',
    [SEED]: seed({ 'tests/d.test.ts': 7, 'tests/m.test.ts': 5 }),
  },
  other: {
    'tests/e.test.ts': '// e\n',
    [SEED]: seed({ 'tests/e.test.ts': 9, 'tests/m.test.ts': 5 }),
  },
}

describe('early-start replay of generated files', { concurrency: true }, () => {
  it('the ordinary pre-enqueue path resolves the same timing-seed conflict', () => {
    const f = generatedFixture('true')
    const wt = join(f.root, 'wt/s')
    f.git(f.repo, 'worktree', 'add', '-q', '-b', B, wt, 'main')
    const tip = f.put(wt, SEEDS.down, 'down')
    const main = f.put(f.repo, SEEDS.other, 'other')
    const r = preEnqueueMergedCommit(gitPort(f), { repoRoot: f.repo, branch: B, main, tip }, f.env)
    assert.ok('sha' in r, JSON.stringify(r))
  })

  it('a timing-seed conflict is resolved and the dependent lands without a repair', async () => {
    const f = generatedFixture('true')
    const r = await replayAfter(f, SEEDS)
    assert.equal(r.code, 0, r.log)
    assert.doesNotMatch(r.log, /DAG_EARLY_REPLAY_BLOCKED/)
    const down = r.enqueued.down!
    assert.deepEqual(down.files, [SEED, 'tests/d.test.ts'])
    assert.equal(down.parent, down.main, 'one ordinary commit on main')
    assert.equal(down.commits.length, 1)
    assert.match(f.git(f.repo, 'log', '-1', '--format=%(trailers)', B), /Reviewed-by: x/)
    const merged = JSON.parse(show(f, 'main', SEED)).files
    assert.deepEqual(merged, { 'tests/d.test.ts': 7, 'tests/e.test.ts': 9, 'tests/m.test.ts': 5 })
  })

  it('a ledger conflict keeps both appends and never an upstream section that was dropped', async () => {
    const f = generatedFixture('true')
    const started = whenLine(/DAG_EARLY_START id=down/)
    const r = await run(f, {
      jobs: [UP, DOWN],
      work: {
        up: writes({ [LEDGER]: '# Ledger\n\nDraft\n\nA\n' }, 'up'),
        down: writes({ [LEDGER]: '# Ledger\n\nDraft\n\nA\nDown\n' }, 'down'),
      },
      landing: {
        up: {
          when: started.seen,
          before: fx => {
            const wt = join(fx.root, 'wt/up')
            fx.git(wt, 'reset', '-q', '--hard', 'main')
            fx.put(wt, { 'docs/up.md': 'up\n' }, 'repaired without the ledger section')
            fx.put(fx.repo, { [LEDGER]: '# Ledger\n\nA\nOther\n' }, 'other')
          },
        },
      },
      argv: ['--auto-repair', '0'],
      onLine: started.onLine,
    })
    assert.equal(r.code, 0, r.log)
    assert.match(r.log, /PLANS_APPEND_RESOLVED path=plans\/ledger\.md/)
    assert.deepEqual(r.enqueued.down!.files, [LEDGER])
    assert.equal(show(f, 'main', LEDGER), '# Ledger\n\nA\nOther\n\nDown')
  })

  it('a source conflict beside the generated file stays the branch conflict', async () => {
    const f = generatedFixture('true')
    const r = await replayAfter(f, {
      ...SEEDS,
      down: { ...SEEDS.down, 'docs/shared.md': 'mine\n' },
      other: { ...SEEDS.other, 'docs/shared.md': 'theirs\n' },
    })
    assert.notEqual(r.code, 0)
    assert.match(r.log, /DAG_EARLY_REPLAY_BLOCKED id=down conflict: docs\/shared\.md scripts\/fast/)
    assert.equal(r.enqueued.down, undefined)
  })

  it('a refused resolution is a conflict with its reason; one without a verdict is a fault', async () => {
    const refused = await replayAfter(generatedFixture('false'), SEEDS)
    assert.match(
      refused.log,
      /REPLAY_BLOCKED id=down conflict: \S+ \(generated-JSON resolution failed: check /,
    )
    assert.equal(refused.enqueued.down, undefined)
    const f = generatedFixture('missing-tool')
    const faulted = await replayAfter(f, SEEDS)
    assert.match(faulted.log, /REPLAY_BLOCKED id=down merge-tree: generated-JSON resolution failed/)
    assert.match(faulted.log, /early-start-replay-failed/)
    assert.equal(faulted.enqueued.down, undefined)

    // The record is kept: once the tool runs, the printed command replays the branch.
    const cli = 'scripts/lib/kovo-dispatch-dag-early-resolve.mts'
    const script = fileURLToPath(new URL(`../${cli}`, import.meta.url))
    const env = { ...f.env, KOVO_MANIFEST_TIMINGS_CHECK_CMD: JSON.stringify(['true']) }
    const done = spawnSync(process.execPath, [script, '--branch', B, '--repo', f.repo], {
      env,
      encoding: 'utf8',
    })
    assert.equal(done.status, 0, done.stderr)
    assert.equal(f.git(f.repo, 'rev-parse', `${B}^`), f.git(f.repo, 'rev-parse', 'main'))
  })
})

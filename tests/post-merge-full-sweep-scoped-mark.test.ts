/**
 * Every merge-gate landing whose fast-suite selection was not full owes the post-merge full sweep (GATE-SPEED a):
 *  1. `gateLogFastLanes` reads the gate log's lane banners (the sharded coordinator header wins; no banner => unknown).
 *  2. The real default gate (`makeDefaultGate`, local worktree, real git) marks a scoped PASS `SCOPED_GATE` in the
 *     one sweep notes ref and leaves a full-lane PASS unmarked; the landing hook (`scheduleFullSweepAfterLanding`)
 *     ledgers the owed sweep only for the scoped tip.
 *  3. A gate-cache hit (lane not recorded) is marked; a mark that cannot be written fails closed.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { makeDefaultGate } from '../scripts/lib/merge-batch-default-gate.mts'
import { scheduleFullSweepAfterLanding } from '../scripts/lib/post-merge-full-sweep.mts'
import {
  gateLogFastLanes,
  markScopedGatePass,
  NOTES_REF,
  SCOPED_GATE_LANE,
} from '../scripts/lib/post-merge-full-sweep-mark.mts'

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'Sweep Mark',
  GIT_AUTHOR_EMAIL: 'sweep-mark@example.invalid',
  GIT_COMMITTER_NAME: 'Sweep Mark',
  GIT_COMMITTER_EMAIL: 'sweep-mark@example.invalid',
}

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-sweep-mark-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-sweep-mark-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, content: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), content)
    git('add', '-A')
    git('commit', '-q', '-m', file)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit('scripts/worker-gate.sh', 'exit 0\n')
  git('checkout', '-q', '-b', 'scoped')
  const scoped = commit('src/scoped.ts', 'export const s = 1\n')
  git('checkout', '-q', '-b', 'full', 'main')
  const full = commit('package.json', '{}\n')
  git('checkout', '-q', 'main')
  const note = (sha: string) =>
    spawnSync('git', ['notes', `--ref=${NOTES_REF}`, 'show', sha], { cwd: repo, encoding: 'utf8' })
  const ledger = () => {
    const file = join(stateDir, 'post-merge-full-sweep.jsonl')
    return existsSync(file) ? readFileSync(file, 'utf8') : ''
  }
  return { repo, stateDir, base, scoped, full, note, ledger }
}

function withEnv(t: TestContext, vars: Record<string, string | undefined>): void {
  const prev = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  for (const [k, v] of Object.entries(vars)) {
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  t.after(() => {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
}

describe('gateLogFastLanes', () => {
  const cases: Array<[string, string, string[]]> = [
    [
      'single-node full',
      'mode=full (x)\nworker-gate: FAST_LANE=full (path outside fast-lane allowlists)\n',
      ['full'],
    ],
    [
      'single-node graph',
      'worker-gate: FAST_LANE=graph (files=1, tests=4/7; gate graph-scoped)\n',
      ['graph'],
    ],
    ['scripts lane', 'worker-gate: FAST_LANE=scripts-only (files=1, tests=2)\n', ['scripts-only']],
    [
      'sharded header wins over shard banners',
      '[sharded-gate] FAST_LANE=full selected=9/9 (x) K=2\nworker-gate: FAST_LANE=coordinator-shard (tests=5)\n',
      ['full'],
    ],
    ['sharded graph', '[sharded-gate] FAST_LANE=graph selected=3/9 (x)\n', ['graph']],
    ['no banner', 'gate passed\n', ['unknown']],
  ]
  for (const [label, log, want] of cases)
    test(label, () => assert.deepEqual(gateLogFastLanes(log), want))
})

describe('merge-gate landings owe the post-merge full sweep unless the gate ran the full lane', () => {
  test('a scoped PASS is marked and its landing ledgers the sweep; a full-suite PASS is not', async t => {
    const s = setup(t)
    withEnv(t, { KOVO_MERGE_BATCH_GATE_CMD: undefined, KOVO_GATE_CACHE_BYPASS: '1' })
    const lane = new Map([
      [s.scoped, 'graph (files=1, tests=3/40; merge gate graph-scoped)'],
      [s.full, 'full (touches package manifest)'],
    ])
    let tip = ''
    const gate = makeDefaultGate(
      { repo: s.repo, base: 'main', remoteGate: 'off', stateDir: s.stateDir },
      {
        runLogged: async (_cmd, _args, o) => {
          writeFileSync(o.logPath, `worker-gate: FAST_LANE=${lane.get(tip)}\n`, { flag: 'a' })
          return 0
        },
      },
    )
    for (const sha of [s.scoped, s.full]) {
      tip = sha
      const r = await gate({
        baseSha: s.base,
        tipSha: sha,
        label: 'mark',
        hint: 'local',
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      assert.equal(r.ok, true, JSON.stringify(r))
    }
    const mark = JSON.parse(s.note(s.scoped).stdout) as Record<string, unknown>
    assert.deepEqual(mark, {
      lane: SCOPED_GATE_LANE,
      stateDir: s.stateDir,
      baseSha: s.base,
      fastLane: 'graph',
    })
    assert.notEqual(s.note(s.full).status, 0, 'a full-suite tip carries no sweep mark')

    assert.equal(scheduleFullSweepAfterLanding(s.repo, 'main', s.full, 'owe'), 0)
    assert.equal(s.ledger(), '', 'a full-suite landing owes nothing')
    assert.equal(scheduleFullSweepAfterLanding(s.repo, 'main', s.scoped, 'owe'), 0)
    const rows = s
      .ledger()
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as Record<string, unknown>)
    assert.deepEqual(
      rows.map(r => [r.sha, r.event, r.base]),
      [[s.scoped, 'scheduled', 'main']],
    )
  })

  test('a caller residual (the parity-pin closer gate) PASS is marked and never recorded as a full PASS', async t => {
    const s = setup(t)
    withEnv(t, { KOVO_MERGE_BATCH_GATE_CMD: undefined, KOVO_GATE_CACHE_BYPASS: undefined })
    const cmds: string[] = []
    const gate = makeDefaultGate(
      { repo: s.repo, base: 'main', remoteGate: 'off', stateDir: s.stateDir },
      {
        runLogged: async (cmd, args, o) => {
          cmds.push([cmd, ...args].join(' '))
          writeFileSync(o.logPath, 'worker-gate: FAST_LANE=coordinator-shard (tests=1)\n', {
            flag: 'a',
          })
          return 0
        },
      },
    )
    const call = () =>
      gate({
        baseSha: s.base,
        tipSha: s.full,
        label: 'parity-pin',
        hint: 'local',
        priorityLane: 'landing',
        shardRequest: { kind: 'residual', files: ['tests/kernel-parity-pin.test.ts'] },
      })
    assert.equal((await call()).ok, true)
    assert.match(cmds[0]!, /--shard-files-from /)
    const mark = JSON.parse(s.note(s.full).stdout) as Record<string, unknown>
    assert.deepEqual([mark.lane, mark.fastLane], [SCOPED_GATE_LANE, 'coordinator-shard'])
    const again = await call()
    assert.deepEqual([again.ok, again.cached, cmds.length], [true, undefined, 2], 'no cache entry')
  })

  test('a gate-cache hit is marked (its lane is not recorded); an unwritable mark fails closed', async t => {
    const s = setup(t)
    withEnv(t, { KOVO_MERGE_BATCH_GATE_CMD: undefined, KOVO_GATE_CACHE_BYPASS: undefined })
    let runs = 0
    const gate = makeDefaultGate(
      { repo: s.repo, base: 'main', remoteGate: 'off', stateDir: s.stateDir },
      {
        runLogged: async (_cmd, _args, o) => {
          runs += 1
          writeFileSync(o.logPath, 'worker-gate: FAST_LANE=full (forced)\n', { flag: 'a' })
          return 0
        },
      },
    )
    const call = () =>
      gate({
        baseSha: s.base,
        tipSha: s.full,
        label: 'cache',
        hint: 'local',
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
    assert.equal((await call()).ok, true)
    assert.notEqual(s.note(s.full).status, 0, 'the full-lane PASS itself is unmarked')
    const hit = await call()
    assert.deepEqual([hit.ok, hit.cached, runs], [true, true, 1])
    const mark = JSON.parse(s.note(s.full).stdout) as Record<string, unknown>
    assert.deepEqual([mark.lane, mark.fastLane], [SCOPED_GATE_LANE, 'cache'])

    // Not a git repository: `git notes add` cannot write the mark.
    const logPath = join(s.stateDir, 'scoped.log')
    writeFileSync(logPath, 'worker-gate: FAST_LANE=graph (x)\n')
    const failed = markScopedGatePass({
      repo: s.stateDir,
      tipSha: s.scoped,
      baseSha: s.base,
      stateDir: s.stateDir,
      logPath,
    })
    assert.equal(failed.ok, false)
    assert.match(
      failed.line,
      new RegExp(
        `^SCOPED_GATE mark_failed tip=${s.scoped.slice(0, 12)} fast_lane=graph \\(sweep mark note: `,
      ),
    )
  })
})

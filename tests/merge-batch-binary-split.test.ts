/**
 * Merge-batch binary split (scripts/lib/merge-batch-solo-fanout.mts `runBinarySplit`, wired as merge-batch.mjs
 * `bisect`): a red group of >= 3 members splits into two halves gated concurrently; a green half lands as one batch
 * without waiting for its red sibling; a red half of >= 2 recurses; a red single is the culprit. Red groups of <= 2
 * stay on the solo fan-out. Hermetic: fake gate (no network, no LLM); the end-to-end case drives the real
 * runMergeBatch over a temp git repo.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  BATCH_DECISION_LEDGER_FILE,
  type BatchDecisionRow,
} from '../scripts/lib/merge-batch-decision-ledger.mts'
import {
  formatBinarySplitLine,
  landingTurns,
  runBinarySplit,
  type BinarySplitIo,
  type BinarySplitRecord,
} from '../scripts/lib/merge-batch-solo-fanout.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)
const tick = (ms: number) => new Promise(r => setTimeout(r, ms))

type Gate = { group: string[]; pass: boolean; round: number; start: number; end: number }

/** Fake-gate harness: a half is red iff it holds a culprit; a red half of >= 2 recurses, a red single fails alone. */
async function split(members: readonly string[], culprits: ReadonlySet<string>) {
  const gates: Gate[] = []
  const landed: { names: string[]; round: number; at: number }[] = []
  const failed: string[] = []
  const records: BinarySplitRecord<string>[] = []
  const lines: string[] = []
  const io: BinarySplitIo<string, Gate> = {
    gateHalf: async half => {
      const start = performance.now()
      await tick(15)
      const g = {
        group: [...half],
        pass: !half.some(m => culprits.has(m)),
        round: 0, // set by `withDepth`
        start,
        end: performance.now(),
      }
      gates.push(g)
      return g
    },
    outcome: r => (r.pass ? 'pass' : 'fail'),
    land: async r => void landed.push({ names: r.group, round: r.round, at: performance.now() }),
    settleRed: async (r, depth) =>
      r.group.length >= 2
        ? runBinarySplit(r.group, depth + 1, withDepth(depth + 1))
        : void failed.push(...r.group),
    record: s => void records.push(s),
    say: l => void lines.push(l),
  }
  // Each gate's round = its split depth + 1 (the red batch gate itself is round 0).
  const withDepth = (depth: number): BinarySplitIo<string, Gate> => ({
    ...io,
    gateHalf: async (half, i) => {
      const g = await io.gateHalf(half, i)
      g.round = depth + 1 // the recorded gate itself (`gates`) carries its round
      return g
    },
  })
  await runBinarySplit(members, 0, withDepth(0))
  return { gates, landed, failed, records, lines }
}

describe('runBinarySplit (fake gate)', () => {
  test('(a) 6 members, one culprit: the 5 clean members land in <= 3 gate rounds; the culprit fails alone', async () => {
    const r = await split(['m1', 'm2', 'm3', 'm4', 'm5', 'm6'], new Set(['m2']))
    assert.deepEqual(r.landed.flatMap(l => l.names).sort(), ['m1', 'm3', 'm4', 'm5', 'm6'])
    assert.ok(Math.max(...r.landed.map(l => l.round)) <= 3, JSON.stringify(r.landed))
    assert.deepEqual(r.failed, ['m2'])
    assert.deepEqual(
      { names: r.landed[0]!.names, round: r.landed[0]!.round },
      { names: ['m4', 'm5', 'm6'], round: 1 },
      'the green half lands as one batch',
    )
    assert.deepEqual(
      r.records.map(s => [s.depth, s.halves.map(h => h.length).join('/'), s.outcomes.join('/')]),
      [
        [0, '3/3', 'fail/pass'],
        [1, '2/1', 'fail/pass'],
        [2, '1/1', 'pass/fail'],
      ],
    )
    assert.deepEqual(r.lines, r.records.map(formatBinarySplitLine))
    assert.equal(r.lines[0], 'BINARY_SPLIT depth=0 sizes=3/3 results=fail/pass')
  })

  test('(b) both halves gate concurrently (fake gate timestamps overlap)', async () => {
    const r = await split(['a', 'b', 'c', 'd'], new Set())
    assert.equal(r.gates.length, 2)
    const [x, y] = r.gates as [Gate, Gate]
    assert.ok(x.start < y.end && y.start < x.end, `no overlap: ${JSON.stringify(r.gates)}`)
    assert.deepEqual(r.landed.flatMap(l => l.names).sort(), ['a', 'b', 'c', 'd'])
  })

  test('(c) two culprits in different halves are each isolated', async () => {
    const r = await split(['a', 'b', 'c', 'd', 'e', 'f'], new Set(['a', 'f']))
    assert.deepEqual(r.failed.sort(), ['a', 'f'])
    assert.deepEqual(r.landed.flatMap(l => l.names).sort(), ['b', 'c', 'd', 'e'])
    assert.equal(r.records[0]!.outcomes.join('/'), 'fail/fail')
  })

  test('a green half lands without waiting for its red sibling to finish recursing', async () => {
    const r = await split(['a', 'b', 'c', 'd', 'e', 'f'], new Set(['a']))
    const sub = r.gates.filter(g => g.round === 2)
    assert.ok(sub.length > 0, 'the red half recursed')
    assert.deepEqual(r.landed[0]!.names, ['d', 'e', 'f'])
    assert.ok(
      r.landed[0]!.at < Math.min(...sub.map(g => g.end)),
      'the green half landed before its red sibling finished one sub-gate',
    )
  })
})

describe('landingTurns', () => {
  test('turns run one at a time in FIFO order; a nested turn runs inside its parent turn (no deadlock)', async () => {
    const turn = landingTurns()
    const log: string[] = []
    const job = (name: string, nested?: string) => async () => {
      log.push(`${name}:start`)
      await tick(5)
      if (nested) await turn(job(nested))
      log.push(`${name}:end`)
    }
    await Promise.all([turn(job('a', 'a.inner')), turn(job('b'))])
    assert.deepEqual(log, ['a:start', 'a.inner:start', 'a.inner:end', 'a:end', 'b:start', 'b:end'])
    await assert.rejects(
      turn(async () => assert.fail('boom')),
      /boom/,
    )
    assert.equal(await turn(async () => 7), 7, 'a rejected turn never blocks the next one')
  })
})

// --- End to end: real runMergeBatch over a temp git repo -----------------------------------------
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'split',
  GIT_AUTHOR_EMAIL: 'split@test.local',
  GIT_COMMITTER_NAME: 'split',
  GIT_COMMITTER_EMAIL: 'split@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const FAILING = 'tests/shared.test.ts'

function setup(t: TestContext, names: readonly string[]) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-split-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-split-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (files: Record<string, string>, msg: string) => {
    for (const [f, text] of Object.entries(files)) writeFileSync(join(repo, f), text)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  for (const d of ['tests', 'src']) mkdirSync(join(repo, d), { recursive: true })
  write({ 'src/lib.ts': 'export const v = 1\n', [FAILING]: 'import "../src/lib.ts"\n' }, 'base')
  for (const name of names) {
    git('checkout', '-q', '-b', name, 'main')
    write({ [`${name}.md`]: `${name}\n` }, name)
  }
  git('checkout', '-q', 'main')
  const has = (sha: string, name: string) =>
    spawnSync('git', ['cat-file', '-e', `${sha}:${name}.md`], { cwd: repo, env: GIT_ENV })
      .status === 0
  return { repo, stateDir, members: (sha: string) => names.filter(n => has(sha, n)) }
}

test('runMergeBatch: a red 6-member batch binary-splits (ledger rows + BINARY_SPLIT lines), no solo fan-out', async t => {
  const names = ['b1', 'b2', 'b3', 'b4', 'b5', 'b6']
  const env = setup(t, names)
  const gated: string[][] = []
  const gate = async ({ tipSha, branches }: { tipSha: string; branches: string[] }) => {
    gated.push(branches)
    await tick(5)
    if (!env.members(tipSha).includes('b2')) return { ok: true }
    const logPath = join(env.stateDir, `gate-${gated.length}.log`)
    writeFileSync(logPath, `FAIL ${FAILING}\n  AssertionError: expected 1 got 2\n`)
    return { ok: false, logPath }
  }
  const err: string[] = []
  const realWrite = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    err.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  let s
  try {
    s = await mb.runMergeBatch(
      {
        repo: env.repo,
        branches: names,
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
        opusReview: false,
      },
      {
        gate,
        kernelReview: () => ({ ok: true }),
        landingChecks: async () => ({ ok: true, reason: '' }),
        skipSync: true,
        rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
        rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
      },
    )
  } finally {
    process.stderr.write = realWrite
  }
  const status = (b: string) => s.results.find((r: { branch: string }) => r.branch === b)?.status
  assert.deepEqual([...s.merged].sort(), ['b1', 'b3', 'b4', 'b5', 'b6'])
  assert.equal(status('b2'), 'GATE_FAILED')
  const stderr = err.join('')
  assert.match(stderr, /BINARY_SPLIT depth=0 sizes=3\/3 results=fail\/pass/)
  assert.doesNotMatch(stderr, /SOLO_FANOUT batch=/)
  const rows = readFileSync(join(env.stateDir, BATCH_DECISION_LEDGER_FILE), 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as BatchDecisionRow)
  const splits = rows.flatMap(r => (r.kind === 'binary_split' ? [r] : []))
  assert.deepEqual(splits[0] && { ...splits[0], at: '', baseSha: '', batchId: '' }, {
    kind: 'binary_split',
    depth: 0,
    group: names,
    halves: [
      ['b1', 'b2', 'b3'],
      ['b4', 'b5', 'b6'],
    ],
    outcomes: ['fail', 'pass'],
    at: '',
    baseSha: '',
    batchId: '',
  })
  assert.ok(!rows.some(r => r.kind === 'solo_fanout'), 'no N-way solo fan-out for a group of >= 3')
})

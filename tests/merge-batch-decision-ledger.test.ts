/**
 * scripts/lib/merge-batch-decision-ledger.mts: every split decision of a red batch lands as one JSON row in
 * `<state>/merge-batch-decisions.jsonl` (the consumer's stdout may be a dead socket). Hermetic: the real attribution
 * (`attributeFailingTests`) and solo fan-out orchestration (`runBlameEjection` / `runRollingFanout`) with injected
 * git / reach / gate fakes; a write failure is one stderr line, never a throw.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  attributeFailingTests,
  closureReach,
  type GitRunner,
  type OwnedBranch,
} from '../scripts/lib/merge-batch-blame.mts'
import {
  BATCH_DECISION_LEDGER_FILE,
  appendBatchDecision,
  createBatchDecisionLedger,
  type BatchDecisionRow,
} from '../scripts/lib/merge-batch-decision-ledger.mts'
import {
  runBlameEjection,
  runRollingFanout,
  soloFanoutSlots,
} from '../scripts/lib/merge-batch-solo-fanout.mts'

function stateDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-decision-ledger-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const rows = (dir: string): BatchDecisionRow[] =>
  readFileSync(join(dir, BATCH_DECISION_LEDGER_FILE), 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l))

type Res = {
  group: OwnedBranch[]
  pass: boolean
  baseSha: string
  logPath: string
  timing: { gate: number }
}

describe('merge-batch decision ledger', () => {
  test('red batch -> blame_ambiguous naming the full-reach member -> solo fan-out rows -> rolling_land', async t => {
    const dir = stateDir(t)
    const failLog = join(dir, 'solo-cc.log')
    writeFileSync(failLog, 'FAIL tests/t1.test.ts\n')
    let base = 'base0'
    let clock = 1_000
    const ledger = createBatchDecisionLedger({
      stateDir: dir,
      batchId: 'b-1',
      dryRun: false,
      now: () => clock,
      base: () => base,
    })
    const group: OwnedBranch[] = ['aa', 'bb', 'cc'].map(n => ({ name: n, sha: n }))
    const touched: Record<string, string> = { aa: 'src/kernel.ts', bb: 'b.ts', cc: 'c.ts' }
    const git: GitRunner = (_cwd, args) =>
      args[0] === 'merge-base'
        ? { ok: true, out: 'base0' }
        : { ok: true, out: touched[args.at(-1) ?? ''] ?? '' }
    // aa reaches everything (full); bb's and cc's closures both reach t1: every member claims it -> ambiguous.
    const reachOf = (changed: readonly string[]) =>
      changed.includes('src/kernel.ts')
        ? closureReach({ mode: 'full', reason: 'kernel path', closureTests: [] })
        : closureReach({
            mode: 'scoped',
            reason: '',
            closureTests: ['tests/t1.test.ts', 'tests/t2.test.ts'],
          })
    const reach = (lists: readonly (readonly string[])[]) =>
      ({ kind: 'reached', reaches: lists.map(reachOf) }) as const
    const failing = ['tests/t1.test.ts', 'tests/base.test.ts']
    const own = attributeFailingTests(
      git,
      '/r',
      { baseSha: 'base0', group, failing, baseRed: ['tests/base.test.ts'] },
      { reach },
    )
    ledger.batchFail({ group, pass: false, baseSha: 'base0', logPath: failLog }, [
      'tests/base.test.ts',
    ])

    const fanout = async (members: readonly OwnedBranch[]) => {
      const slots = soloFanoutSlots(['w1', 'w2'])
      ledger.soloFanout(members, slots)
      const landed = new Set<string>()
      await runRollingFanout(members, slots, {
        now: () => clock,
        say: () => {},
        landed: ledger.rollingLand,
        gateOne: async b => {
          clock += 10
          const pass = b.name !== 'cc'
          const res: Res = {
            group: [b],
            pass,
            baseSha: base,
            logPath: pass ? '' : failLog,
            timing: { gate: 7 },
          }
          return ledger.solo(res)
        },
        isPass: r => r.pass,
        roll: async passers => {
          base = `tip-${passers.map(p => p.group[0]!.name).join('-')}`
          for (const p of passers) landed.add(p.group[0]!.name)
        },
        isLanded: r => landed.has(r.group[0]!.name),
      })
    }
    await runBlameEjection({ kind: 'tests', own, note: () => '' }, group, {
      record: o => ledger.blame(o, 'base0'),
      regate: async () => assert.fail('ambiguous never re-gates'),
      isPass: () => false,
      gated: () => [],
      attribute: async () => assert.fail('ambiguous never attributes another round'),
      settleRed: async () => assert.fail('ambiguous never re-gates'),
      alone: async () => assert.fail('ambiguous ejects nobody'),
      blame: () => assert.fail('ambiguous never blames'),
      land: async () => assert.fail('ambiguous never lands'),
      fanout,
    })

    const got = rows(dir)
    for (const r of got) {
      assert.equal(r.batchId, 'b-1')
      assert.match(r.at, /^1970-01-01T00:00:01\.\d{3}Z$/)
    }
    const strip = ({ at: _at, batchId: _id, ...rest }: BatchDecisionRow) => rest
    const solos = got.filter(r => r.kind === 'solo_result').map(strip)
    const lands = got.filter(r => r.kind === 'rolling_land').map(strip)
    assert.deepEqual(got.slice(0, 3).map(strip), [
      {
        kind: 'batch_fail',
        members: ['aa', 'bb', 'cc'],
        failingTests: ['tests/t1.test.ts'],
        baseRed: ['tests/base.test.ts'],
        baseSha: 'base0',
      },
      {
        kind: 'blame_ambiguous',
        reason: 'every member reaches a failing test',
        reach: [
          { branch: 'aa', kind: 'full', reason: 'kernel path', claimed: ['tests/t1.test.ts'] },
          { branch: 'bb', kind: 'closure', tests: 2, claimed: ['tests/t1.test.ts'] },
          { branch: 'cc', kind: 'closure', tests: 2, claimed: ['tests/t1.test.ts'] },
        ],
        baseSha: 'base0',
      },
      { kind: 'solo_fanout', members: ['aa', 'bb', 'cc'], nodes: ['w1', 'w2'], baseSha: 'base0' },
    ])
    const byBranch = new Map<string, Extract<BatchDecisionRow, { kind: 'solo_result' }>>()
    for (const r of got) if (r.kind === 'solo_result') byBranch.set(r.branch, r)
    // A solo gate runs on whatever base the rolling landings left: base0 or a landed tip.
    for (const r of byBranch.values()) assert.match(r.baseSha, /^(base0|tip-.*)$/)
    const solo = (branch: string) => {
      const { baseSha: _b, at: _at, batchId: _id, ...r } = byBranch.get(branch)!
      return r
    }
    assert.equal(solos.length, 3)
    assert.deepEqual(solo('aa'), {
      kind: 'solo_result',
      branch: 'aa',
      passed: true,
      gateMs: 7,
      failingTests: [],
    })
    assert.deepEqual(solo('bb'), {
      kind: 'solo_result',
      branch: 'bb',
      passed: true,
      gateMs: 7,
      failingTests: [],
    })
    assert.deepEqual(solo('cc'), {
      kind: 'solo_result',
      branch: 'cc',
      passed: false,
      gateMs: 7,
      failingTests: ['tests/t1.test.ts'],
    })
    assert.ok(lands.length >= 1)
    assert.deepEqual(lands.flatMap(l => (l.kind === 'rolling_land' ? l.branches : [])).sort(), [
      'aa',
      'bb',
    ])
    for (const l of lands)
      if (l.kind === 'rolling_land') assert.equal(l.landedSha, `tip-${l.branches.join('-')}`)
  })

  test('blame_eject row carries the owner set; binary_split row carries depth, halves and outcomes; dry run writes nothing', async t => {
    const dir = stateDir(t)
    const ledger = createBatchDecisionLedger({
      stateDir: dir,
      batchId: 'b-2',
      dryRun: false,
      now: () => 0,
      base: () => 'm',
    })
    const [a, b, c] = ['a', 'b', 'c'].map(n => ({ name: n }))
    ledger.blame({
      kind: 'eject',
      owners: [{ member: b!, tests: ['t1'], exclusive: ['t1'] }],
      tests: ['t1'],
    })
    ledger.binarySplit({
      depth: 1,
      group: [a!, b!, c!],
      halves: [[a!, b!], [c!]],
      outcomes: ['fail', 'pass'],
    })
    const got = rows(dir).map(({ at: _at, ...r }) => r)
    assert.deepEqual(got, [
      {
        kind: 'blame_eject',
        owners: [{ branch: 'b', tests: ['t1'], exclusive: ['t1'] }],
        tests: ['t1'],
        batchId: 'b-2',
        baseSha: 'm',
      },
      {
        kind: 'binary_split',
        depth: 1,
        group: ['a', 'b', 'c'],
        halves: [['a', 'b'], ['c']],
        outcomes: ['fail', 'pass'],
        batchId: 'b-2',
        baseSha: 'm',
      },
    ])
    const dry = stateDir(t)
    createBatchDecisionLedger({
      stateDir: dry,
      batchId: 'b-3',
      dryRun: true,
      now: () => 0,
      base: () => 'm',
    }).binarySplit({ depth: 0, group: [a!], halves: [[a!], []], outcomes: ['pass', 'dropped'] })
    assert.throws(() => readFileSync(join(dry, BATCH_DECISION_LEDGER_FILE)), /ENOENT/)
  })

  test('a failed append prints BATCH_DECISION_LEDGER_WRITE_FAILED and never throws', t => {
    const dir = stateDir(t)
    const blocker = join(dir, 'not-a-dir')
    writeFileSync(blocker, 'x')
    const err: string[] = []
    const write = process.stderr.write
    process.stderr.write = ((chunk: string | Uint8Array) => {
      err.push(String(chunk))
      return true
    }) as typeof process.stderr.write
    try {
      appendBatchDecision(blocker, {
        kind: 'binary_split',
        depth: 0,
        group: ['a'],
        halves: [['a'], []],
        outcomes: ['pass', 'dropped'],
        at: new Date(0).toISOString(),
        batchId: 'b-4',
        baseSha: 'm',
      })
    } finally {
      process.stderr.write = write
    }
    assert.match(err.join(''), /^BATCH_DECISION_LEDGER_WRITE_FAILED kind=binary_split batch=b-4: /m)
  })
})

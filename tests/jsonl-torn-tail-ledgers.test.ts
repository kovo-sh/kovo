/**
 * systemic-1738d516ed: a row cut short mid-write (ENOSPC, process death) must not wedge an append-only JSONL ledger.
 * Every ledger on scripts/lib/jsonl-torn-tail.mts, through its own append and read functions:
 *   - the cut last line is skipped and reported, and the next append lands on its own line;
 *   - a corrupt line that is not the cut last one still throws.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  appendFlakyRows,
  flakyLedgerPath,
  readFlakyRows,
} from '../scripts/lib/flaky-test-ledger.mts'
import { owedFullSweeps } from '../scripts/lib/post-merge-full-sweep.mts'
import {
  appendConclusiveSweepRow,
  appendSweepRow,
  readSweepLedger,
  sweepLedgerPath,
} from '../scripts/lib/post-merge-full-sweep-ledger.mts'
import { enqueueWarmFarmSniperRequest, readWarmFarmQueue } from '../scripts/lib/warm-farm-queue.mts'

const SNIPER = fileURLToPath(new URL('../scripts/warm-farm-sniper.mts', import.meta.url))
const SHAS = ['a', 'b', 'c'].map(c => c.repeat(40)) as [string, string, string]

interface Ledger {
  readonly name: string
  readonly file: (dir: string) => string
  /** Append the row `sha` names. */
  readonly append: (dir: string, sha: string) => void
  /** The `sha` of every row read. */
  readonly read: (dir: string) => string[]
}

const queueOf = (dir: string) => join(dir, 'warm-farm-queue.jsonl')

const LEDGERS: readonly Ledger[] = [
  {
    name: 'flaky-test-ledger',
    file: flakyLedgerPath,
    append: (dir, sha) =>
      appendFlakyRows(dir, [
        { kind: 'flaky_dispatch_error', test: sha, stream: 's', reason: 'r', ts: 't' },
      ]),
    read: dir => readFlakyRows(dir).map(r => r.test),
  },
  {
    name: 'post-merge-full-sweep-ledger',
    file: sweepLedgerPath,
    // `started` rows owe nothing, so the read asks git about no commit object.
    append: (dir, sha) => appendSweepRow(dir, sha, { event: 'started', logPath: 'log' }),
    read: dir => readSweepLedger(dir, dir).map(r => r.sha),
  },
  {
    name: 'warm-farm-queue',
    file: queueOf,
    append: (dir, sha) =>
      void enqueueWarmFarmSniperRequest(
        {
          branch: 'agents/x',
          sha,
          app: 'app-a',
          caseIds: ['case-1'],
          withDecoys: false,
          priority: 'normal',
          requestedBy: 'test',
        },
        { queuePath: queueOf(dir), verdictDir: join(dir, 'verdicts'), now: () => new Date() },
      ),
    read: dir => readWarmFarmQueue(queueOf(dir)).map(r => r.sha),
  },
]

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'jsonl-torn-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The `JSONL_TORN_ROW` lines `fn` writes to stderr. */
function tornReports(t: TestContext, fn: () => void): string[] {
  const out: string[] = []
  const mock = t.mock.method(process.stderr, 'write', (chunk: unknown) => {
    out.push(String(chunk))
    return true
  })
  try {
    fn()
  } finally {
    mock.mock.restore()
  }
  return out.filter(l => l.startsWith('JSONL_TORN_ROW '))
}

/** Cut the ledger's last line to its first half, newline gone; returns the fragment. */
function cutLastRow(file: string): string {
  const lines = readFileSync(file, 'utf8').split('\n').slice(0, -1)
  const last = lines.pop() ?? ''
  const fragment = last.slice(0, Math.floor(last.length / 2))
  writeFileSync(file, [...lines, fragment].join('\n'))
  return fragment
}

for (const ledger of LEDGERS) {
  const [a, b, c] = SHAS

  test(`${ledger.name}: a cut last row is skipped and reported, and the next append is readable`, t => {
    const dir = tempDir(t)
    ledger.append(dir, a)
    ledger.append(dir, b)
    const fragment = cutLastRow(ledger.file(dir))
    const report = `JSONL_TORN_ROW file=${ledger.file(dir)} fragment=${JSON.stringify(fragment)}\n`

    const onRead = tornReports(t, () => assert.deepEqual(ledger.read(dir), [a]))
    assert.deepEqual(onRead, [report])
    const onAppend = tornReports(t, () => ledger.append(dir, c))
    assert.deepEqual(onAppend, [report])

    const last = readFileSync(ledger.file(dir), 'utf8').split('\n').at(-2) ?? ''
    assert.ok(JSON.stringify(JSON.parse(last)).includes(c), 'the new row has its own line')
    const healed = tornReports(t, () => assert.deepEqual(ledger.read(dir), [a, c]))
    assert.deepEqual(healed, [], 'a terminated fragment is reported once, not on every read')
  })

  test(`${ledger.name}: a whole last row that lost only its newline is kept`, t => {
    const dir = tempDir(t)
    ledger.append(dir, a)
    const file = ledger.file(dir)
    writeFileSync(file, readFileSync(file, 'utf8').trimEnd())
    assert.deepEqual(ledger.read(dir), [a])
    ledger.append(dir, b)
    assert.deepEqual(ledger.read(dir), [a, b])
  })

  test(`${ledger.name}: a corrupt middle row still throws, before and after an append`, t => {
    const dir = tempDir(t)
    ledger.append(dir, a)
    const file = ledger.file(dir)
    appendFileSync(file, '{"half":\n')
    ledger.append(dir, b)
    assert.throws(() => ledger.read(dir), SyntaxError)
    ledger.append(dir, c)
    assert.throws(() => ledger.read(dir), /:2: invalid JSON/)
  })
}

test('a cut sweep row leaves the landing owed, and a conclusive row still settles it', t => {
  const dir = tempDir(t)
  const git = (...args: string[]): string => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd: dir,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q')
  git('-c', 'commit.gpgsign=false', 'commit', '-q', '--allow-empty', '-m', 'x')
  const sha = git('rev-parse', 'HEAD')
  appendSweepRow(dir, sha, { event: 'scheduled', base: 'main' })
  appendFileSync(sweepLedgerPath(dir), '{"at":"2026-')
  const owed = () => owedFullSweeps(dir, dir).map(s => s.sha)
  assert.deepEqual(owed(), [sha])
  appendConclusiveSweepRow(dir, dir, sha, { event: 'passed', logPath: 'log' })
  assert.deepEqual(
    readSweepLedger(dir, dir).map(r => [r.event, r.sha]),
    [['passed', sha]],
  )
  assert.deepEqual(owed(), [])
})

test('warm-farm-sniper.mts enqueues after a cut request (real process)', t => {
  const dir = tempDir(t)
  const queue = queueOf(dir)
  writeFileSync(queue, '{"schema":"warm_farm_sn')
  const args = ['--branch', 'agents/x', '--sha', SHAS[0], '--app', 'app-a', '--case-ids', 'case-1']
  const r = spawnSync(process.execPath, [SNIPER, ...args], {
    env: { ...process.env, HOME: dir, KOVO_WARM_FARM_QUEUE: queue },
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stderr, /^JSONL_TORN_ROW /m)
  assert.deepEqual(
    readWarmFarmQueue(queue).map(q => q.sha),
    [SHAS[0]],
  )
})

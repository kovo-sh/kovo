/**
 * The check before queueing refuses a changed test file that needs more processor time than a test file may use
 * (pre-enqueue-test-cpu.mts). The real check and the real suite runner run over a small repository with a main and a
 * branch. Only the limit is small here: it is an input of the check, so no case burns more than about a second.
 *
 * The last case is about the limit in use: the CLI on a node reads it from the runner's report (a stand-in there, which
 * burns nothing), and only for a pre-queue check. That the real runner reports its own limit is in
 * fast-test-worker-pool.test.ts; that the check's fan-out asks for it, in pre-enqueue-sharded-checks-retry-e2e.test.ts.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { defaultGit } from '../scripts/lib/fork-diff.mts'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { mergeShardFailures } from '../scripts/lib/pre-enqueue-shard-failures.mts'
import { runStreamShard } from '../scripts/lib/pre-enqueue-shard-stream.mts'
import { slowTestLines } from '../scripts/lib/pre-enqueue-slow-tests.mts'
import { JUDGE_CPU_FLAG, withCpuVerdict } from '../scripts/lib/pre-enqueue-test-cpu.mts'
import { checkMergedTree } from '../scripts/lib/pre-enqueue-tree-check.mts'
import {
  fromTestsOnly,
  parseTreeResult,
  RESULT_MARKER,
} from '../scripts/lib/pre-enqueue-tree-result.mts'
import { openFiles } from '../scripts/lib/tests-only-failures.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const scratch = mkdtempSync(join(tmpdir(), 'pe-slow-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const LIMIT_MS = 200
/** Above it, and far above it. */
const [SLOW, SLOWEST] = [300, 500]
/** A test file that uses `ms` of processor time. */
const burns = (ms: number, note = '') => `import { test } from 'node:test'
test('burns', () => {
  const from = process.cpuUsage()
  const used = () => process.cpuUsage(from)
  while ((used().user + used().system) / 1000 < ${ms});
})
${note}`
const t = (name: string) => `tests/${name}.test.ts`
const [NEW, WAITS, SAME, FASTER, SLOWER, MOVED, UNTIMED] = [
  ...['new', 'waits', 'same', 'faster', 'slower', 'moved', 'untimed'],
].map(t) as [string, string, string, string, string, string, string]
const OLD_PATH = t('before-the-move')

/** A repository whose main holds `main`, with the checkout of a branch that wrote `branch` and deleted `removed`. */
function repository(
  name: string,
  main: Readonly<Record<string, string>>,
  branch: Readonly<Record<string, string>>,
  removed: readonly string[] = [],
  runner: 'real' | 'stand-in' = 'real',
) {
  const repo = join(scratch, name)
  const write = (files: Readonly<Record<string, string>>) => {
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, file)), { recursive: true })
      writeFileSync(join(repo, file), text)
    }
  }
  const git = (...args: string[]) => {
    const who = ['-c', 'user.name=t', '-c', 'user.email=t@t']
    const r = defaultGit(repo, [...who, ...args])
    assert.equal(r.code, 0, r.stderr ?? '')
    return r.stdout
  }
  const noCases = { maxQuarantinedCases: 0, maxKernelVerdictQuarantinedCases: 0 }
  write({
    'package.json': '{"name":"scratch","type":"module"}\n',
    'tests/QUARANTINE.json': JSON.stringify({ version: 2, ...noCases, entries: [] }),
    '.gitignore': 'node_modules\n.kovo\n.data\n',
    ...main,
  })
  // Tracked, so that the checkout of main has the runner too.
  if (runner === 'real') symlinkSync(join(ROOT, 'scripts'), join(repo, 'scripts'))
  symlinkSync(join(ROOT, 'node_modules'), join(repo, 'node_modules'))
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-qm', 'main')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-qb', 'branch')
  write(branch)
  for (const file of removed) rmSync(join(repo, file))
  git('add', '-A')
  git('commit', '-qm', 'branch')
  const { NODE_TEST_CONTEXT: _ctx, KOVO_GATE_BATCH_SIGNAL: _signal, ...base } = process.env
  const env = {
    ...base,
    KOVO_ALLOW_LOCAL_HEAVY: '1',
    KOVO_CACHE_DIR: join(scratch, 'cache'),
    KOVO_DATA_DIR: join(repo, '.data'),
    KOVO_FAST_TEST_COMPILE_CACHE: join(scratch, 'compile-cache'),
    KOVO_FAST_TEST_TIMINGS: '0',
    KOVO_FLAKE_LEDGER: join(scratch, 'flakes.jsonl'),
  }
  return { repo, main: sha, tip: git('rev-parse', 'HEAD'), env }
}

const stats = (selected: number, deferredBuild: number, selection: string) => ({
  ...{ elapsedMs: 1, selected, deferredBuild, selection },
})
function check(r: ReturnType<typeof repository>, tests: readonly string[]): PreEnqueueResult {
  const prep = { main: r.main, changedFiles: [] }
  const got = checkMergedTree(r.repo, prep, stats, {
    ...{ git: defaultGit, env: r.env, tests, shard: 'tests' },
    cpuLimitOf: () => LIMIT_MS,
  })
  assert.equal(got.kind, 'conclusive', JSON.stringify(got))
  // As a coordinator reads it: through the receipt.
  const read = got.kind === 'conclusive' && parseTreeResult(JSON.stringify(got.value))
  assert.ok(read)
  return read
}
const timesOf = (line: string) =>
  Object.fromEntries([...line.matchAll(/ (\w+)=([\d.]+)s/g)].map(m => [m[1], Number(m[2])]))

test('a branch is refused for its new slow file and the one it made slower, and for nothing else', () => {
  const r = repository(
    'refused',
    {
      ...{ [SAME]: burns(SLOW), [FASTER]: burns(SLOWEST), [SLOWER]: burns(SLOW) },
      [OLD_PATH]: burns(SLOW, '// moved\n'),
    },
    {
      [NEW]: burns(SLOW),
      [WAITS]: `import { test } from 'node:test'\ntest('waits', () => new Promise(r => setTimeout(r, ${3 * LIMIT_MS})))\n`,
      [FASTER]: burns(SLOW),
      [SLOWER]: burns(SLOWEST),
      [MOVED]: burns(SLOW, '// moved\n'),
      // Its own process, whose exit hooks (the one that writes the time too) are gone.
      [UNTIMED]: `// @isolated: it takes the meter away\n${burns(SLOW, "test('no meter', () => void process.removeAllListeners('exit'))\n")}`,
    },
    [OLD_PATH],
  )
  const handed = [NEW, WAITS, SAME, FASTER, SLOWER, MOVED, UNTIMED]
  const got = check(r, handed)
  assert.ok(!got.ok, JSON.stringify(got))
  assert.equal(got.reason, 'fast-test', 'a fault of the branch, like a failing test')
  assert.deepEqual([...got.failedFiles].sort(), [NEW, SLOWER], got.detail)
  const lines = got.detail.split('\n')
  const lineOf = (file: string) => lines.find(l => l.includes(`file=${file} `)) ?? ''
  assert.equal(lines.length, 2, got.detail)
  for (const file of [NEW, SLOWER]) {
    const { check: inCheck, alone, limit } = timesOf(lineOf(file))
    assert.ok(inCheck! > limit! && alone! > limit! && limit === LIMIT_MS / 1000, lineOf(file))
    assert.match(lineOf(file), /s Too much processor time: make it faster or split it\.$/)
  }
  assert.equal(timesOf(lineOf(NEW)).main, undefined)
  assert.ok(timesOf(lineOf(SLOWER)).main! >= SLOW / 1000, lineOf(SLOWER))

  // No time, no refusal, and the log says so.
  const said = slowTestLines('job=j', got.slowTests)
  assert.equal(said.length, 1, said.join('\n'))
  assert.match(
    said[0]!,
    /^PRE_ENQUEUE_TEST_CPU_UNKNOWN job=j file=tests\/untimed\.test\.ts \(not refused/,
  )

  // From a tests-only machine only these two files are open: a pool node runs and measures them again.
  const mac = fromTestsOnly(conclusive(got))
  assert.ok(mac.kind === 'conclusive')
  const open = openFiles(mac.value, handed, new Map())
  assert.deepEqual(
    open.map(o => [o.file, o.why]),
    [NEW, SLOWER].map(f => [f, 'failed']),
  )
  assert.deepEqual(slowTestLines('job=j', mac.value.slowTests), said)

  // Beside a failing test, of the same shard or of another one, the line stays and both files are named.
  const red = { ...got, detail: 'boom', failedFiles: [t('red')], firstError: 'boom' }
  const both = mergeShardFailures([red, got])
  assert.deepEqual(both?.failedFiles, [NEW, t('red'), SLOWER].sort())
  assert.ok(both?.detail.includes(lineOf(NEW)), both?.detail)
  const cpu = { tooSlow: new Map([[NEW, lineOf(NEW)]]), unjudged: new Map() }
  const same = withCpuVerdict(red, [], cpu)
  assert.ok(!same.ok)
  assert.deepEqual(same.failedFiles, [NEW, t('red')])
  assert.equal(same.detail, `boom\n${lineOf(NEW)}`)
})

test('a streamed shard refuses a new slow file too', async () => {
  const r = repository('stream', {}, { [NEW]: burns(SLOW) })
  const out: string[] = []
  const io = {
    ...{ cwd: r.repo, env: r.env },
    out: (line: string) => {
      out.push(line)
      const [tag, kind, , n, inbox] = line.split(' ')
      if (tag === '[gate-batch]' && kind === 'WANT') writeFileSync(join(inbox!, n!), 'END\n')
    },
  }
  const shard = { main: r.main, head: [NEW], token: 'pe-slow-1', batchReceipts: false }
  const code = await runStreamShard({ ...shard, cpuLimitOf: () => LIMIT_MS }, io)
  const receipt = out.findLast(l => l.startsWith(RESULT_MARKER))?.slice(RESULT_MARKER.length)
  const got = parseTreeResult(receipt ?? '')
  assert.equal(code, 1, out.join('\n'))
  assert.ok(got && !got.ok, receipt ?? '')
  assert.deepEqual([got.reason, got.failedFiles], ['fast-test', [NEW]])
  assert.match(got.firstError, /^PRE_ENQUEUE_TEST_TOO_SLOW file=tests\/new\.test\.ts check=/)
})

/** A runner whose every file took 56 s of processor time; it reports the limit in the words of the real one. */
const STAND_IN = `node -e '
const files = require("node:fs").readFileSync(".kovo/pre-enqueue-tests.txt", "utf8").split("\\n").filter(Boolean)
const row = file => ({ file, ok: true, ms: 9000, cpuMs: 56000, limitMs: 110000, cpuLimitMs: 55000, tests: 1, pass: 1, skipped: 0 })
console.log(JSON.stringify({ ok: true, files: files.map(row), failedFiles: [], staleEntries: [], ledgerDrift: [] }))
'
`

test('the CLI on a node takes the limit from the report, and judges a test shard only for a pre-queue check', async (c: TestContext) => {
  const runner = { 'scripts/run-fast-tests.sh': STAND_IN }
  const r = repository('cli', runner, { [NEW]: burns(0) }, [], 'stand-in')
  const run = async (...role: string[]) => {
    const cli = join(ROOT, 'scripts/lib/pre-enqueue-check.mts')
    const range = ['--main', r.main, '--tip', r.tip, '--files', JSON.stringify([NEW])]
    const io = { cwd: r.repo, env: r.env, signal: c.signal }
    const p = await spawnAsync(c, process.execPath, [cli, 'tree', ...range, ...role], io)
    const line = p.stdout.split('\n').find(l => l.startsWith(RESULT_MARKER))
    const got = parseTreeResult(line?.slice(RESULT_MARKER.length) ?? '')
    assert.ok(got, p.stdout + p.stderr)
    return got
  }
  const [judged, other] = await Promise.all([
    run('--test-only', JUDGE_CPU_FLAG),
    run('--test-only'),
  ])
  assert.ok(!judged.ok)
  assert.match(judged.firstError, / check=56\.0s alone=56\.0s limit=55\.0s Too much/)
  assert.ok(other.ok, 'a shard of a landing or a coding session')
})

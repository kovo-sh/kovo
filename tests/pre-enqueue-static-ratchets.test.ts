/**
 * Negative-path real-process E2E for pre-enqueue's parallel static lanes (`scripts/lib/pre-enqueue-static-ratchets.mts`
 * settleLanes -> settleRunner, pmr-01dc9e38d567): one `--shard k/n` lane faults while its sibling lanes run clean (and
 * one sibling names a REAL check failure). The run must stay INCONCLUSIVE (exit INFRA_FAULT_EXIT): a lane that crashed,
 * lost a per-check rc, recorded no exit status, or exited in disagreement with its per-check rc files named no verdict,
 * so the branch is never blamed (never `FAILED`, never ejected).
 *
 * The fixture checkout's `scripts/run-static-checks.ts` is a lane stub spoken to over the production wire (`--specs`,
 * `--log-dir`, `--shard k/n`, `static-<i>.rc` / `static-<i>.log`), partitioned by the real `staticCheckShardIndices`;
 * the CLI, launch wrapper, FIFO settle and lane fold under test are the real ones. The clean-pass and real-failure paths
 * over the real runner live in tests/pre-enqueue-static-lanes.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO, 'scripts/lib/pre-enqueue-static-ratchets.mts')
/** The CLI's inconclusive exit (`INFRA_FAULT_EXIT`, scripts/lib/merge-infra-verdict.mts). */
const INFRA_FAULT_EXIT = 75
/** Pre-enqueue's lane count (pinned equal to the gate's default by tests/static-check-lanes.test.ts). */
const LANES = 4
const scratch = mkdtempSync(join(tmpdir(), 'kovo-pre-enqueue-static-ratchets-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const ids = ['check-a', 'check-b', 'check-c', 'check-d', 'check-e', 'check-f']
const specs = ids.map(id => ({ label: `label ${id}`, script: `scripts/${id}.mts`, args: [] }))

const lib = (f: string) => JSON.stringify(pathToFileURL(join(REPO, 'scripts/lib', f)).href)
/**
 * Lane stub. Healthy lanes record one rc + log per owned check and exit 1 iff one failed (FIXTURE_FAIL ids). Lane
 * FIXTURE_FAULT_LANE misbehaves per FIXTURE_FAULT, each a distinct settleRunner inconclusive arm.
 */
const STUB = `import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { parseStaticCheckShard, STATIC_LANE_HEAP_ARG, staticCheckShardIndices } from ${lib('static-check-lanes.mts')}
import { parseStaticCheckSpecs, specId } from ${lib('static-check-specs.mts')}
const arg = (f) => process.argv[process.argv.indexOf(f) + 1]
const specs = parseStaticCheckSpecs(readFileSync(arg('--specs'), 'utf8'))
const shard = parseStaticCheckShard(arg('--shard'))
const logDir = arg('--log-dir')
mkdirSync(logDir, { recursive: true })
const fault = String(shard.k) === process.env.FIXTURE_FAULT_LANE ? process.env.FIXTURE_FAULT : ''
const failing = (process.env.FIXTURE_FAIL ?? '').split(',')
// A lane gets its own heap (STATIC_LANE_HEAP_ARG) and never inherits one (staticLaneEnv); other NODE_OPTIONS reach it untouched.
const nodeOptions = process.env.NODE_OPTIONS ?? ''
const defaultHeap = !process.execArgv.includes(STATIC_LANE_HEAP_ARG)
const heapCapped = defaultHeap || nodeOptions.includes('--max-old-space-size') || nodeOptions !== (process.env.FIXTURE_LANE_NODE_OPTIONS ?? '')
if (fault === 'crash') process.kill(process.pid, 'SIGKILL')
// The launch wrapper's \`echo "$?" >"$D/rc.tmp" && mv\` cannot write: the lane leaves no readable exit status.
if (fault === 'unreadable-rc') mkdirSync(join(process.env.D, 'rc.tmp'))
let failed = false
for (const [pos, i] of staticCheckShardIndices(specs, shard).entries()) {
  const id = specId(specs[i])
  if (fault === 'missing-check-rc' && pos === 0) continue
  const rc = heapCapped || failing.includes(id) || (fault === 'disagree' && pos === 0) ? 1 : 0
  if (rc && fault !== 'disagree') failed = true
  writeFileSync(join(logDir, 'static-' + i + '.log'), rc ? id + ' drifted\\n' : '')
  writeFileSync(join(logDir, 'static-' + i + '.rc'), rc + '\\n')
}
console.log('lane ' + shard.k + '/' + shard.n + (fault ? ' fault=' + fault : ''))
process.exit(failed ? 1 : 0)
`

const root = join(scratch, 'wt')
mkdirSync(join(root, 'scripts'), { recursive: true })
writeFileSync(join(root, 'scripts/run-static-checks.ts'), STUB)
writeFileSync(
  join(root, 'specs.tsv'),
  specs.map(s => `${s.label}\tnode\t${s.script}`).join('\n') + '\n',
)
writeFileSync(
  join(root, 'scripts/worker-gate.sh'),
  '[[ "$1" == --print-static-checks ]] && cat specs.tsv\n',
)
for (const id of ids)
  writeFileSync(join(root, `scripts/${id}.mts`), 'export function main() { return 0 }\n')
const git = (...args: string[]) => {
  const r = spawnSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', ...args], {
    cwd: root,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
}
git('init', '-q')
git('add', '.')
git('commit', '-qm', 'fixture')
// The real partitioner's plan (`run-static-checks.ts --print-lanes`), the one the stub lanes split by.
const plan = spawnSync(
  process.execPath,
  [join(REPO, 'scripts/run-static-checks.ts'), '--specs', 'specs.tsv', '--print-lanes', `${LANES}`],
  { cwd: root, encoding: 'utf8' },
)
assert.equal(plan.status, 0, plan.stderr)
const laneOf = plan.stdout.trim().split('\n').map(Number)
/** The faulting lane, and a check in ANOTHER lane that really fails beside it. */
const FAULT_LANE = laneOf[ids.length - 1]!
const realFailure = ids.find((_, i) => laneOf[i] !== FAULT_LANE)!
const realFailureLane = laneOf[ids.indexOf(realFailure)]!

function run(fault: string, fail: readonly string[], extra: Record<string, string> = {}) {
  const { NODE_TEST_CONTEXT: _parent, NODE_OPTIONS: _opts, ...env } = process.env
  const r = spawnSync(process.execPath, [CLI, '--root', root, '--base', 'HEAD'], {
    cwd: root,
    encoding: 'utf8',
    env: {
      ...env,
      KOVO_GATE_NO_MEMO: '1',
      FIXTURE_FAULT: fault,
      FIXTURE_FAULT_LANE: String(FAULT_LANE),
      FIXTURE_FAIL: fail.join(','),
      TMPDIR: scratch,
      ...extra,
    },
  })
  return { status: r.status, out: `${r.stdout}\n${r.stderr}` }
}

test('fixture: the fault lane and the real failure sit in different lanes of a multi-lane run', () => {
  assert.equal(laneOf.length, ids.length)
  assert.ok(new Set(laneOf).size > 1, 'more than one lane')
  assert.notEqual(realFailureLane, FAULT_LANE)
})

test('control: with no lane fault the stub lanes pass clean and blame a real failure', () => {
  const pass = run('', [])
  assert.equal(pass.status, 0, pass.out)
  assert.match(pass.out, /static ratchets: PASS \(6 run;/)
  const fail = run('', [realFailure])
  assert.equal(fail.status, 1, fail.out)
  assert.match(
    fail.out,
    new RegExp(`static ratchets: FAILED: label ${realFailure}: ${realFailure} drifted`),
  )
})

test('an inherited heap cap never reaches a lane; other NODE_OPTIONS do', () => {
  const r = run('', [], {
    NODE_OPTIONS: '--max-old-space-size=2048 --no-deprecation',
    FIXTURE_LANE_NODE_OPTIONS: '--no-deprecation',
  })
  assert.equal(r.status, 0, r.out)
  assert.match(r.out, /static ratchets: PASS \(6 run;/)
})

const faults: ReadonlyArray<{ fault: string; detail: RegExp }> = [
  { fault: 'crash', detail: new RegExp(`static ratchets lane ${FAULT_LANE}/\\d+ `) },
  { fault: 'unreadable-rc', detail: /: unreadable exit status/ },
  { fault: 'missing-check-rc', detail: /static check label check-\w+: no result/ },
  { fault: 'disagree', detail: /: exit 0 disagrees with its per-check results/ },
]

for (const { fault, detail } of faults) {
  test(`one lane faults (${fault}) while the other lanes pass: INCONCLUSIVE, never FAILED`, () => {
    const r = run(fault, [])
    assert.equal(r.status, INFRA_FAULT_EXIT, r.out)
    assert.match(r.out, /static ratchets: INCONCLUSIVE \(/)
    assert.match(r.out, detail)
    assert.doesNotMatch(r.out, /static ratchets: (FAILED|PASS)/)
  })

  test(`one lane faults (${fault}) beside a real failure in another lane: the branch is not blamed`, () => {
    const r = run(fault, [realFailure])
    assert.equal(r.status, INFRA_FAULT_EXIT, r.out)
    assert.match(r.out, detail)
    assert.doesNotMatch(r.out, /static ratchets: FAILED/)
  })
}

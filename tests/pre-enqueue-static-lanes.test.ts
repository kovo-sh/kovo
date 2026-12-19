/**
 * Real-process E2E for pre-enqueue's parallel static lanes (`scripts/lib/pre-enqueue-static-ratchets.mts`, its
 * worker self-check CLI): a fixture git checkout whose stub `worker-gate.sh` prints a 5-check registry runs the real
 * `run-static-checks.ts --shard k/4` lanes. Every check runs exactly once, checks share a runner process iff the
 * runner's `--print-lanes 4` plan puts them in one lane, and failures from different lanes report in registry order.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO, 'scripts/lib/pre-enqueue-static-ratchets.mts')
/** Pre-enqueue's lane count (pinned equal to the gate's default by tests/static-check-lanes.test.ts). */
const LANES = 4
const scratch = mkdtempSync(join(tmpdir(), 'kovo-pre-enqueue-static-lanes-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const ids = [
  'check-a',
  'check-lossless-binding-firewall',
  'check-b',
  'check-test-signal',
  'check-c',
]
/** Fail on demand (FIXTURE_FAIL=<id>,<id>): two failures land in different lanes. */
const FAILING = ['check-b', 'check-a']
const specs = ids.map(id => ({
  label: `label ${id}`,
  script: `scripts/${id}.mts`,
  args: [] as string[],
}))

const root = join(scratch, 'wt')
mkdirSync(join(root, 'scripts'), { recursive: true })
symlinkSync(join(REPO, 'scripts/run-static-checks.ts'), join(root, 'scripts/run-static-checks.ts'))
writeFileSync(
  join(root, 'specs.tsv'),
  specs.map(s => `${s.label}\tnode\t${s.script}`).join('\n') + '\n',
)
writeFileSync(
  join(root, 'scripts/worker-gate.sh'),
  '[[ "$1" == --print-static-checks ]] && cat specs.tsv\n',
)
for (const id of ids) {
  writeFileSync(
    join(root, `scripts/${id}.mts`),
    "import { appendFileSync } from 'node:fs'\n" +
      'export function main(): number {\n' +
      `  appendFileSync(process.env.FIXTURE_RAN!, '${id} ' + process.pid + '\\n')\n` +
      `  if ((process.env.FIXTURE_FAIL ?? '').split(',').includes('${id}')) { console.log('${id} drifted'); return 1 }\n` +
      '  return 0\n}\n',
  )
}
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
const plan = spawnSync(
  process.execPath,
  ['scripts/run-static-checks.ts', '--specs', 'specs.tsv', '--print-lanes', `${LANES}`],
  {
    cwd: root,
    encoding: 'utf8',
  },
)
assert.equal(plan.status, 0, plan.stderr)
const lanes = plan.stdout.trim().split('\n').map(Number)

function run(name: string, fail: string[]) {
  const ran = join(scratch, `${name}.ran`)
  const { NODE_TEST_CONTEXT: _parent, ...env } = process.env
  const r = spawnSync(process.execPath, [CLI, '--root', root, '--base', 'HEAD'], {
    cwd: root,
    encoding: 'utf8',
    env: {
      ...env,
      KOVO_GATE_NO_MEMO: '1',
      FIXTURE_RAN: ran,
      FIXTURE_FAIL: fail.join(','),
      TMPDIR: scratch,
    },
  })
  const rows = readFileSync(ran, 'utf8')
    .trim()
    .split('\n')
    .map(l => l.split(' ') as [string, string])
  return { r, rows }
}

function assertLanes(rows: Array<[string, string]>) {
  assert.deepEqual(rows.map(([id]) => id).sort(), [...ids].sort(), 'every check ran exactly once')
  const pidOf = new Map(rows)
  for (const [i, a] of ids.entries())
    for (const [j, b] of ids.entries())
      assert.equal(
        pidOf.get(a) === pidOf.get(b),
        lanes[i] === lanes[j],
        `${a} / ${b} share a runner iff one lane`,
      )
  assert.equal(new Set(pidOf.values()).size, LANES, 'the lanes run in parallel processes')
}

test('pre-enqueue static lanes: a clean tree passes every check across the --shard k/4 lanes', () => {
  const { r, rows } = run('pass', [])
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /static ratchets: PASS \(5 run;/)
  assertLanes(rows)
})

test('pre-enqueue static lanes: failures from two lanes report in registry order', () => {
  assert.notEqual(
    lanes[ids.indexOf(FAILING[0]!)],
    lanes[ids.indexOf(FAILING[1]!)],
    'fixture: failures in two lanes',
  )
  const { r, rows } = run('fail', FAILING)
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /static ratchets: FAILED: label check-a: check-a drifted/)
  const a = r.stdout.indexOf('== label check-a')
  const b = r.stdout.indexOf('== label check-b')
  assert.ok(a >= 0 && b > a, `registry order:\n${r.stdout}`)
  assertLanes(rows)
})

/**
 * Real-process settle wait (`scripts/lib/launch-signal-wait.mts`): a node driver opens a FIFO, runs `bodies` as real
 * launch wrappers of the production shape (`bash` whose EXIT trap writes one byte to fd 3), then waits for one signal
 * per launch until `deadlineMs` and prints the wait's verdict kind.
 */
function settleWait(name: string, bodies: string[], deadlineMs: number): string {
  const fifo = join(scratch, name)
  assert.equal(spawnSync('mkfifo', ['-m', '600', fifo]).status, 0)
  const driver = join(scratch, `${name}.mts`)
  writeFileSync(
    driver,
    "import { spawnSync } from 'node:child_process'\n" +
      "import { openSync } from 'node:fs'\n" +
      `import { waitForLaunchSignals } from ${JSON.stringify(join(REPO, 'scripts/lib/launch-signal-wait.mts'))}\n` +
      `const fd = openSync(${JSON.stringify(fifo)}, 'r+')\n` +
      `for (const body of ${JSON.stringify(bodies)})\n` +
      "  spawnSync('bash', ['-c', `trap 'printf x >&3' EXIT\\n${body}`], { stdio: ['ignore', 'ignore', 'ignore', fd] })\n" +
      `console.log(waitForLaunchSignals(fd, ${bodies.length}, Date.now() + ${deadlineMs}).kind)\n`,
  )
  const r = spawnSync(process.execPath, [driver], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

test('pre-enqueue static lanes: settle returns once every launch signalled the FIFO', () => {
  assert.equal(settleWait('signalled', ['true', 'exit 3'], 10_000), 'signalled')
})

// pmr-33b6dca66cff: a SIGKILLed wrapper never runs its EXIT trap (nor does a hung in-process check or the daemon
// client's untimed cold fallback ever exit), so the settle must fail closed at its derived deadline, never hang.
test('pre-enqueue static lanes: a launch that never signals fails closed at the deadline', () => {
  assert.equal(settleWait('killed', ['true', 'kill -KILL $$'], 300), 'timeout')
})

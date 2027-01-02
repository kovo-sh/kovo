/**
 * A Docker suite (merge-docker-suite.mts) whose run was lost on its node, had to wait for one, or ran out of time, for the check
 * before queueing and the landing alike. Real processes over `pool-scheduler.mjs remote-exec` (helpers/docker-suite-rig.ts).
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { INFRA_FAULT_EXIT, SUITE_TIMED_OUT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { awaitsRecheck } from '../scripts/lib/merge-train-batch-size.mts'
import { recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from '../scripts/lib/merge-train-kernel-review.mts'
import { BOTH, inTurn, lane, NODE, OTHER_NODE, ROOT, sandbox } from './helpers/docker-suite-rig.ts'
import { fakeTool } from './helpers/fake-tool.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { probeFixture } from './helpers/pool-probe-fixture.ts'

const queue = {
  ...(await import(pathToFileURL(join(ROOT, 'scripts/lib/merge-train-queue-store.mts')).href)),
  ...(await import(pathToFileURL(join(ROOT, 'scripts/lib/merge-train-queue.mjs')).href)),
}

test('a Docker suite that timed out on its node runs once more on another; with no other node it is no verdict', t => {
  const { suite } = sandbox(t, 1)
  const before = Date.now()
  const hung = `echo "until=$KOVO_ROW_TOOL_DEADLINE_EPOCH_SEC" >&2; exit ${SUITE_TIMED_OUT_EXIT}`
  const twice = suite([NODE, OTHER_NODE], hung)
  assert.equal(twice.status, SUITE_TIMED_OUT_EXIT, twice.stderr)
  assert.deepEqual(twice.ranOn.toSorted(), [NODE, OTHER_NODE])
  // The node is told when the wait here ends, never a later moment.
  const until = [...twice.stderr.matchAll(/^until=(\d+)/gm)].map(m => Number(m[1]) * 1000)
  assert.equal(until.length, 2, twice.stderr)
  for (const at of until) {
    assert.ok(at > before)
    assert.ok(at - KERNEL_REVIEW_CHILD_TIMEOUT_MS <= Date.now())
  }
  const alone = suite([NODE], hung)
  assert.equal(alone.status, INFRA_FAULT_EXIT, alone.stderr)
  assert.deepEqual(alone.ranOn, [NODE, 'none'])
})

for (const [name, cmd, down] of [
  ['becomes unreachable', () => 'exit 0', true],
  ['gives exit 75', inTurn(`exit ${INFRA_FAULT_EXIT}`, 'exit 0'), false],
] as const)
  test(`a suite whose worker ${name} runs on another one, whose pass is the verdict of both callers`, async t => {
    const l = lane(t, BOTH, 1, cmd)
    const bin = mkdtempSync(join(dirname(l.board), 'ssh-'))
    const ssh = join(bin, 'ssh')
    // The first node a caller asks for never answers that caller.
    const first = '"$KOVO_GATE_STATE_DIR/down"'
    const dead = `[ -e ${first} ] || echo "$2" >${first}\n[ "$(cat ${first})" != "$2" ] || exit 255\n`
    fakeTool(ssh, `while [ "$1" != -- ]; do shift; done\n${dead}shift 2\nexec sh -c "$*"\n`)
    const over = down ? { KOVO_SSH_BIN: ssh } : {}
    for (const { got, retries, stderr } of Object.values(await l.both(over))) {
      assert.ok(got.ok && !('skipped' in got && got.skipped), `${JSON.stringify(got)}\n${stderr}`)
      assert.equal(retries.length, 1, stderr)
      const [suite, from, to, what] = retries[0]!
      assert.deepEqual(
        [suite, what],
        [l.files[0], 'no_verdict outcome=passed decides=host_cleared'],
      )
      assert.deepEqual([from, to].toSorted(), BOTH)
      assert.match(stderr, down ? / first_reason=".*ssh_unreachable/ : / first_reason=".*exit 75/)
    }
  })

test('a suite whose pool run ends here without an exit is not run again', t => {
  const { suite } = sandbox(t, 1)
  // As the end of the wait does, it ends the transport: the pool run this suite's shell descends from.
  const cmd = `p=$$
until ps -ww -o args= -p "$p" | grep -q 'pool-scheduler[.]mjs remote-exec'; do
  p=$(ps -o ppid= -p "$p" | tr -d ' '); [ "$p" -gt 1 ] || exit 1
done
kill -s KILL "$p"`
  const got = suite([NODE, OTHER_NODE], cmd)
  assert.equal(got.status, INFRA_FAULT_EXIT, got.stderr)
  assert.equal(got.ranOn.length, 1, got.stderr)
  assert.doesNotMatch(got.stderr, /CROSS_HOST_RETRY/)
})

test('a cleared failure lets the suite beside it run to its end', async t => {
  // The first to start fails once the other runs; the other ends only after the second run has passed.
  const l = lane(
    t,
    BOTH,
    2,
    at => `if mkdir ${at}/one 2>/dev/null; then until [ -e ${at}/two ]; do sleep 0.05; done; exit 1; fi
if mkdir ${at}/two 2>/dev/null; then until [ -e ${at}/cleared ]; do sleep 0.05; done; echo yes >${at}/ended; exit 0; fi
echo yes >${at}/cleared`,
  )
  for (const { got, retries, stderr, at } of Object.values(await l.both())) {
    assert.ok(got.ok, stderr)
    assert.equal(retries.length, 1)
    assert.ok(existsSync(join(at, 'ended')), stderr)
    assert.doesNotMatch(stderr, /; stopping /)
  }
})

test('a landing suite that waits goes before a pre-queue one, even of a critical job; both waits name their caller', async t => {
  const l = lane(t, [NODE], 1, () => 'exit 0')
  /** Idle, with 2 of its 256 GiB of memory free. */
  const full = '0.00 0.00 64 268435456 2097152 1 1 1 0'
  const noRoom = { KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, [NODE]: full }) }
  const criticalJob = { KOVO_JOB_PRIORITY: 'critical' }
  const waiters = () =>
    existsSync(l.board)
      ? readdirSync(l.board).map(f => JSON.parse(readFileSync(join(l.board, f), 'utf8')))
      : []
  const waited = (log: string, why: string, caller: string) =>
    assert.match(
      log,
      new RegExp(
        `^POST_JOB_OFFLOAD host=none .*${why}.* caller=${caller} suite=${l.files[0]}$`,
        'm',
      ),
    )
  const preQueue = (over: NodeJS.ProcessEnv) => {
    const { got, at } = l.beforeQueueing(over)
    const logs = join(at, 'merge-logs')
    const kept = existsSync(logs) ? readdirSync(logs) : []
    return { got, log: kept.map(f => readFileSync(join(logs, f), 'utf8')).join('\n') }
  }
  // No room: neither is placed, and only the landing's suite is waited for.
  waited(preQueue({ ...noRoom, ...criticalJob }).log, 'pick: pool_saturated', 'pre-queue')
  assert.deepEqual(waiters(), [])
  // What stands on the board as a refused pick is reported: its wait is still open then.
  const seen = join(dirname(l.board), 'seen.json')
  const spy = join(dirname(l.board), 'spy.mjs')
  writeFileSync(
    spy,
    `import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
const [board, write] = [${JSON.stringify(l.board)}, process.stderr.write]
process.stderr.write = function (text, ...rest) {
  if (String(text).startsWith('POST_JOB_OFFLOAD host=none')) {
    const rows = readdirSync(board).map(f => JSON.parse(readFileSync(board + '/' + f, 'utf8')))
    writeFileSync(${JSON.stringify(seen)}, JSON.stringify(rows))
  }
  return write.call(this, text, ...rest)
}
`,
  )
  const landing = await l.landing({ ...noRoom, NODE_OPTIONS: `--import=${spy}` })
  assert.ok(!landing.got.ok && landing.got.fault === 'infra', JSON.stringify(landing.got))
  waited(landing.stderr, 'pick: pool_saturated', 'landing')
  assert.deepEqual(waiters(), [], 'it gave up: nobody yields to it any more')
  const posted = JSON.parse(readFileSync(seen, 'utf8')) as Record<string, unknown>[]
  assert.deepEqual(
    posted.map(w => [w.priority, w.job, w.nodes]),
    [['critical', 'merge-train-check', [NODE]]],
  )
  // The node is free, and a landing that lives (this process) still waits for it.
  const live = join(l.board, 'live.json')
  writeFileSync(live, JSON.stringify({ ...posted[0], pid: process.pid, boot: undefined }))
  const held = preQueue(criticalJob)
  assert.ok(held.got.ok && held.got.skipped, JSON.stringify(held.got))
  waited(held.log, 'pick: priority_yield', 'pre-queue')
  // pmr-168550fa165c: yielding costs the critical branch no wait. The pool is asked once, and the branch, queued without
  // a verdict, is parked for no re-check and claimed ahead of a checked one.
  assert.equal(held.log.match(/^POST_JOB_OFFLOAD /gm)?.length, 1, held.log)
  assert.deepEqual(readdirSync(l.board), ['live.json'])
  const dir = dirname(l.board)
  const at = { file: join(dir, 'merge-train-queue.json'), env: hermeticHostEnv(join(dir, 'queue')) }
  const passed = { ...held.got, skipped: undefined }
  for (const [branch, sha, result] of [
    ['agents/checked', 'a'.repeat(40), passed],
    ['agents/urgent', 'b'.repeat(40), held.got],
  ] as const) {
    recordPreEnqueueVerdict(dir, { branch, sha, result, askedAt: new Date().toISOString() })
    queue.enqueueBranch({ branch, sha, nonKernel: true }, at)
  }
  const urgent = queue.withQueue(at.file, (s: { entries: Record<string, unknown>[] }) =>
    Object.assign(
      s.entries.find(e => e.branch === 'agents/urgent')!,
      {
        ...{ priority: 'critical', laneAdmission: { kind: 'critical', via: { kind: 'main_red' } } },
      },
    ),
  )
  assert.deepEqual([urgent.preEnqueue.kind, awaitsRecheck(urgent)], ['unverified', false])
  assert.equal(queue.dequeueReadyBatch(at)[0]?.branch, 'agents/urgent')
  const next = await l.landing()
  assert.ok(next.got.ok, next.stderr)
  // Nobody waits any more.
  rmSync(live)
  const free = preQueue(criticalJob)
  assert.ok(free.got.ok && !free.got.skipped, JSON.stringify(free.got))
})

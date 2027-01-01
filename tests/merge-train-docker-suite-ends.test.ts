/**
 * A Docker suite (merge-docker-suite.mts) whose landing check is stopped, or fails on another suite, ends on its node, and all that
 * a failed one printed is kept (`thenDockerSuites`). So ends the merge gate of a candidate the train dropped
 * (merge-batch-default-gate.mts over the real `remote-gate`), with its lease and without a strike against the node. Real
 * processes over `pool-scheduler.mjs` (helpers/docker-suite-rig.ts).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { SUITE_TIMED_OUT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { spawnPoolScheduler } from '../scripts/lib/post-job-remote-offload.mts'
import { thenDockerSuites } from '../scripts/lib/pre-enqueue-docker-suites.mts'
import {
  runTrainChild,
  TRAIN_CHILD_KILL_AFTER_MS,
} from '../scripts/lib/merge-train-kernel-review-child.mts'
import {
  git,
  lib,
  mainSha,
  NODE,
  OTHER_NODE,
  RETRIED,
  ROOT,
  sandbox,
} from './helpers/docker-suite-rig.ts'
import { fakeTool } from './helpers/fake-tool.ts'
import { processAlive } from './helpers/process-alive.ts'

/** More lines than any summary of the suite keeps. */
const PRINTED = Array.from({ length: 40 }, (_, i) => `the suite printed line ${i}`)
const PRINTS = 'i=0; while [ $i -lt 40 ]; do echo "the suite printed line $i"; i=$((i+1)); done'

test('a stopped landing check ends its suite on the node, with the pool run that waits for it', async t => {
  const { dir, suiteRun } = sandbox(t, 1)
  const [pids, ended, runnerPid] = ['pids', 'ended', 'runner'].map(name => join(dir, name)) as [
    string,
    string,
    string,
  ]
  // The suite's own cleanup runs: it is told to end, not cut off with the transport.
  const suite = `trap 'echo yes >${ended}; exit 143' TERM; sleep 1000 & echo "$$ $!" >${pids}; wait`
  const ctl = new AbortController()
  const lines: string[] = []
  const call = suiteRun([NODE], suite)
  const say = (line: string) => void lines.push(line)
  // The landing shell outlives its suite runner, as it does while another suite runs, and says which process that is.
  const landing = '"$@" & echo $! >"$0"; wait; exec sleep 1000'
  const argv = ['bash', '-c', landing, runnerPid, ...call.argv]
  const run = runTrainChild({ ...call, argv, say, stop: ctl.signal })
  let over = false
  const ends = run.then(
    () => (over = true),
    () => (over = true),
  )
  // A failed assertion ends the run too, or its processes hold this file open to its limit.
  t.after(() => {
    ctl.abort()
    return ends
  })
  const written = (file: string) => existsSync(file) && readFileSync(file, 'utf8').endsWith('\n')
  while (!over && !(written(pids) && written(runnerPid))) await delay(25)
  assert.ok(!over, lines.join('\n'))
  const started = readFileSync(pids, 'utf8').trim().split(' ').map(Number)
  assert.deepEqual(started.map(processAlive), [true, true], lines.join('\n'))
  // The suite runner reads the pool run's output; it dies on the same SIGTERM, often before the pool run looks at its own.
  const runner = Number(readFileSync(runnerPid, 'utf8'))
  assert.ok(processAlive(runner), lines.join('\n'))
  process.kill(runner, 'SIGKILL')
  while (processAlive(runner)) await delay(1)
  const at = Date.now()
  ctl.abort()
  await assert.rejects(run, { name: 'AbortError' })
  assert.ok(Date.now() - at < TRAIN_CHILD_KILL_AFTER_MS, 'ended by SIGTERM, before SIGKILL was due')
  assert.equal(readFileSync(ended, 'utf8'), 'yes\n')
  assert.deepEqual(started.map(processAlive), [false, false])
  assert.ok(!lines.some(l => l.startsWith('merge-docker-suite: ')), lines.join('\n'))
})

test('a suite that fails on two nodes stops the one still running, which is not placed again', t => {
  const { dir, local, suiteRun } = sandbox(t, 1)
  const [pids, ended] = [join(dir, 'pids'), join(dir, 'ended')]
  const base = git(local, 'rev-parse', 'HEAD')
  mkdirSync(join(local, 'tests'))
  const suites = ['tests/a-docker.test.ts', 'tests/b-docker.test.ts']
  for (const suite of suites)
    writeFileSync(join(local, suite), '/**\n * @landing-docker-images x\n */\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'two suites')
  // Whichever starts first fails once the other runs, which never ends by itself, and fails again on its second node.
  const cmd = `if mkdir ${dir}/first; then while [ ! -s ${pids} ]; do sleep 0.05; done; exit 1; fi
[ ! -s ${pids} ] || exit 1
trap 'echo yes >${ended}; exit 143' TERM; sleep 1000 & echo "$$ $!" >${pids}; wait`
  const { env } = suiteRun([NODE, OTHER_NODE], cmd)
  const bin = join(dir, 'no-docker')
  mkdirSync(bin)
  fakeTool(join(bin, 'docker'), 'exit 1\n')
  const script = `set -u
ms='${join(ROOT, 'scripts/merge-stream.sh')}'; SCRIPT_DIR='${join(ROOT, 'scripts')}'
eval "$(awk '/^DOCKER_FIDELITY_TEST=/{p=1} p{print} p&&/^}$/{exit}' "$ms")"
rc=0; run_docker_fidelity '${local}' '${base}' "$(git -C '${local}' rev-parse HEAD)" landing || rc=$?
echo "rc=$rc failed=\${DOCKER_FAILED_SUITES[*]}"`
  const at = Date.now()
  const r = spawnSync('bash', ['-c', script], {
    env: { ...env, PATH: `${bin}:${process.env.PATH}` },
    encoding: 'utf8',
  })
  const failed = /^rc=1 failed=(\S+)$/m.exec(r.stdout)?.[1] ?? ''
  assert.ok(suites.includes(failed), `${r.stdout}\n${r.stderr}`)
  assert.ok(Date.now() - at < TRAIN_CHILD_KILL_AFTER_MS, 'ended by SIGTERM')
  assert.equal(readFileSync(ended, 'utf8'), 'yes\n', 'the suite was told to end on its node')
  const started = readFileSync(pids, 'utf8').trim().split(' ')
  assert.deepEqual(
    started.map(pid => processAlive(Number(pid))),
    [false, false],
  )
  assert.equal(r.stderr.match(/^POST_JOB_OFFLOAD host=kovo-test-/gm)?.length, 3, r.stderr)
  assert.deepEqual(
    [...r.stderr.matchAll(RETRIED)].map(m => [m[1], m[4]]),
    [[failed, 'failed outcome=failed decides=failed_again']],
  )
})

test('a dropped merge gate ends on its node at once, its lease with it, and the node gets no strike', async t => {
  const { dir, local, env } = sandbox(t, 1)
  const [pids, driver] = [join(dir, 'gate.pids'), join(dir, 'gate-driver.mts')]
  mkdirSync(join(local, 'scripts'))
  // The gate and a child in a session of its own, as a test runner's are.
  const gate = `#!/usr/bin/env bash\nsetsid sleep 1000 & echo "$$ $!" >${pids}\nwait\n`
  writeFileSync(join(local, 'scripts/worker-gate.sh'), gate)
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'gate')
  const at = { baseSha: mainSha, tipSha: git(local, 'rev-parse', 'HEAD'), label: 'merge-batch-1-x' }
  const lane = { priorityLane: 'speculative', shardRequest: { kind: 'default' } }
  const opts = { repo: local, base: 'main', remoteGate: 'force', stateDir: join(dir, 'state') }
  writeFileSync(
    driver,
    `import { existsSync, readFileSync } from 'node:fs'
const { makeDefaultGate } = await import(${JSON.stringify(lib('merge-batch-default-gate.mts'))})
const ctl = new AbortController()
const got = makeDefaultGate(${JSON.stringify(opts)})({ ...${JSON.stringify({ ...at, ...lane })}, dropped: ctl.signal })
let ended = false
void got.then(() => (ended = true))
while (!ended && !(existsSync('${pids}') && readFileSync('${pids}', 'utf8').endsWith('\\n')))
  await new Promise(r => setTimeout(r, 20))
const from = Date.now()
ctl.abort()
const r = await got
process.stdout.write(JSON.stringify({ ...r, ms: Date.now() - from }) + '\\n')
`,
  )
  const run = spawnSync(process.execPath, [driver], { cwd: local, env, encoding: 'utf8' })
  assert.equal(run.status, 0, run.stderr)
  const got = JSON.parse(run.stdout) as Record<string, unknown> & { logPath: string; ms: number }
  const log = readFileSync(got.logPath, 'utf8')
  assert.deepEqual([got.ok, got.unavailable, got.host], [false, true, 'dropped'], log)
  assert.match(log, new RegExp(`^GATE_PLACEMENT node=${NODE}`, 'm'))
  assert.match(log, /REMOTE_GATE_CEILING host=\S+ cancelled/)
  const started = readFileSync(pids, 'utf8').trim().split(' ')
  assert.deepEqual(
    started.map(pid => processAlive(Number(pid))),
    [false, false],
  )
  assert.doesNotMatch(run.stderr, /retrying .* on sibling/)
  const leases = JSON.parse(readFileSync(join(dir, 'leases.json'), 'utf8')) as { leases: unknown[] }
  assert.deepEqual(leases.leases, [])
  assert.ok(!existsSync(join(dir, 'state/gate-worker-health.jsonl')), 'no health row')
  t.diagnostic(`dropped to settled: ${got.ms} ms`)
  assert.ok(got.ms < TRAIN_CHILD_KILL_AFTER_MS, `${got.ms} ms`)
})

for (const [name, exit] of [
  ['fails', 1],
  ['times out', SUITE_TIMED_OUT_EXIT],
] as const)
  test(`a suite that ${name} on its node before the branch is queued leaves all it printed in the merge logs`, t => {
    const { dir, local, suiteRun } = sandbox(t, 1)
    // The two streams of a connection keep no common order: here all of stdout comes after all of stderr.
    fakeTool(
      join(dir, 'bin/ssh'),
      'while [ "$1" != -- ]; do shift; done\nshift 2\nout=$(mktemp)\nsh -c "$*" >"$out"\nrc=$?\ncat "$out"\nrm "$out"\nexit $rc\n',
    )
    const main = git(local, 'rev-parse', 'HEAD')
    const file = 'tests/a-docker.test.ts'
    mkdirSync(join(local, 'tests'))
    writeFileSync(join(local, file), '/**\n * @landing-docker-images x\n */\n')
    git(local, 'add', '-A')
    git(local, 'commit', '-qm', 'a suite')
    const bin = join(dir, 'no-docker')
    mkdirSync(bin)
    fakeTool(join(bin, 'docker'), 'exit 1\n')
    const call = suiteRun([NODE, OTHER_NODE], `${PRINTS}; exit ${exit}`)
    const gate = join(dir, 'gate')
    const env = { ...call.env, KOVO_GATE_STATE_DIR: gate, PATH: `${bin}:${process.env.PATH}` }
    mkdirSync(join(dir, 'tmp'), { recursive: true })
    const stats = { elapsedMs: 1, selected: 1, deferredBuild: 0, selection: 'all' }
    const req = { repoRoot: local, main, merged: git(local, 'rev-parse', 'HEAD'), env }
    const got = thenDockerSuites({ ok: true, tsc: 'ok', ...stats }, req, () => {})
    assert.ok(!got.ok, JSON.stringify(got))
    assert.deepEqual([got.reason, got.failedFiles], ['docker-suite', [file]])
    const [log, ...more] = readdirSync(join(gate, 'merge-logs'))
    assert.deepEqual(more, [])
    assert.equal(got.log, `log=${join(gate, 'merge-logs', log!)}`)
    const kept = readFileSync(join(gate, 'merge-logs', log!), 'utf8').split('\n')
    assert.deepEqual(
      kept.filter(l => l.startsWith('the suite printed line ')),
      [...PRINTED, ...PRINTED], // it ran on two nodes: both runs are there
    )
  })

test('a pool run whose wait ran out still returns what the job had printed', t => {
  const { local, env } = sandbox(t, 1)
  const job = ['--host', NODE, '--node-name', NODE, '--repo', local, '--base-ref', 'HEAD']
  const cmd = ['--branch', 'kovo-remote/x', '--cmd', 'echo printed so far >&2; sleep 1000']
  const opts = { cwd: local, env, timeoutMs: 4000 }
  const r = spawnPoolScheduler(['remote-exec', ...job, ...cmd, '--json'], opts)
  assert.equal(r.status, null)
  assert.match(r.stderr, /^printed so far$/m)
  assert.match(r.stderr.trim().split('\n').at(-1) ?? '', /^pool-scheduler remote-exec: .*ETIMEDOUT/)
})

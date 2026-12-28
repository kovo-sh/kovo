// A finished setup whose Kovo or lab went down again (a reboot, an engine restart): `kovo setup --json` restores it in
// that same call, agrees with `kovo status --json` about what is down, and never says `complete` when it could not.
// Hermetic: the real CLI, job records and revive code run over the shared setup harness, with stubbed engine ports.
import assert from 'node:assert/strict'
import test from 'node:test'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { dockerFailure } from '../packages/cli/src/stack.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const READY_LAB = {
  kind: 'ready',
  origin: 'http://web:3000',
  projectId: 'project-1',
  services: [{ name: 'web', healthy: true }],
  blockedHosts: [],
  baseImageRegistries: [],
  vendors: [],
  buildHosts: { kind: 'not_built' },
}

/** A finished setup with a booted lab; `world` says what runs now, and restoring the lab or starting Kovo changes it. */
async function finished(t) {
  const h = harness(t)
  const world = { kovo: true, lab: 'live', restores: 0, starts: 0, restored: READY_LAB }
  Object.assign(h.setup, {
    checkHealth: async () => (world.kovo ? { ok: true, status: 200 } : { ok: false, status: 0 }),
    labLive: async () => ({ kind: world.lab, reason: 'the lab containers exited' }),
    labRestore: async () => {
      world.restores++
      if (world.restored.kind === 'ready') world.lab = 'live'
      return world.restored
    },
    startStack: async () => {
      world.starts++
      world.kovo = true
      return { config: { url: h.localUrl, origin: h.localUrl } }
    },
  })
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.data.complete, true, done.stdout)
  Object.assign(world, { restores: 0, starts: 0 })
  /** An earlier call reported this job as running; it ended, and only `kovo status` looked since. */
  const leftBehind = (name, task, result) =>
    publishJob(h.home, name, {
      ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, task, startedAt: 1 },
      ...{ kind: 'finished', result },
    })
  return { ...h, world, leftBehind, labJob: labJobName(h.repo) }
}

/** The envelope says setup is not finished and what to do next. */
function assertStopped(result, status, next) {
  assert.equal(result.envelope.status, status, result.stdout)
  assert.equal(result.data.complete, false, result.stdout)
  assert.deepEqual(result.data.next, next)
}

for (const [what, leftover] of [
  ['with no earlier job', false],
  ['although an earlier restore left its "ready" unread', true],
]) {
  test(`one setup call restarts an exited lab and only then reports ready, ${what}`, async t => {
    const h = await finished(t)
    if (leftover) h.leftBehind(h.labJob, { kind: 'lab_restore', repo: h.repo }, READY_LAB)
    h.world.lab = 'down'

    const status = await h.cli(['status', '--json'])
    assert.deepEqual(status.data.live, { kind: 'lab_down' })
    assert.equal(status.data.next.command, 'kovo setup --json')

    const setup = await h.cli(['setup', '--json'])
    assert.equal(h.world.restores, 1, 'the lab was restarted in this call')
    assert.equal(h.world.lab, 'live')
    assert.equal(setup.envelope.status, 'ok', setup.stdout)
    assert.equal(setup.data.complete, true, setup.stdout)
    assert.equal(readJob(h.home, h.labJob), null)
  })
}

test('one setup call starts a stopped Kovo although an earlier start left its "ready" unread', async t => {
  const h = await finished(t)
  h.leftBehind('start', { kind: 'start' }, { kind: 'ready', origin: h.localUrl })
  h.world.kovo = false
  assert.deepEqual((await h.cli(['status', '--json'])).data.live, { kind: 'down' })
  const setup = await h.cli(['setup', '--json'])
  assert.equal(h.world.starts, 1)
  assert.equal(setup.data.complete, true, setup.stdout)
})

test('a lab removed after its reboot job ended is booted again, not reported ready from that job', async t => {
  const h = await finished(t)
  const boot = {
    repo: h.repo,
    source: { kind: 'host', path: h.repo },
    composeFile: '.kovo/lab.compose.yml',
  }
  h.leftBehind(h.labJob, { kind: 'lab_boot', ...boot }, READY_LAB)
  h.world.lab = 'unrecorded'
  h.calls.length = 0
  await h.cli(['setup', '--json'])
  assert.ok(h.calls.includes('lab_boot'), h.calls.join(','))
})

for (const lab of ['live', 'down', 'unrecorded']) {
  for (const proven of [true, false]) {
    test(`status and setup agree on a lab that is ${lab} (recorded proof holds: ${proven})`, async t => {
      const h = await finished(t)
      h.world.lab = lab
      h.setup.liveProof = { ...h.setup.liveProof, holds: async () => proven }
      h.calls.length = 0
      const status = await h.cli(['status', '--json'])
      const statusDown = status.data.live?.kind === 'lab_down'
      await h.cli(['setup', '--json'])
      const setupRevived = h.world.restores > 0 || h.calls.includes('lab_boot')
      assert.equal(setupRevived, statusDown)
      assert.equal(statusDown, !proven && lab !== 'live')
    })
  }
}

test('a revive that needs a root script is needs_human and not complete', async t => {
  const h = await finished(t)
  h.world.kovo = false
  h.setup.runtime = () => ({
    ensureRunning: async () => ({
      kind: 'needs_human',
      reason: 'The sandbox needs one admin command.',
      action: 'Run the script once.',
      resumeCommand: 'kovo setup --json',
    }),
  })
  const stopped = await h.cli(['setup', '--json'])
  const next = { kind: 'needs_human', step: 'start', command: 'kovo setup --json' }
  assertStopped(stopped, 'needs_human', next)
  const full = await h.cli(['setup', '--json', '--full'])
  assert.equal(full.data.next.reason, 'The sandbox needs one admin command.')
  assert.equal(full.data.next.action, 'Run the script once.')
})

test('a revive whose sandbox is blocked is env_missing and not complete', async t => {
  const h = await finished(t)
  h.world.kovo = false
  h.setup.runtime = () => ({
    ensureRunning: async () => ({ kind: 'blocked', reason: 'No engine.', remediation: [] }),
  })
  const next = { kind: 'run', step: 'start', command: 'kovo setup --json' }
  assertStopped(await h.cli(['setup', '--json']), 'env_missing', next)
})

/** Ten lines, longer in total than any excerpt the CLI used to keep; the cause is the last one. */
const daemonError = [
  ' Container kovo-kovo-1  Starting',
  ...Array.from(
    { length: 8 },
    (_, i) => `Error response from daemon: layer ${i}: ${'iptables failed '.repeat(20)}`,
  ),
  `iptables v1.8.11 (nf_tables): ${'--dport 8000 '.repeat(40)}: rule exists (exit status 4)`,
]
const lastLine = daemonError.at(-1)

test('a revive whose compose up fails is an error, not complete, and names the whole final cause', async t => {
  const h = await finished(t)
  h.world.kovo = false
  h.setup.startStack = async () => {
    throw dockerFailure('`docker compose up -d`', {
      code: 1,
      stdout: '',
      stderr: daemonError.join('\n'),
    })
  }
  const failed = await h.cli(['setup', '--json'])
  assertStopped(failed, 'error', { kind: 'run', step: 'start', command: 'kovo setup --json' })
  assert.ok(failed.data.message.includes(lastLine), failed.data.message)
})

test('a lab that could not be restored is lab_boot_failed and not complete', async t => {
  const h = await finished(t)
  h.world.lab = 'down'
  h.world.restored = { kind: 'error', reason: 'the web container exited', fixes: [] }
  const next = { kind: 'run', step: 'lab_boot', command: 'kovo lab boot --json' }
  assertStopped(await h.cli(['setup', '--json']), 'lab_boot_failed', next)
})

test('a docker failure folds a long log, says so, and keeps its last lines whole', () => {
  const short = dockerFailure('`docker compose up -d`', {
    code: 1,
    stdout: '',
    stderr: daemonError.join('\n'),
  })
  for (const line of daemonError) assert.ok(short.message.includes(line.trim()), line)
  const noise = Array.from({ length: 500 }, (_, i) => `layer ${i} pulling`)
  const long = dockerFailure('docker pull', {
    code: 1,
    stdout: '',
    stderr: [...noise, lastLine, ''].join('\n'),
  })
  assert.ok(long.message.includes(lastLine), long.message)
  assert.match(long.message, /\[\d+ earlier lines left out\]/)
  assert.ok(!long.message.includes('layer 0 pulling'))
})

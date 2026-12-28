// What a lab boot or a lab restore has to tell the user reaches the `warnings` of `kovo setup --json`, once and the same
// way for both: a restore this call waited for, one an earlier call left running, and one whose lab a live proof covers.
// `kovo status` shows the same warnings of a finished restore, and leaves them for setup.
// Hermetic: the real CLI and job records run over the shared setup harness with stubbed ports.
import assert from 'node:assert/strict'
import test from 'node:test'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const REFILLED = { code: 'lab_data_refilled', message: 'Its seed ran again.' }
const COMMITTED = { code: 'committed_vendor_key', message: 'A committed file holds a live key.' }
const readyLab = warnings => ({
  kind: 'ready',
  origin: 'http://web:3000',
  projectId: 'project-1',
  services: [{ name: 'web', healthy: true }],
  warnings,
  blockedHosts: [],
  baseImageRegistries: [],
  vendors: [],
  buildHosts: { kind: 'not_built' },
})

/** A finished setup; `first`: what its boot said. */
async function finishedSetup(t, first = []) {
  const h = harness(t)
  const world = { lab: 'live' }
  Object.assign(h.setup, {
    labLive: async () => ({ kind: world.lab, reason: 'the lab containers exited' }),
    labBoot: async () => readyLab(first),
    labRestore: async () => {
      world.lab = 'live'
      return readyLab([REFILLED])
    },
  })
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.data.complete, true, done.stdout)
  /** The unread "ready" of a lab job that ended while no call waited for it. */
  const leaveReady = (task, warnings = [REFILLED]) => {
    const owner = {
      schema: JOB_SCHEMA,
      pid: process.pid,
      identity: identityOf(process.pid),
      startedAt: Date.now(),
    }
    const result = readyLab(warnings)
    publishJob(h.home, labJobName(h.repo), { ...owner, task, kind: 'finished', result })
  }
  const runSetup = () => h.cli(['setup', '--json'])
  const status = () => h.cli(['status', '--json'])
  return { ...h, world, done, runSetup, status, leaveReady }
}

async function toldOnce(h) {
  const out = await h.runSetup()
  assert.equal(out.data.complete, true, out.stdout)
  assert.deepEqual(out.envelope.warnings, [REFILLED], out.stdout)
  assert.deepEqual((await h.runSetup()).envelope.warnings, [], 'told once')
}

test('setup shows the warnings of a first boot, with only their code and message', async t => {
  const h = await finishedSetup(t, [{ ...COMMITTED, file: '.env', line: 3, variable: 'KEY' }])
  assert.deepEqual(h.done.envelope.warnings, [COMMITTED])
})

test('setup shows the warnings of a restore it waited for', async t => {
  const h = await finishedSetup(t)
  h.world.lab = 'down'
  await toldOnce(h)
})

test('setup shows the warnings of a restore that ended between two calls', async t => {
  const h = await finishedSetup(t)
  h.leaveReady({ kind: 'lab_restore', repo: h.repo })
  await toldOnce(h)
  assert.equal(readJob(h.home, labJobName(h.repo)), null)
})

test('a lab that a live proof covers, so nothing probes it, still tells what its restore said', async t => {
  const h = await finishedSetup(t)
  h.leaveReady({ kind: 'lab_restore', repo: h.repo })
  const server = () => 'kovo0 2026-01-01T00:00:00Z'
  h.setup.liveProof = { ...h.setup.liveProof, holds: async () => true, server }
  h.setup.labLive = async () => assert.fail('the proof holds')
  await toldOnce(h)
})

test('a terminal prints the warning of a restore too', async t => {
  const h = await finishedSetup(t)
  h.world.lab = 'down'
  const out = await h.cli(['setup'])
  assert.ok(out.stdout.includes(REFILLED.message), out.stdout)
})

test('the unread end of a `kovo lab boot` stays for that command', async t => {
  const h = await finishedSetup(t)
  h.leaveReady({ kind: 'lab_boot', repo: h.repo })
  assert.deepEqual((await h.runSetup()).envelope.warnings, [])
  assert.equal(readJob(h.home, labJobName(h.repo)).result.kind, 'ready')
})

// ---- `kovo status`

test('status shows the warnings of a finished restore on every call, and setup still tells them once', async t => {
  const h = await finishedSetup(t)
  h.leaveReady({ kind: 'lab_restore', repo: h.repo })
  const left = readJob(h.home, labJobName(h.repo))
  for (let call = 0; call < 2; call++) {
    const out = await h.status()
    assert.equal(out.data.complete, true, out.stdout)
    assert.deepEqual(out.envelope.warnings, [REFILLED])
    assert.deepEqual(readJob(h.home, labJobName(h.repo)), left, 'status only looks')
  }
  await toldOnce(h)
  assert.deepEqual((await h.status()).envelope.warnings, [], 'setup told them')
})

test('a restore without warnings adds none to status or setup, and setup takes its end', async t => {
  const h = await finishedSetup(t)
  h.leaveReady({ kind: 'lab_restore', repo: h.repo }, [])
  const out = await h.status()
  assert.equal(out.data.complete, true, out.stdout)
  assert.deepEqual(out.envelope.warnings, [])
  assert.deepEqual((await h.runSetup()).envelope.warnings, [])
  assert.equal(readJob(h.home, labJobName(h.repo)), null)
})

test('status shows them also while setup still has to check a scan worker', async t => {
  const h = await finishedSetup(t)
  h.leaveReady({ kind: 'lab_restore', repo: h.repo })
  h.setup.scanWorkerRemembered = async () => null
  const out = await h.status()
  assert.equal(out.data.complete, false, out.stdout)
  assert.deepEqual(out.envelope.warnings, [REFILLED])
})

test('status does not show the warnings of a restore whose lab is down again', async t => {
  const h = await finishedSetup(t)
  h.leaveReady({ kind: 'lab_restore', repo: h.repo })
  h.world.lab = 'down'
  const out = await h.status()
  assert.deepEqual(out.data.live, { kind: 'lab_down' })
  assert.deepEqual(out.envelope.warnings, [])
})

test('status leaves the warnings of a `kovo lab boot` for that command', async t => {
  const h = await finishedSetup(t)
  h.leaveReady({ kind: 'lab_boot', repo: h.repo })
  assert.deepEqual((await h.status()).envelope.warnings, [])
})

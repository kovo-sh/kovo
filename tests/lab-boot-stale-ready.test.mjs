// `kovo lab boot --json` hands out a "ready" an earlier job left unread only while that lab still runs; a lab that went
// down since is booted again, and an unread failure is still reported once.
// Hermetic: the real CLI, job records and liveness code run over the shared setup harness, with stubbed engine ports.
import assert from 'node:assert/strict'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { keepStartedFiles } from './helpers/started-files.mjs'

const readyLab = origin => ({
  kind: 'ready',
  origin,
  projectId: 'project-1',
  services: [{ name: 'web', healthy: true }],
  blockedHosts: [],
  baseImageRegistries: [],
  vendors: [],
  buildHosts: { kind: 'not_built' },
  hostPorts: { kind: 'ports', ports: [] },
})
const STALE = 'http://stale:3000'
const FRESH = 'http://fresh:3000'

/** `world.lab` is what runs now; a boot brings the lab up. `repo` is the app the commands act on. */
async function labWorld(t, { setupDone, otherRepo = false }) {
  const h = harness(t)
  const repo = otherRepo ? join(h.repo, '..', 'other') : h.repo
  if (otherRepo) mkdirSync(repo)
  if (setupDone) {
    const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
    assert.equal(done.data.complete, true, done.stdout)
  }
  const world = { lab: 'live', boots: [], probed: [] }
  Object.assign(h.setup, {
    labLive: async (_ctx, _engine, _home, probedRepo) => {
      world.probed.push(probedRepo)
      return { kind: world.lab, reason: 'the lab containers exited' }
    },
    labBoot: async (_ctx, input) => {
      world.boots.push(input)
      world.lab = 'live'
      return readyLab(FRESH)
    },
  })
  /** A lab job of an earlier call ended with `result`, and nobody read it. */
  const leaveUnread = (kind, result) =>
    publishJob(h.home, labJobName(repo), {
      schema: JOB_SCHEMA,
      kind: 'finished',
      pid: process.pid,
      identity: null,
      startedAt: 1,
      task: {
        ...{
          kind,
          repo,
          source: { kind: 'host', path: repo },
          composeFile: '.kovo/old.compose.yml',
        },
        ...{ service: null, port: null, projectId: null, learnBuildHosts: false },
      },
      result,
    })
  const boot = (...flags) => h.cli(['lab', 'boot', '--json', '--repo', repo, ...flags])
  return {
    world,
    home: h.home,
    repo,
    leaveUnread,
    boot,
    job: () => readJob(h.home, labJobName(repo)),
  }
}

for (const [what, where] of [
  ['the app setup booted', { setupDone: true }],
  ['a first boot setup has not recorded', { setupDone: false }],
  ['a repo other than the setup app', { setupDone: true, otherRepo: true }],
]) {
  for (const kind of ['lab_boot', 'lab_restore']) {
    for (const lab of ['down', 'unrecorded']) {
      test(`an unread ${kind} "ready" of a lab now ${lab} is dropped and the lab boots again: ${what}`, async t => {
        const w = await labWorld(t, where)
        w.leaveUnread(kind, readyLab(STALE))
        w.world.lab = lab
        const out = await w.boot('--compose-file', '.kovo/new.compose.yml')
        assert.equal(w.world.boots.length, 1, out.stdout)
        // This call's own boot, not a replay of the old job's task.
        assert.equal(w.world.boots[0].composeFile, '.kovo/new.compose.yml')
        assert.equal(out.envelope.status, 'ok', out.stdout)
        assert.equal(out.data.origin, FRESH)
        assert.equal(w.job(), null)
      })
    }
  }

  test(`an unread "ready" of a lab that still runs is returned without a second boot: ${what}`, async t => {
    const w = await labWorld(t, where)
    w.leaveUnread('lab_boot', readyLab(STALE))
    keepStartedFiles(w.home, w.repo, readyLab(STALE), '.kovo/old.compose.yml')
    const out = await w.boot()
    assert.deepEqual(w.world.probed, [w.repo])
    assert.equal(w.world.boots.length, 0)
    assert.equal(out.envelope.status, 'ok', out.stdout)
    assert.equal(out.data.origin, STALE)
    assert.equal(w.job(), null)
    assert.deepEqual(w.world.probed, [w.repo])
  })
}

test('an unread failure of a lab that is down is reported once, and the next call boots', async t => {
  const w = await labWorld(t, { setupDone: true })
  w.leaveUnread('lab_boot', { kind: 'error', reason: 'the web container exited', fixes: [] })
  w.world.lab = 'down'
  const failed = await w.boot()
  assert.equal(failed.envelope.status, 'lab_boot_failed', failed.stdout)
  assert.match(failed.data.message, /the web container exited/)
  assert.equal(w.world.boots.length, 0, 'reading the failure must not start a boot')
  assert.equal(w.job(), null)

  const booted = await w.boot()
  assert.equal(booted.envelope.status, 'ok', booted.stdout)
  assert.equal(booted.data.origin, FRESH)
  assert.equal(w.world.boots.length, 1)
})

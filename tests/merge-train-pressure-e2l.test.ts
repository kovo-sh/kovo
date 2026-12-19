/**
 * merge-train-pressure PRESSURE-PARK-PREDICTOR (a): admission is decided by the MEASURED p90 enqueue-to-land of the
 * normal-priority tickets landed in the last hour (30 min target), with a stalled-train fallback under 3 samples.
 * In-process `admit` against a sandboxed state dir (queue file, landing bus, real ledger) plus one real-process
 * `status` run.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { admit, type AdmitRequest } from '../scripts/lib/merge-train-pressure.mts'
import { measureNormalE2l } from '../scripts/lib/merge-train-e2l.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PRESSURE = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-pressure.mts')
const MIN = 60_000
const iso = (ms: number) => new Date(ms).toISOString()
type Entry = Record<string, unknown>

/** A ticket that landed `agoMin` minutes ago after `e2lMin` minutes in the queue. */
const landed = (i: number, e2lMin: number, agoMin = 5, extra: Entry = {}): Entry => {
  const land = Date.now() - agoMin * MIN
  return {
    branch: `agents/l${i}`,
    state: 'landed',
    priority: 'normal',
    enqueuedAt: iso(land - e2lMin * MIN),
    updatedAt: iso(land),
    ...extra,
  }
}
const queued = (n: number): Entry[] =>
  Array.from({ length: n }, (_, i) => ({ branch: `agents/q${i}`, state: 'queued' }))

function sandbox(t: TestContext, entries: Entry[], landingAgoMin: number | null = 5) {
  const root = mkdtempSync(join(tmpdir(), 'mtp-e2l-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const state = join(root, 'state')
  mkdirSync(state, { recursive: true })
  mkdirSync(join(root, 'gate'), { recursive: true })
  const queue = { schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries }
  writeFileSync(join(state, 'merge-train-queue.json'), JSON.stringify(queue))
  if (landingAgoMin !== null) {
    const event = {
      schemaVersion: 1,
      sha: '1'.padStart(40, '0'),
      branch: 'agents/last',
      stream: 'last',
      priority: 'normal',
      changedFiles: ['a.txt'],
      touchesKernel: false,
      mergedAt: iso(Date.now() - landingAgoMin * MIN),
    }
    appendFileSync(join(state, 'main-landings.jsonl'), `${JSON.stringify(event)}\n`)
  }
  return { HOME: root, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: join(root, 'gate') }
}

const REQ: AdmitRequest = {
  stream: 'feat',
  priority: 'normal',
  mode: 'implement',
  criticalReason: null,
  lease: [],
  repair: null,
}

describe('merge-train-pressure measured e2l p90 admission', { concurrency: true }, () => {
  test('(a) 20 queued tickets with normal landings at ~10 min p90 admit', async t => {
    const env = sandbox(t, [...queued(20), ...[6, 8, 9, 10, 10].map((m, i) => landed(i, m))])
    const d = await admit(REQ, env, process.pid)
    assert.deepEqual(d, {
      kind: 'admit',
      stream: 'feat',
      why: {
        kind: 'under_target',
        prediction: { kind: 'measured', p90Min: 10, samples: 5 },
        targetMin: 30,
      },
    })
  })

  test('(b) normal landings at 35 min p90 park; other lanes and older landings are not samples', async t => {
    const fastCritical = [0, 1, 2].map(i => landed(10 + i, 1, 5, { priority: 'critical' }))
    const outOfWindow = landed(20, 1, 61) // landed 61 min ago: outside the hour
    const slow = [20, 33, 35].map((m, i) => landed(i, m))
    const env = sandbox(t, [...queued(1), ...slow, ...fastCritical, outOfWindow])
    const d = await admit(REQ, env, process.pid)
    assert.equal(d.kind, 'park')
    assert.deepEqual(d.kind === 'park' && [d.prediction, d.targetMin, d.position], [
      { kind: 'measured', p90Min: 35, samples: 3 },
      30,
      1,
    ])
  })

  test('(c) under 3 samples: a stalled train parks, a moving train admits', async t => {
    const twoSamples = [landed(0, 40), landed(1, 45)] // over target, but too few to measure
    const stalled = sandbox(t, [...queued(3), ...twoSamples], 25)
    const s = await admit(REQ, stalled, process.pid)
    assert.deepEqual(s.kind === 'park' && s.prediction, {
      kind: 'stalled',
      samples: 2,
      backlog: 3,
      lastLandingAgoMin: 25,
    })
    const none = await admit(REQ, sandbox(t, queued(3), null), process.pid)
    assert.equal(none.kind === 'park' && none.prediction.kind, 'stalled', 'no landing on record')

    const moving = await admit(REQ, sandbox(t, [...queued(3), ...twoSamples], 5), process.pid)
    assert.deepEqual(moving.kind === 'admit' && moving.why, {
      kind: 'under_target',
      prediction: { kind: 'sparse', samples: 2, backlog: 3, lastLandingAgoMin: 5 },
      targetMin: 30,
    })
    // An idle train (nothing queued or in flight) is never stalled, however old its last landing.
    const idle = await admit(REQ, sandbox(t, [], 300), process.pid)
    assert.equal(idle.kind === 'admit' && idle.why.kind, 'under_target')
    // The run's own re-dispatched ticket is never backlog ahead of it.
    const own = await admit(
      REQ,
      sandbox(t, [{ branch: 'agents/feat', state: 'queued' }], 300),
      process.pid,
    )
    assert.equal(own.kind, 'admit')
  })

  test('(d) a requeued ticket measures from its latest requeue', async t => {
    const land = Date.now() - 5 * MIN
    const requeued = landed(9, 50, 5, {
      updatedAt: iso(land),
      requeues: [{ at: iso(land - 30 * MIN) }, { at: iso(land - 8 * MIN) }],
    })
    const e2l = measureNormalE2l([requeued], Date.now())
    assert.deepEqual(e2l, { samplesMin: [8], excluded: 0 })
    const env = sandbox(t, [...queued(5), landed(0, 5), landed(1, 6), requeued])
    const d = await admit(REQ, env, process.pid)
    assert.deepEqual(d.kind === 'admit' && d.why, {
      kind: 'under_target',
      prediction: { kind: 'measured', p90Min: 8, samples: 3 },
      targetMin: 30,
    })
    // An unparseable or out-of-order stamp is excluded and counted, never guessed.
    const bad = [landed(1, 5, 5, { enqueuedAt: 'x' }), landed(2, -3)]
    assert.deepEqual(measureNormalE2l(bad, Date.now()), { samplesMin: [], excluded: 2 })
  })

  test('status (real process) prints the measured p90, the sample count and the threshold', async t => {
    const env = sandbox(t, [...queued(2), ...[20, 33, 35].map((m, i) => landed(i, m))])
    const record = { host: hostname(), ssh: 'unused', repo: REPO_ROOT } // this host is the train host
    writeFileSync(join(env.KOVO_STATE_DIR, 'merge-train-host.json'), `${JSON.stringify(record)}\n`)
    const r = await spawnAsync(t, process.execPath, [PRESSURE, 'status'], {
      cwd: REPO_ROOT,
      env: { ...env, PATH: process.env.PATH ?? '' },
      signal: t.signal,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^e2l_p90_min=35 samples=3 target_min=30 over_target=true$/m)
  })
})

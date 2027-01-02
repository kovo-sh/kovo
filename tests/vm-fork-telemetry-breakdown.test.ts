/**
 * Where the time of a fork goes (`<5s`, `$0`, no Docker or KVM): the real clone materializer over a scripted QEMU reports
 * each step of a restore and the host's event-loop delay meanwhile, the real template builder each step of a capture and
 * what it cost to stage each image (by a `docker` shim), and the real pool under the real `ForkBootMeter`
 * reports how long each check of a hand-over took.
 */
import assert from 'node:assert/strict'
import { appendFileSync, writeFileSync } from 'node:fs'
import { delimiter, join } from 'node:path'
import { monitorEventLoopDelay } from 'node:perf_hooks'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  disposeRunCloneRestores,
  ForkBootMeter,
} from '../src/server/engine/coding-swarm/fork-boot-meter.ts'
import type { ForkCheckoutSettled } from '../src/server/engine/coding-swarm/fork-boot-meter.ts'
import { recordRunForkLaunches } from '../src/server/orchestration/run-fork-launch-log.ts'
import type { LaunchedForkUniverse } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LabForkPool } from '../src/server/runtime/lab/lab-fork-pool.ts'
import type {
  ForkTemplateKey,
  ForkVitality,
  StartedUniverse,
} from '../src/server/runtime/lab/lab-fork-pool-types.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import {
  openCloneIngress,
  restoreClone,
} from '../src/server/runtime/lab/vm/vm-clone-materializer.ts'
import { captureTemplate } from '../src/server/runtime/lab/vm/vm-template-builder.ts'
import { templateFiles } from '../src/server/runtime/lab/vm/vm-template-store.ts'
import {
  boundForkUniverse,
  FRESH_STATE,
  pooledLaunch,
  testForkSizing,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { HEALTHY, paused, scratch, scripted } from './helpers/scripted-qemu.ts'

const VM_RUN = 'run-cont' // the scripted QEMU's run
const STEPS = [
  ...['templateCheck', 'overlay', 'relays', 'launch'],
  ...['load', 'continue', 'guestCheck', 'engine'],
]
const BLOCK_MS = 120

/** How many event-loop delay monitors run now. */
function runningMonitors(t: TestContext): () => number {
  const proto = Object.getPrototypeOf(monitorEventLoopDelay()) as {
    enable: () => boolean
    disable: () => boolean
  }
  const { enable, disable } = proto
  let running = 0
  // Each answers whether it changed anything, so a second `disable` counts nothing.
  t.mock.method(proto, 'enable', function (this: unknown) {
    const changed = enable.call(this)
    running += Number(changed)
    return changed
  })
  t.mock.method(proto, 'disable', function (this: unknown) {
    const changed = disable.call(this)
    running -= Number(changed)
    return changed
  })
  return () => running
}

test('a served clone records every restore step, which add up to its restore, and the event-loop delay', async t => {
  const monitors = runningMonitors(t)
  const events: { kind: string; detail: Record<string, unknown> }[] = []
  t.after(
    recordRunForkLaunches(VM_RUN, (kind, _text, detail) => void events.push({ kind, detail })),
  )
  t.after(() => disposeRunCloneRestores(VM_RUN))
  const { clone, signal } = await paused(t, { ...HEALTHY, load: 'slow', guest: 'slow' }, 'ok')
  assert.equal(monitors(), 1)
  // While the slow guest thinks, the host blocks its own event loop.
  setTimeout(() => {
    const until = performance.now() + BLOCK_MS
    while (performance.now() < until);
  }, 50)
  await openCloneIngress(await clone.gate(signal), signal)
  assert.equal(monitors(), 0, 'a serving clone is not measured any more')

  assert.deepEqual(
    events.map(({ kind }) => kind),
    ['lab.fork.vm_clone_served'],
  )
  const { restoreMs, stepMs, maxEventLoopDelayMs, ...ids } = events[0]?.detail ?? {}
  assert.deepEqual(ids, { forkId: 'f1', templateId: 't1' })
  const steps = stepMs as Record<string, number>
  assert.deepEqual(Object.keys(steps), STEPS)
  for (const [step, ms] of Object.entries(steps)) assert.ok(ms >= 0, `${step}: ${ms}`)
  const sum = Object.values(steps).reduce((total, ms) => total + ms, 0)
  assert.ok(Math.abs(sum - Number(restoreMs)) < 0.001, `${sum} / ${restoreMs}`)
  // The scripted load and each guest answer take 300 ms; timers may fire up to 1 ms early.
  assert.ok((steps['load'] ?? 0) >= 299, `load ${steps['load']}`)
  assert.ok((steps['guestCheck'] ?? 0) >= 299, `guestCheck ${steps['guestCheck']}`)
  assert.ok(Number(maxEventLoopDelayMs) >= BLOCK_MS / 2, `${maxEventLoopDelayMs}`)
})

test('a restore that serves nobody stops its monitor', async t => {
  const monitors = runningMonitors(t)
  const refused = await scripted(t, { ...HEALTHY, refusals: ['no luck'] })
  assert.equal((await restoreClone(refused.input)).kind, 'clone_failed')
  assert.equal(monitors(), 0, 'its start was refused')

  appendFileSync(templateFiles(refused.input.template.dir).vmstate, '!')
  assert.equal((await restoreClone(refused.input)).kind, 'template_unusable')
  assert.equal(monitors(), 0, 'its template was altered')

  const caller = new AbortController()
  const aborted = restoreClone({ ...refused.input, signal: caller.signal })
  caller.abort(new Error('caller gone'))
  await assert.rejects(aborted, /caller gone/)
  assert.equal(monitors(), 0, 'its caller left during the template check')

  const { clone } = await paused(t, HEALTHY)
  assert.equal(monitors(), 1)
  await clone.dispose()
  assert.equal(monitors(), 0, 'it was disposed while paused')
})

const CAPTURE_STEPS = ['prepare', 'boot', 'images', 'bringUp', 'state', 'keepRam', 'seal']
const ARCHIVE_BYTES = { 'app-a:1': 3_000, 'app-a-db:1': 70_000 }
const LOAD_MS = 60

/** Capture on the scripted QEMU; its `docker` inspects any image, saves those of {@link ARCHIVE_BYTES} and loads them. */
async function capture(t: TestContext, bringUpS0: () => Promise<void>) {
  const { input, signal } = await scripted(t, HEALTHY, ['ok'], 'aarch64')
  const bin = scratch(t, '/var/tmp')
  writeFileSync(
    join(bin, 'docker'),
    `#!${process.execPath}
const fs = require('fs'), [, verb, , archive, image] = process.argv.slice(2)
const sizes = ${JSON.stringify(ARCHIVE_BYTES)}
if (verb === 'inspect') console.log('arm64')
else if (verb === 'save') {
  if (!(image in sizes)) { process.stderr.write('No such image'); process.exit(1) }
  fs.writeFileSync(archive, image.padEnd(sizes[image]))
} else setTimeout(() => console.log('Loaded image: ' + fs.readFileSync(archive, 'utf8').trim()), ${LOAD_MS})
`,
    { mode: 0o755 },
  )
  const PATH = `${bin}${delimiter}${process.env.PATH ?? ''}`
  const env = { PATH, DOCKER_HOST: 'unix:///run/host.sock' }
  const createDisk = "require('fs').writeFileSync(process.argv.at(-1), 'disk')"
  const qemuImg = { argv: [process.execPath, '-e', createDisk], env: {} }
  const { ports, template, binding, target } = input
  const out = await captureTemplate({
    ...{ ports: { ...ports, env, host: { ...ports.host, qemuImg } }, guest: template.guest },
    ...{ binding, target, signal, bringUpS0 },
    ...{ images: Object.keys(ARCHIVE_BYTES), cachedImages: ['unsaved:1'] },
  })
  if (out.kind === 'captured') t.after(out.dispose)
  return out
}

test('a captured template records every step, which add up to its capture, and what each image cost', async t => {
  const events: { kind: string; detail: Record<string, unknown> }[] = []
  t.after(
    recordRunForkLaunches(VM_RUN, (kind, _text, detail) => void events.push({ kind, detail })),
  )
  const out = await capture(t, () => delay(BLOCK_MS))
  assert.ok(out.kind === 'captured', JSON.stringify(out))
  assert.deepEqual(
    events.map(({ kind }) => kind),
    ['lab.fork.vm_template_captured'],
  )
  const { captureMs, stepMs, imageSource, imageStages } = events[0]?.detail ?? {}
  assert.deepEqual(imageSource, { kind: 'loaded' })
  const steps = stepMs as Record<string, number>
  assert.deepEqual(Object.keys(steps), CAPTURE_STEPS)
  for (const [step, ms] of Object.entries(steps)) assert.ok(ms >= 0, `${step}: ${ms}`)
  const sum = Object.values(steps).reduce((total, ms) => total + ms, 0)
  assert.ok(Math.abs(sum - Number(captureMs)) < 0.001, `${sum} / ${captureMs}`)
  // Timers may fire up to 1 ms early.
  assert.ok((steps['bringUp'] ?? 0) >= BLOCK_MS - 1, `bringUp ${steps['bringUp']}`)

  // The cached image the host could not save moved nothing.
  const stages = imageStages as Record<string, number>[]
  assert.deepEqual(
    stages.map(({ archiveBytes }) => archiveBytes),
    Object.values(ARCHIVE_BYTES),
  )
  let moving = 0
  for (const stage of stages) {
    assert.deepEqual(Object.keys(stage), ['saveMs', 'loadMs', 'archiveBytes'], 'no image name')
    const { saveMs = -1, loadMs = -1 } = stage
    assert.ok(saveMs >= 0 && loadMs >= LOAD_MS - 1, `save ${saveMs}, load ${loadMs}`)
    moving += saveMs + loadMs
  }
  assert.ok((steps['images'] ?? 0) >= moving, `images ${steps['images']} / ${moving}`)
})

test('a failed capture records no template', async t => {
  const kinds: string[] = []
  t.after(recordRunForkLaunches(VM_RUN, kind => void kinds.push(kind)))
  const out = await capture(t, () => Promise.reject(new Error('unhealthy')))
  assert.ok(out.kind === 'cold_docker_only')
  assert.match(out.detail, /unhealthy/)
  assert.deepEqual(kinds, [])
})

/** Metered checkouts of the real pool on a clock the checks move: a re-admission ends 7 ms in, a vitality read 19 ms. */
function pooled(t: TestContext, vitalityOf: (forkId: string) => ForkVitality) {
  let [clock, launches] = [0, 0]
  const pool = new LabForkPool<StartedUniverse, ForkTemplateKey, LaunchedForkUniverse>({
    s0: new S0Ledger(),
    originOf: () => 'http://127.0.0.1:3000',
    label: 'lab fork',
    now: () => clock,
    start: async () => ({ kind: 'ready' }),
    exec: {
      listSqliteFiles: noSqliteSearch,
      run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)),
    },
    survey: async () => ({ kind: 'forkable', volatileSiblings: [] }),
    keyOf: () => ({ id: 'template-a' }),
    gradeOf: () => 'independent_boot',
    sizing: testForkSizing(),
    launch: async () => {
      const forkId = `f${(launches += 1)}`
      const readmitted = Promise.withResolvers<void>()
      const launched = pooledLaunch(
        {
          ...{ forkId: labForkIds.of(forkId), backend: 'cloned_server', sql: { kind: 'none' } },
          ...{ origin: 'http://127.0.0.1:4100', containerName: forkId },
          fsSentinel: { kind: 'not_armed' },
        },
        async () => undefined,
        async () => {
          clock += 7
          setImmediate(readmitted.resolve)
          return { kind: 'admitted' }
        },
      )
      assert.ok(launched.kind === 'launched')
      const vitality = async (): Promise<ForkVitality> => {
        await readmitted.promise
        clock += 12
        return vitalityOf(forkId)
      }
      return { kind: 'launched', lease: { ...launched.lease, vitality } }
    },
    dropStarted: async () => undefined,
  })
  t.after(() => pool.disposeAll())
  const settled: ForkCheckoutSettled[] = []
  const meter = new ForkBootMeter(liveHostRuntime, checkout => void settled.push(checkout))
  const universe = meter.metered(
    boundForkUniverse({
      forkability: forkableAtS0,
      fork: (signal, need) => pool.fork('run-checks', signal, need),
      prewarm: signal => pool.prewarm('run-checks', signal),
    }),
  )
  assert.ok(universe.kind === 'bound')
  const { port } = universe
  return { settled, checkout: () => port.fork(AbortSignal.timeout(4_000), 'prove', FRESH_STATE) }
}

test('a delivered checkout records how long its vitality and re-admission checks took', async t => {
  const { settled, checkout } = pooled(t, () => ({ kind: 'alive' }))
  assert.equal((await checkout()).kind, 'forked')
  assert.equal(settled.length, 1)
  const { waitMs, ...facts } = settled[0] ?? assert.fail('no checkout settled')
  assert.ok(waitMs >= 0)
  assert.deepEqual(facts, {
    ...{ purpose: 'prove', outcome: 'delivered', forkId: 'f1', servedFrom: 'cold_launch' },
    ...{ forkGrade: 'independent_boot', vitalityMs: 12, readmitMs: 7 },
  })
})

test('a checkout whose fork died records no check durations', async t => {
  const dead = { kind: 'dead', container: 'f1', detail: 'container is exited' } as const
  const { settled, checkout } = pooled(t, () => dead)
  await assert.rejects(checkout(), /died before its hand-over/)
  const { waitMs, ...facts } = settled[0] ?? assert.fail('no checkout settled')
  assert.ok(waitMs >= 0)
  assert.deepEqual(facts, { purpose: 'prove', outcome: 'failed' })
})

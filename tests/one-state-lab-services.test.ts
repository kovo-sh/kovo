/** The external services of a run: what one failed close leaves, and who owns them until all of them are closed. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { LabExtCloneScope } from '../src/server/runtime/lab/lab-external-host.ts'
import { LabRunExtServices } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import { NO_CLONE_HOST, testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'

const RUN = 'run-services-a'
const targets = {
  containers: [],
  docker: async () => '',
  fsSentinelRoots: [],
  attachDbWireJournal: () => () => {},
}
const at = { baseUrl: 'http://127.0.0.1:1', socketPath: '/nonexistent/s.sock' }

function services(close: () => Promise<void>) {
  const binding = {
    host: NO_CLONE_HOST,
    endpoints: { oidc: at, smtp: at, http: at },
    canonical: [],
    planeCaptures: {},
    sensorJournal: testRunSensorJournal(),
    close,
  } as unknown as Parameters<LabRunExtServices['bind']>[1]
  const all = new LabRunExtServices()
  const clone = (containerId: string, closeScope: () => Promise<void>) =>
    all.bindClone({
      clone: { runId: RUN, containerId },
      close: closeScope,
    } as unknown as LabExtCloneScope)
  return { all, binding, clone }
}

test('a clone that does not close keeps nothing else open, and the next release closes it', async () => {
  const closed: string[] = []
  let refusals = 1
  const { all, binding, clone } = services(async () => void closed.push('binding'))
  await all.bind(RUN, binding, targets)
  clone('clone-a', async () => {
    if (refusals-- > 0) throw new Error('clone-a stays open')
    closed.push('clone-a')
  })
  clone('clone-b', async () => void closed.push('clone-b'))
  await assert.rejects(all.release(RUN), /clone-a stays open/)
  assert.deepEqual(closed, ['clone-b', 'binding'])
  assert.equal(all.planeCapturesFor(RUN).kind, 'unbound')
  const report = await all.release(RUN)
  assert.deepEqual(closed, ['clone-b', 'binding', 'clone-a'], 'only what was left')
  assert.equal(report?.ebpf.kind, 'unavailable', 'the sensors closed the first time')
  assert.equal(await all.release(RUN), null, 'the report is read once')
})

test('services that are being closed stay owned: a second release waits, and a new binding is refused', async () => {
  const gate = Promise.withResolvers<void>()
  const reached = Promise.withResolvers<void>()
  const { all, binding } = services(() => (reached.resolve(), gate.promise))
  await all.bind(RUN, binding, targets)
  const first = all.release(RUN)
  await reached.promise
  let isOver = false
  const second = all.release(RUN).then(report => ((isOver = true), report))
  let refusedClosed = false
  await assert.rejects(
    all.bind(RUN, { ...binding, close: async () => void (refusedClosed = true) }, targets),
    /still being closed/,
  )
  assert.equal(refusedClosed, true, 'what was handed in is not left open')
  assert.equal(isOver, false)
  gate.resolve()
  await Promise.all([first, second])
  await all.bind(RUN, { ...binding, close: async () => {} }, targets)
  await all.releaseAll()
})

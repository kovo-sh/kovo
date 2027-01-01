/**
 * Who may ask for a copy while the copies of a run, or the proxy before them, are being removed. Nothing may be handed out or
 * opened then: the removal would forget it, and nobody would ever give it back.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { InstalledLabCopies } from '../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { AttachRunIngress } from '../src/server/runtime/lab/lab-fork-ingress-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { fromTest } from './helpers/disposable.ts'
import { fakeLabCopyGate } from './helpers/fake-lab-copy-gate.ts'
import { CANNED_OK, withForkIngress } from './helpers/fork-ingress-engine.ts'

const RUN = 'run-copies-a'
const FRESH = { kind: 'fresh_state' } as const
const never = new AbortController().signal

async function installed(t: TestContext) {
  const stateDir = mkdtempSync(join(tmpdir(), 'one-state-copies-'))
  const copies = new InstalledLabCopies(60_000, stateDir)
  t.after(() => copies.disposeAll())
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const gate = await fakeLabCopyGate(t)
  return { copies, gate, port: copies.portFor(RUN, gate.at) }
}

test('a run whose copies are being removed gets no other one, and leaves nothing at the gate', async t => {
  const { copies, gate, port } = await installed(t)
  assert.equal((await port.fork(never, FRESH)).kind, 'forked')
  // The copies and the frozen data go first; held is the last request, for whatever else the gate has of the lab.
  let held = gate.hold('remove')
  const disposed = copies.disposeRun(RUN)
  for (await held.arrived; gate.asked.at(-1) !== 'remove:lab'; await held.arrived) {
    const { go } = held
    held = gate.hold('remove')
    go()
  }
  const late = port.fork(never, FRESH)
  const reading = port.forkability(never)
  const warm = port.prewarm(never)
  held.go()
  await disposed
  const out = await late
  assert.deepEqual(
    [out.kind, out.kind === 'unavailable' && out.reason],
    ['unavailable', 'run_disposed'],
  )
  assert.equal((await reading).kind, 'unsettled')
  assert.equal((await warm).kind, 'unavailable')
  assert.deepEqual(gate.held(), [])
  // The run id may start again once the removal is over.
  assert.equal((await port.fork(never, FRESH)).kind, 'forked')
})

test('copies that could not be removed stay the run’s, and the next disposal removes them', async t => {
  const { copies, gate, port } = await installed(t)
  assert.equal((await port.fork(never, FRESH)).kind, 'forked')
  gate.refuse('remove', 'lab_not_running')
  await assert.rejects(copies.disposeRun(RUN), /were not all given back/)
  const asked = gate.asked.length
  await copies.disposeRun(RUN)
  assert.ok(gate.asked.length > asked)
  assert.deepEqual(gate.held(), [])
})

function proxies(t: TestContext) {
  const stateDir = mkdtempSync('/tmp/osp-')
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const holds: { readonly verb: string; reached(): void; readonly go: Promise<void> }[] = []
  const engine = withForkIngress(fromTest(t), async () => '', CANNED_OK)
  const docker: DockerRunner = async (args, signal, role) => {
    const at = holds.findIndex(({ verb }) => args.join(' ').startsWith(verb))
    const [held] = at < 0 ? [] : holds.splice(at, 1)
    held?.reached()
    await held?.go
    return engine.docker(args, signal, role)
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, env: {} })
  const exec = {
    run: async () => '',
    listSqliteFiles: async () => assert.fail('no SQLite'),
    readSession: { kind: 'startup_one_shot' },
  } as const
  const ingress = new AttachRunIngress(
    {
      supervisor,
      live: { endpoint: { kind: 'host' }, exec },
      pod: { endpoint: { kind: 'host' }, docker },
    },
    { kind: 'lab_proxy_default' },
    {},
  )
  t.after(() => ingress.drop(RUN))
  const hold = (verb: string) => {
    const at = Promise.withResolvers<void>()
    const gate = Promise.withResolvers<void>()
    holds.push({ verb, reached: at.resolve, go: gate.promise })
    return { reached: at.promise, go: gate.resolve }
  }
  return { ingress, engine, supervisor, hold }
}

test('a proxy that is being removed is not opened again, and the run holds nothing afterwards', async t => {
  const { ingress, engine, supervisor, hold } = proxies(t)
  await ingress.open(RUN, t.signal)
  const removal = hold('container rm')
  const dropped = ingress.drop(RUN)
  await removal.reached
  const late = ingress.open(RUN, t.signal).then(
    () => 'opened',
    (error: unknown) => String(error),
  )
  removal.go()
  await dropped
  assert.match(await late, /is being removed/)
  assert.equal(engine.proxies.length, 1)
  assert.deepEqual([...engine.holders], [])
  assert.equal(supervisor.hasOwnedArtifacts(RUN), false)
})

test('every caller shares one proxy; one that died is replaced once', async t => {
  const { ingress, engine } = proxies(t)
  const [one, two] = await Promise.all([ingress.open(RUN, t.signal), ingress.open(RUN, t.signal)])
  assert.equal(one, two)
  await engine.kill(one.proxyContainer)
  const [three, four] = await Promise.all([
    ingress.open(RUN, t.signal),
    ingress.open(RUN, t.signal),
  ])
  assert.equal(three, four)
  assert.notEqual(three.proxyContainer, one.proxyContainer)
  assert.equal(engine.proxies.length, 2)
})

test('a caller that gives up leaves the start to the others; the last one ends it', async t => {
  const { ingress, engine, supervisor, hold } = proxies(t)
  const start = hold('network create')
  const [first, second] = [new AbortController(), new AbortController()]
  const gaveUp = assert.rejects(ingress.open(RUN, first.signal), /enough/)
  const stays = ingress.open(RUN, second.signal)
  await start.reached
  first.abort(new Error('enough'))
  await gaveUp
  start.go()
  const { proxyContainer } = await stays
  assert.equal(engine.proxies.length, 1)

  await engine.kill(proxyContainer)
  const again = hold('network create')
  const alone = new AbortController()
  const left = assert.rejects(ingress.open(RUN, alone.signal), /enough/)
  await again.reached
  alone.abort(new Error('enough'))
  await left
  again.go()
  await ingress.drop(RUN)
  assert.deepEqual([...engine.holders], [])
  assert.equal(supervisor.hasOwnedArtifacts(RUN), false)
})

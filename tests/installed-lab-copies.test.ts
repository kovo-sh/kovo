/**
 * Private copies of an installed lab, seen from the server: the real port over the contract of the lab copy gate, whose other
 * side is a small one in this process (`helpers/fake-lab-copy-gate.ts`). The same with the real gate, a real shop and real
 * proofs: `installed-lab-copies-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { LabCopyRefusalKind } from '../src/domain/lab-copies.ts'
import {
  InstalledLabCopies,
  LAB_COPIES_REFUSED,
} from '../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import type { LabForkOutcome } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { fakeLabCopyGate, plainAnswer } from './helpers/fake-lab-copy-gate.ts'
import type { Answer } from './helpers/fake-lab-copy-gate.ts'

const never = new AbortController().signal
const FRESH = { kind: 'fresh_state' } as const
const OWN_BOOT = { kind: 'independent_boot', why: 'round_two' } as const

type T = Pick<TestContext, 'after'>

/** A lab with its gate, and the server's side of it, which goes first when the test ends. */
async function lab(t: T, answer: Answer = plainAnswer, appWaitMs = 60_000) {
  const copies = new InstalledLabCopies(appWaitMs)
  t.after(() => copies.disposeAll())
  return { copies, gate: await fakeLabCopyGate(t, answer) }
}

/** Why each run got no copy, as its report hears it. */
function refusalsHeard(t: T): string[] {
  const heard: string[] = []
  const hear = (message: unknown): void => {
    heard.push((message as { reason: string }).reason)
  }
  subscribe(LAB_COPIES_REFUSED, hear)
  t.after(() => unsubscribe(LAB_COPIES_REFUSED, hear))
  return heard
}

function forked(out: LabForkOutcome) {
  if (out.kind !== 'forked') assert.fail(JSON.stringify(out))
  return out.fork
}
const bodyAt = async (origin: string): Promise<string> => (await fetch(origin)).text()

test('a run gets copies of the lab as it was, each on its own address, and gives every one back', async t => {
  const { gate, copies } = await lab(t)
  const port = copies.portFor('run-a', gate.at)
  assert.deepEqual(gate.asked, [], 'a port nobody uses asks for nothing')

  const reading = await port.forkability(never)
  assert.ok(reading.kind === 'attested' && reading.value.kind === 'forkable')
  assert.deepEqual(gate.asked, ['freeze', 'copy'])
  gate.write('changed by the scan')

  const one = forked(await port.fork(never, FRESH))
  assert.deepEqual(gate.asked, ['freeze', 'copy'], 'the copy that was compared is the first to go')
  const two = forked(await port.fork(never, OWN_BOOT))
  assert.notEqual(one.forkId, two.forkId)
  for (const fork of [one, two]) {
    assert.equal(new URL(fork.origin).hostname, '127.0.0.1')
    assert.equal(await bodyAt(fork.origin), '{"shop":"as seeded"}')
    assert.equal(fork.entropy.kind, 'independent_boot')
  }
  await one.dispose()
  await assert.rejects(bodyAt(one.origin))
  assert.equal(gate.held().length, 2, 'the frozen data and the other copy')

  await copies.disposeRun('run-a')
  await assert.rejects(bodyAt(two.origin))
  assert.deepEqual(gate.held(), [])
  assert.equal(gate.asked.at(-1), 'remove:lab')
})

test('a prewarmed run keeps one copy ready', async t => {
  const { gate, copies } = await lab(t)
  const port = copies.portFor('run-a', gate.at)
  const standby = new AbortController()
  assert.deepEqual(await port.prewarm(standby.signal), { kind: 'ready' })
  const one = forked(await port.fork(never, FRESH))
  assert.equal(one.servedFrom, 'ready_standby')
  const two = forked(await port.fork(never, FRESH))
  await Promise.all([one.dispose(), two.dispose()])
  standby.abort()
  await copies.disposeRun('run-a')
  assert.deepEqual(gate.held(), [])
})

const AT_FREEZE = {
  record_unreadable: true,
  lab_not_recorded: true,
  lab_not_running: true,
  other_service: true,
  no_database_on_disk: true,
  data_in_memory: true,
  data_on_host_path: true,
  shared_with_another_container: true,
  setting_not_copied: true,
  unsafe_name: true,
  database_not_answering: true,
  data_not_all_visible: true,
  data_locked: true,
  data_unsafe_to_copy: true,
  pause_broken: true,
  malformed_request: true,
  engine_error: true,
} as const
const AT_COPY = {
  copy_differs: true,
  copy_did_not_start: true,
  too_little_memory: true,
  too_little_disk: true,
  network_not_closed: true,
  unknown_frozen: true,
  unknown_copy: true,
} as const
const EVERY_REFUSAL = { ...AT_FREEZE, ...AT_COPY } satisfies Record<LabCopyRefusalKind, true>

test('whatever the gate refuses at the start, the run goes on as one without copies and hears why', async t => {
  const heard = refusalsHeard(t)
  for (const kind of Object.keys(EVERY_REFUSAL) as LabCopyRefusalKind[]) {
    const { gate, copies } = await lab(t)
    gate.refuse(kind in AT_COPY ? 'copy' : 'freeze', kind)
    const port = copies.portFor(`run-${kind}`, gate.at)
    const reading = await port.forkability(never)
    assert.ok(reading.kind === 'attested' && reading.value.kind === 'permanently_unforkable', kind)
    assert.equal(reading.value.standingReason, 'run_has_no_lab')
    const detail = `The fake says ${kind}.`
    const refused = { kind: 'unavailable', reason: 'run_has_no_lab', detail }
    assert.deepEqual(await port.fork(never, FRESH), refused)
    assert.deepEqual(await port.prewarm(never), refused)
    assert.deepEqual([...new Set(heard.splice(0))], [detail])
    assert.equal(gate.asked.filter(asked => asked === 'freeze').length, 1, 'asked once for good')
    assert.deepEqual(gate.held(), [], 'nothing of the attempt is left')
  }
})

test('a gate that is not there leaves a run without copies', async t => {
  const heard = refusalsHeard(t)
  const { gate, copies } = await lab(t)
  await gate.stop()
  const out = await copies.portFor('run-a', gate.at).fork(never, FRESH)
  assert.ok(out.kind === 'unavailable' && out.reason === 'run_has_no_lab')
  const away = 'The part of Kovo that makes private copies of a lab does not answer.'
  assert.deepEqual([...new Set(heard)], [away])
  await copies.disposeRun('run-a')
})

test('a clock, a token and a counter of the app do not refuse a copy; another answer does', async t => {
  let count = 0
  const page =
    (greeting: string): Answer =>
    (_req, res, data) => {
      count += 1
      const token = Buffer.from(`token ${count * 7919}`).toString('base64')
      res.setHeader('x-request-id', String(count))
      res.end(`<p>${greeting} ${data}</p><i>${performance.now()}</i><input value="${token}">`)
    }
  const { gate, copies } = await lab(t, page('Hello from'))
  forked(await copies.portFor('run-a', gate.at).fork(never, FRESH))
  await copies.disposeRun('run-a')

  gate.copiesAnswer(page('Hullo from'))
  const out = await copies.portFor('run-b', gate.at).fork(never, FRESH)
  assert.ok(out.kind === 'unavailable')
  assert.equal(out.detail, 'The app of a copy answered / differently from the original.')
  assert.deepEqual(gate.held(), [], 'a copy that is refused is given back')
})

test('a copy whose app is not up yet is waited for', async t => {
  const { gate, copies } = await lab(t)
  let early = 3
  gate.copiesAnswer((req, res, data) => {
    if (early-- > 0) return void res.writeHead(503).end('starting')
    plainAnswer(req, res, data)
  })
  forked(await copies.portFor('run-a', gate.at).fork(never, FRESH))
  assert.ok(early < 0)
})

test('every copy is compared, not only the first, and what the scan changed on the lab does not count', async t => {
  const { gate, copies } = await lab(t)
  const port = copies.portFor('run-a', gate.at)
  const one = forked(await port.fork(never, FRESH))
  gate.write('changed by the scan')
  const two = forked(await port.fork(never, FRESH))
  gate.copiesAnswer((_req, res) => void res.writeHead(404).end())
  const three = await port.fork(never, FRESH)
  assert.ok(three.kind === 'unavailable')
  // The lab can be copied: that this one went wrong is no fact about it, so no proof may take the live lab instead.
  assert.equal(three.reason, 'fork_volume_clone_failed')
  const reading = await port.forkability(never)
  assert.ok(reading.kind === 'attested' && reading.value.kind === 'forkable')
  await Promise.all([one.dispose(), two.dispose()])
})

test('a gate that restarted is asked to freeze again, and the new copies are of another state', async t => {
  const { gate, copies } = await lab(t)
  const port = copies.portFor('run-a', gate.at)
  const epoch = async (): Promise<string> => {
    const reading = await port.forkability(never)
    assert.ok(reading.kind === 'attested' && reading.value.kind === 'forkable')
    return reading.value.s0Epoch
  }
  const before = await epoch()
  const lost = forked(await port.fork(never, FRESH))
  await gate.restart()
  gate.write('later')

  // The checkout that finds out is refused for the moment; the prove host asks once more by itself.
  const refused = await port.fork(never, FRESH)
  assert.ok(refused.kind === 'unavailable' && refused.reason === 'fork_volume_clone_failed')
  const fresh = forked(await port.fork(never, FRESH))
  assert.equal(await bodyAt(fresh.origin), '{"shop":"later"}')
  assert.notEqual(await epoch(), before)
  assert.equal(gate.asked.filter(kind => kind === 'freeze').length, 2)

  // A run that had copies is never told that its lab has none for good.
  await gate.restart()
  gate.refuse('freeze', 'lab_not_running', false)
  await port.fork(never, FRESH)
  const later = await port.forkability(never)
  assert.equal(later.kind, 'unsettled')
  await lost.dispose()
  await fresh.dispose()
  await copies.disposeRun('run-a')
  assert.deepEqual(gate.held(), [])
})

test('the rows of a copy the gate forgot are refused, and the lab is frozen again', async t => {
  const { gate, copies } = await lab(t)
  const port = copies.portFor('run-a', gate.at)
  const { sql } = forked(await port.fork(never, FRESH))
  assert.ok(sql.kind === 'copy_rows')
  assert.deepEqual((await sql.read(never)).databases, [])
  await gate.restart()
  await assert.rejects(sql.read(never), /unknown_copy/)
  forked(await port.fork(never, FRESH))
  assert.equal(gate.asked.filter(kind => kind === 'freeze').length, 2)
})

test('while memory is short, a checkout waits for a copy to be given back', async t => {
  const { gate, copies } = await lab(t)
  const port = copies.portFor('run-a', gate.at)
  const one = forked(await port.fork(never, FRESH))
  gate.refuse('copy', 'too_little_memory')
  const asked = gate.hold('copy')
  const waiting = port.fork(never, FRESH)
  await asked.arrived
  asked.go()
  assert.equal(await Promise.race([waiting, new Promise(r => setTimeout(r, 50, 'waits'))]), 'waits')
  await one.dispose()
  forked(await waiting)

  const { gate: other, copies: others } = await lab(t)
  const alone = others.portFor('run-b', other.at)
  await (await alone.fork(never, FRESH).then(forked)).dispose()
  other.refuse('copy', 'too_little_memory')
  const out = await alone.fork(never, FRESH)
  assert.ok(out.kind === 'unavailable', 'with no copy to wait for, it is refused')
})

test('a run that ends while a copy is made hangs up, and nothing is left', async t => {
  const { gate, copies } = await lab(t)
  const port = copies.portFor('run-a', gate.at)
  const asked = gate.hold('copy')
  const waiting = port.fork(never, FRESH)
  waiting.catch(() => undefined)
  await asked.arrived
  const ended = copies.disposeRun('run-a')
  asked.go()
  await ended
  await assert.rejects(waiting)
  assert.deepEqual(gate.held(), [])
})

test('an app of a copy that never answers is given up after the time every fork has', async t => {
  const { gate, copies } = await lab(t, plainAnswer, 200)
  gate.copiesAnswer(() => {})
  const out = await copies.portFor('run-a', gate.at).fork(never, FRESH)
  assert.ok(out.kind === 'unavailable')
  assert.equal(out.detail, 'The app of a copy did not answer in the time a copy has to start.')
  assert.deepEqual(gate.held(), [])
})

test('of two runs on one lab, the first to end takes nothing of the other', async t => {
  const { gate, copies } = await lab(t)
  const mine = forked(await copies.portFor('run-a', gate.at).fork(never, FRESH))
  const other = forked(await copies.portFor('run-b', gate.at).fork(never, FRESH))
  await copies.disposeRun('run-a')
  await assert.rejects(bodyAt(mine.origin))
  assert.equal(await bodyAt(other.origin), '{"shop":"as seeded"}')
  await copies.disposeRun('run-b')
  assert.deepEqual(gate.held(), [])
})

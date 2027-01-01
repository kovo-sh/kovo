/**
 * Private copies of an installed lab, seen from the server: the real port over the contract of the lab copy gate, whose other
 * side is a small one in this process (`helpers/fake-lab-copy-gate.ts`). The same with the real gate, a real shop and real
 * proofs: `installed-lab-copies-*docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { LabCopyRefusalKind } from '../src/domain/lab-copies.ts'
import { recordRunForkLaunches } from '../src/server/orchestration/run-fork-launch-log.ts'
import {
  InstalledLabCopies,
  LAB_COPIES_FROZEN,
  LAB_COPIES_LOST,
  LAB_COPIES_REFUSED,
} from '../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { LAB_STANDS_STILL, LAB_STOOD_STILL } from '../src/server/runtime/lab/lab-copy-standstill.ts'
import type { LabForkOutcome } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { fakeLabCopyGate, plainAnswer } from './helpers/fake-lab-copy-gate.ts'
import type { Answer, FakeGate } from './helpers/fake-lab-copy-gate.ts'
import { linesOf } from './helpers/lab-copy-lines.ts'

const never = new AbortController().signal
const FRESH = { kind: 'fresh_state' } as const
const OWN_BOOT = { kind: 'independent_boot', why: 'round_two' } as const

type T = Pick<TestContext, 'after'>

/** A lab with its gate, and the server's side of it, which goes first when the test ends. */
async function lab(t: T, answer: Answer = plainAnswer, appWaitMs = 60_000, rows?: () => Buffer) {
  const stateDir = mkdtempSync(join(tmpdir(), 'installed-copies-'))
  const copies = new InstalledLabCopies(appWaitMs, stateDir)
  t.after(() => copies.disposeAll())
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  return { copies, gate: await fakeLabCopyGate(t, answer, rows), stateDir }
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

test('what a server holds at the gate is written down for as long as it holds it', async t => {
  const { gate, copies, stateDir } = await lab(t)
  const files = () => readdirSync(join(stateDir, 'lab-copies'))
  const ledgers = () => files().filter(name => name.endsWith('.json'))
  await copies.portFor('run-a', gate.at).forkability(never)
  await copies.portFor('run-b', gate.at).forkability(never)
  assert.equal(ledgers().length, 1, 'one for the process')
  await copies.disposeRun('run-a')
  assert.equal(ledgers().length, 1)
  await copies.disposeRun('run-b')
  assert.deepEqual(files(), [])
})

test('a server that cannot write down what it holds takes no copies', async t => {
  const log = serverLog(t)
  const { gate, copies, stateDir } = await lab(t)
  writeFileSync(join(stateDir, 'lab-copies'), 'no folder')
  const out = await copies.portFor('run-a', gate.at).fork(never, FRESH)
  assert.ok(out.kind === 'unavailable')
  assert.equal(out.detail, 'Kovo could not write down that it has copies of the lab.')
  assert.match(log(), /EEXIST|ENOTDIR/)
  await copies.disposeRun('run-a')
  assert.deepEqual(gate.held(), [])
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
/** Every refusal that stands for the whole run. `data_locked` is of the moment and `out_of_memory` answers no freeze and no copy: both have tests of their own. */
const EVERY_REFUSAL = { ...AT_FREEZE, ...AT_COPY } satisfies Record<
  Exclude<LabCopyRefusalKind, 'data_locked' | 'out_of_memory'>,
  true
>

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

test('a lab whose app held a table back at the first freeze is asked again by the next proof', async t => {
  const heard = refusalsHeard(t)
  const { gate, copies } = await lab(t)
  const port = copies.portFor('run-a', gate.at)
  gate.refuse('freeze', 'data_locked')
  const detail = 'The fake says data_locked.'
  // Of the moment: no proof may take the live lab for it, as it would on a lab without copies.
  assert.deepEqual(await port.fork(never, FRESH), {
    ...{ kind: 'unavailable', reason: 'fork_volume_clone_failed', detail },
  })
  assert.deepEqual([heard, gate.held()], [[detail], []])
  forked(await port.fork(never, FRESH))
  const reading = await port.forkability(never)
  assert.ok(reading.kind === 'attested' && reading.value.kind === 'forkable')
  assert.equal(gate.asked.filter(kind => kind === 'freeze').length, 2)
})

const NO_ANSWER: Record<string, readonly [(gate: FakeGate) => void, RegExp]> = {
  'whose answer to the freeze nobody can read': [
    gate => gate.garble('freeze', 'not JSON'),
    /gave an answer Kovo cannot read/,
  ],
  'whose answer to the first copy nobody can read': [
    gate => gate.garble('copy', '{"kind":"gone"}'),
    /gave an answer Kovo cannot read/,
  ],
  'that answers the freeze with something else': [
    gate => gate.garble('freeze', '{"kind":"removed"}'),
    /^The gate answered removed, which is no answer to this\.$/,
  ],
  'that ended over the freeze and runs again': [
    gate => gate.dies('freeze', 'not_known'),
    /does not answer/,
  ],
  'that ended over the first copy and runs again': [
    gate => gate.dies('copy', 'not_known'),
    /does not answer/,
  ],
  'that ended before the freeze had its turn': [gate => gate.hangsUp(), /does not answer/],
}
for (const [what, [fault, said]] of Object.entries(NO_ANSWER))
  test(`a gate ${what} said no to nothing: the next proof asks it again`, async t => {
    serverLog(t)
    const { gate, copies } = await lab(t)
    const port = copies.portFor('run-a', gate.at)
    fault(gate)
    const out = await port.fork(never, FRESH)
    assert.ok(out.kind === 'unavailable')
    assert.equal(out.reason, 'fork_volume_clone_failed')
    assert.match(out.detail ?? '', said)
    assert.equal(await bodyAt(forked(await port.fork(never, FRESH)).origin), '{"shop":"as seeded"}')
    await copies.disposeRun('run-a')
    assert.deepEqual(gate.held(), [])
  })

test('a gate that restarts between the freeze and the first copy said no to nothing either', async t => {
  serverLog(t)
  let reads = 0
  const back = Promise.withResolvers<void>()
  const { gate, copies } = await lab(t, (...asked) => {
    // The lab is read once before the freeze, and once after it.
    if (++reads !== 2) return plainAnswer(...asked)
    void gate.stop().then(() => {
      plainAnswer(...asked)
      setTimeout(() => void gate.runsAgain().then(back.resolve, back.reject), 50)
    })
  })
  const port = copies.portFor('run-a', gate.at)
  const out = await port.fork(never, FRESH)
  await back.promise
  assert.ok(out.kind === 'unavailable')
  assert.equal(out.reason, 'fork_volume_clone_failed')
  forked(await port.fork(never, FRESH))
  await copies.disposeRun('run-a')
  assert.deepEqual(gate.held(), [])
})

/** What the server's log hears while the test runs. */
function serverLog(t: Pick<TestContext, 'mock'>): () => string {
  const { mock } = t.mock.method(console, 'warn', () => {})
  return () => mock.calls.map(({ arguments: said }) => said.map(String).join(' ')).join('\n')
}

const EMPTY_CATALOG = { columns: [], primaryKeys: [], foreignKeys: [], uniqueKeys: [] }
for (const { engine, ...cost } of [
  { engine: 'postgres', pausedMs: 137, copiedBytes: 4_096 },
  { engine: 'mysql', pausedMs: 2_911, copiedBytes: 8_192 },
] as const) {
  const database = { engine, name: 'shop', catalog: EMPTY_CATALOG, tables: [], unreadable: [] }
  const frozenLab = async (t: T) => {
    const made = await lab(t, plainAnswer, 60_000, () => linesOf([database]))
    made.gate.freezeTakes(cost)
    return made
  }

  test(`how long a ${engine} lab stood still is told once for each freeze, to its own run`, async t => {
    const log = serverLog(t)
    const { gate, copies } = await frozenLab(t)
    const heard: unknown[] = []
    const hear = (message: unknown): void => void heard.push(message)
    subscribe(LAB_COPIES_FROZEN, hear)
    t.after(() => unsubscribe(LAB_COPIES_FROZEN, hear))
    const events: unknown[][] = []
    t.after(
      recordRunForkLaunches('run-a', (kind, _text, detail) => void events.push([kind, detail])),
    )

    const { sql } = forked(await copies.portFor('run-a', gate.at).fork(never, FRESH))
    assert.ok(sql.kind === 'copy_rows')
    assert.equal((await sql.read(never)).databases[0]?.engine, engine)
    forked(await copies.portFor('run-b', gate.at).fork(never, FRESH))
    assert.deepEqual(heard, [
      { runId: 'run-a', ...cost },
      { runId: 'run-b', ...cost },
    ])
    assert.deepEqual(
      events.filter(([kind]) => kind === LAB_COPIES_FROZEN),
      [['lab.fork.copies_frozen', cost]],
    )
    assert.doesNotMatch(log(), /stood still/, 'the log is only for a server where nobody listens')
  })

  test(`with nobody listening, the log says how long a ${engine} lab stood still`, async t => {
    const log = serverLog(t)
    const { gate, copies } = await frozenLab(t)
    forked(await copies.portFor('run-a', gate.at).fork(never, FRESH))
    assert.equal(
      log(),
      `[lab] ${gate.at.lab} stood still for ${cost.pausedMs} ms while ${cost.copiedBytes} bytes of its data were copied`,
    )
  })
}

test('an answer nobody can read is no stopped gate: the copy counts as left, and is removed at the end', async t => {
  const log = serverLog(t)
  const { gate, copies } = await lab(t)
  const port = copies.portFor('run-a', gate.at)
  for (const text of ['ann@example.com, not JSON', '{"kind":"gone"}', '']) {
    const one = forked(await port.fork(never, FRESH))
    gate.garble('remove', text)
    await assert.rejects(one.dispose(), /gave an answer Kovo cannot read/)
  }
  await copies.disposeRun('run-a')
  assert.deepEqual(gate.held(), [])

  gate.garble('freeze', 'ann@example.com, not JSON')
  const out = await copies.portFor('run-b', gate.at).fork(never, FRESH)
  assert.ok(out.kind === 'unavailable')
  assert.match(out.detail ?? '', /gave an answer Kovo cannot read/)
  assert.match(log(), /no copy of kovo-lab-app-a-0123abcd: .* Cause: Error: it is not JSON/)
  assert.doesNotMatch(log(), /ann@/, 'an answer may hold rows of the lab')
})

test('a gate that is not there leaves a run without copies', async t => {
  const log = serverLog(t)
  const heard = refusalsHeard(t)
  const { gate, copies } = await lab(t)
  await gate.stop()
  const out = await copies.portFor('run-a', gate.at).fork(never, FRESH)
  assert.ok(out.kind === 'unavailable' && out.reason === 'run_has_no_lab')
  const away = 'The part of Kovo that makes private copies of a lab does not answer.'
  assert.deepEqual([...new Set(heard)], [away])
  assert.match(log(), /Cause: Error: connect ECONNREFUSED/)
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
    plainAnswer(req, res, data, null)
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

for (const at of ['freeze', 'first copy', 'later copy', 'read'] as const)
  test(`a gate that ran out of memory over a ${at} is not asked again by that run, and its report says why`, async t => {
    const heard: string[] = []
    t.after(recordRunForkLaunches('run-a', (_kind, text) => void heard.push(text)))
    const { gate, copies } = await lab(t)
    const port = copies.portFor('run-a', gate.at)
    if (at === 'later copy' || at === 'read') {
      const { sql } = forked(await port.fork(never, FRESH))
      const reading = await port.forkability(never)
      assert.ok(reading.kind === 'attested' && reading.value.kind === 'forkable')
      gate.dies(at === 'read' ? 'read' : 'copy', 'out_of_memory')
      assert.ok(sql.kind === 'copy_rows')
      if (at === 'read') await assert.rejects(sql.read(never), /The fake says out_of_memory/)
    } else gate.dies(at === 'freeze' ? 'freeze' : 'copy', 'out_of_memory')

    const detail = 'The fake says out_of_memory.'
    const before = (): number => gate.asked.filter(kind => /freeze|copy|read/.test(kind)).length
    const outs = [await port.fork(never, FRESH)]
    const worked = before()
    outs.push(await port.fork(never, FRESH), await port.fork(never, OWN_BOOT))
    // From here on it is a run without copies, also when it had some: new proofs begin on the lab itself.
    const reason = 'run_has_no_lab'
    const reading = await port.forkability(never)
    assert.ok(reading.kind === 'attested' && reading.value.kind === 'permanently_unforkable')
    assert.deepEqual(await port.prewarm(never), { kind: 'unavailable', reason, detail })
    for (const out of outs) assert.deepEqual(out, { kind: 'unavailable', reason, detail })
    assert.equal(before(), worked, 'nothing is tried again')
    assert.equal(gate.asked.filter(kind => kind === 'freeze').length, 1)
    assert.deepEqual(
      heard.filter(text => text.startsWith('Kovo could not')),
      // The second one says that the run lost the copies it had.
      Array(at === 'later copy' || at === 'read' ? 2 : 1).fill(
        'Kovo could not make a private copy of the lab: The fake says out_of_memory',
      ),
    )
    await copies.disposeRun('run-a')
    assert.deepEqual(gate.held(), [])
    // Another scan tries for itself.
    forked(await copies.portFor('run-b', gate.at).fork(never, FRESH))
  })

test('a gate that was lost for another reason is asked again by the next proof', async t => {
  serverLog(t)
  const { gate, copies } = await lab(t)
  const port = copies.portFor('run-a', gate.at)
  forked(await port.fork(never, FRESH))
  gate.dies('copy', 'not_known')
  const out = await port.fork(never, FRESH)
  assert.ok(out.kind === 'unavailable')
  assert.match(out.detail ?? '', /does not answer/)
  await port.fork(never, FRESH) // finds out that the gate forgot the lab
  forked(await port.fork(never, FRESH))
  assert.equal(gate.asked.filter(kind => kind === 'freeze').length, 2)
})

test('a gate that goes away and does not come back leaves the run without copies, in the time a copy has to start', async t => {
  serverLog(t)
  const lost: unknown[] = []
  t.after(
    recordRunForkLaunches(
      'run-a',
      (kind, text) => void (kind === LAB_COPIES_LOST && lost.push(text)),
    ),
  )
  const { gate, copies } = await lab(t, plainAnswer, 300)
  const port = copies.portFor('run-a', gate.at)
  const { sql } = forked(await port.fork(never, FRESH))
  await gate.stop()
  const detail = 'The part of Kovo that makes private copies of a lab does not answer.'
  const gone = { kind: 'unavailable', reason: 'run_has_no_lab', detail }
  assert.deepEqual(await port.fork(never, FRESH), gone)
  assert.deepEqual(await port.fork(never, OWN_BOOT), gone)
  const reading = await port.forkability(never)
  assert.ok(reading.kind === 'attested' && reading.value.kind === 'permanently_unforkable')
  assert.ok(sql.kind === 'copy_rows')
  await assert.rejects(sql.read(never), /does not answer/)
  assert.deepEqual(lost, [`Kovo could not make a private copy of the lab: ${detail.slice(0, -1)}`])
})

test('rows that end in the middle are no rows, and nothing of them is left', async t => {
  serverLog(t)
  const database = {
    engine: 'postgres',
    name: 'shop',
    catalog: EMPTY_CATALOG,
    unreadable: [],
  } as const
  const tables = [{ name: 'a', columns: ['id'], rows: [['1'], ['2']] }]
  const { gate, copies, stateDir } = await lab(t, plainAnswer, 60_000, () =>
    linesOf([{ ...database, tables }]),
  )
  const port = copies.portFor('run-a', gate.at)
  const { sql } = forked(await port.fork(never, FRESH))
  assert.ok(sql.kind === 'copy_rows')
  gate.dies('read', 'not_known')
  await assert.rejects(sql.read(never), /does not answer/)
  const names = readdirSync(stateDir)
  assert.deepEqual(names, ['lab-copies'])
  // The gate runs again and knows no copy any more: the lab is frozen again, and the next copy is read whole.
  await port.fork(never, FRESH)
  const next = forked(await port.fork(never, FRESH)).sql
  assert.ok(next.kind === 'copy_rows')
  const { databases, close } = await next.read(never)
  assert.equal(databases[0]?.tables[0]?.count, 2)
  await close()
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

/** `work`, or `still waiting` when it does not end: a test that hangs says nothing. */
const orWaiting = <R>(work: Promise<R>): Promise<R | 'still waiting'> => {
  const late = Promise.withResolvers<'still waiting'>()
  const timer = setTimeout(() => late.resolve('still waiting'), 5_000)
  return Promise.race([work, late.promise]).finally(() => clearTimeout(timer))
}

test('a copy that could not be removed is not waited for', async t => {
  const { gate, copies } = await lab(t)
  const port = copies.portFor('run-a', gate.at)
  const one = forked(await port.fork(never, FRESH))
  gate.refuse('copy', 'too_little_memory')
  gate.refuse('remove', 'engine_error')
  const asked = gate.hold('copy')
  const waiting = port.fork(never, FRESH)
  await asked.arrived
  asked.go()
  assert.equal(await Promise.race([waiting, new Promise(r => setTimeout(r, 50, 'waits'))]), 'waits')
  await assert.rejects(one.dispose(), /The fake says engine_error/)
  const out = await orWaiting(waiting)
  assert.ok(out !== 'still waiting')
  forked(out)
  await copies.disposeRun('run-a')
  assert.deepEqual(gate.held(), [], 'the end of the run removes it')
})

test('a ready copy whose app went silent is found out in the time every read of a copy has', async t => {
  const { gate, copies } = await lab(t, plainAnswer, 300)
  let reads = 0
  // It answers when it is compared, and never again.
  gate.copiesAnswer((...asked) => {
    if (reads++ === 0) plainAnswer(...asked)
  })
  const port = copies.portFor('run-a', gate.at)
  await port.forkability(never)
  gate.copiesAnswer(plainAnswer)
  const gone = orWaiting(port.fork(never, FRESH))
  await assert.rejects(gone, /died before its hand-over: The app of a copy did not answer/)
  assert.equal(await bodyAt(forked(await port.fork(never, FRESH)).origin), '{"shop":"as seeded"}')
  assert.equal(gate.asked.filter(kind => kind === 'copy').length, 2)
})

test('the time the gate works for somebody else is not the time of the app', async t => {
  const { gate, copies } = await lab(t, plainAnswer, 300)
  const port = copies.portFor('run-a', gate.at)
  forked(await port.fork(never, FRESH))
  const others = gate.hold('freeze')
  const other = copies.portFor('run-b', gate.at).fork(never, FRESH)
  await others.arrived
  const mine = port.fork(never, FRESH)
  const first = await Promise.race([mine, new Promise(r => setTimeout(r, 900, 'waits'))])
  others.go()
  assert.equal(first, 'waits')
  forked(await mine)
  forked(await other)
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

test('a run hears that the lab stands still while it does, and when that is over, whatever comes of it', async t => {
  serverLog(t)
  for (const end of ['frozen', 'out_of_memory', 'killed'] as const) {
    const heard: unknown[] = []
    const first = Promise.withResolvers<void>()
    const stop = recordRunForkLaunches(end, (kind, _text, detail) => {
      if (kind !== LAB_STANDS_STILL && kind !== LAB_STOOD_STILL) return
      heard.push([kind, detail])
      first.resolve()
    })
    t.after(stop)
    const { gate, copies } = await lab(t, plainAnswer, 300)
    const freeze = gate.hold('freeze')
    const asked = copies.portFor(end, gate.at).fork(never, FRESH)
    await freeze.arrived
    await first.promise
    assert.deepEqual(heard, [[LAB_STANDS_STILL, {}]], 'nothing is over yet')
    if (end === 'out_of_memory') gate.dies('freeze', end)
    if (end === 'killed') await gate.stop()
    freeze.go()
    const out = await asked
    const [, over] = heard as [string, { stoodMs: number | null }][]
    assert.equal(heard.length, 2)
    assert.equal(over?.[0], LAB_STOOD_STILL)
    if (end !== 'killed') {
      assert.ok(Number.isSafeInteger(over?.[1].stoodMs), JSON.stringify(heard))
      assert.equal(out.kind === 'forked', end === 'frozen')
      continue
    }
    // Nobody lets the lab go on: that is no end that Kovo knows of, and the run says what to do.
    assert.equal(over?.[1].stoodMs, null)
    assert.ok(out.kind === 'unavailable')
    assert.equal(
      out.detail,
      'The helper that makes private copies of a lab ended while it worked on this lab, and did not start again. ' +
        'The lab stands still since then: `kovo setup` lets it go on.',
    )
  }
})

test('a lab that is refused before it is paused never stood still', async t => {
  const heard: string[] = []
  t.after(recordRunForkLaunches('run-a', kind => void heard.push(kind)))
  const { gate, copies } = await lab(t)
  gate.refuse('freeze', 'too_little_memory')
  await copies.portFor('run-a', gate.at).fork(never, FRESH)
  assert.deepEqual(new Set(heard), new Set(['coverage.precondition_unmet']))
})

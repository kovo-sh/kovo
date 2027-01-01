/**
 * The report `kovo` writes into the app's folder says whether the scan had private copies of the lab, and when not, why. The
 * server reads that from the run's own events (`src/server/app/rpc/run-lab-copies.ts`), which its own code writes here; the
 * CLI puts it into words (`packages/cli/src/run-export.mjs`). A temp store and home: no Docker, no network.
 */
import assert from 'node:assert/strict'
import { channel } from 'node:diagnostics_channel'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
// @ts-expect-error untyped zero-dependency CLI module
import { labAlias, labProjectName } from '../packages/cli/src/lab-engine.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { exportRunToRepo } from '../packages/cli/src/run-export.mjs'
import { runLabCopies, runLabStandstill } from '../src/server/app/rpc/run-lab-copies.ts'
import type { RunLabCopies } from '../src/server/app/rpc/run-lab-copies.ts'
import { labCopyForkId } from '../src/server/core/ports/universe-dial.ts'
import { recordRunForkLaunches } from '../src/server/orchestration/run-fork-launch-log.ts'
import { LAB_STANDS_STILL, LAB_STOOD_STILL } from '../src/server/runtime/lab/lab-copy-standstill.ts'
import {
  LAB_COPIES_LOST,
  LAB_COPIES_REFUSED,
  LAB_COPY_GATE_ENV,
} from '../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { holdEnv } from './helpers/env-hold.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const OTHER_SERVICE = 'The lab runs something beside one app and one database that Kovo can copy.'
const NO_MEMORY = 'The computer has too little memory left for a copy.'
const PLACES = { kind: 'found', places: ['db (postgres:16)'] }

interface Scan {
  /** Copies a proof got, by number: the same number is the same copy. */
  readonly got?: readonly number[]
  readonly refused?: readonly string[]
  /** How long the lab stood still each time; null when nobody knows. */
  readonly stood?: readonly (number | null)[]
  /** Why it lost its copies. */
  readonly lost?: string
  /** Whether the server has a gate when the report is written. */
  readonly gate?: boolean
  /** What the last boot wrote down of the lab's data. */
  readonly database?: object
  /** An older server says nothing of copies. */
  readonly older?: boolean
}

async function scan(t: TestContext, how: Scan): Promise<{ copies: RunLabCopies; report: string }> {
  const {
    got = [],
    refused = [],
    stood = [],
    lost,
    gate = true,
    database = { kind: 'none' },
    older = false,
  } = how
  const root = mkdtempSync(join(tmpdir(), 'kovo-report-copies-'))
  using _env = holdEnv({
    KOVO_ALLOW_LOCAL_LAB: '1',
    [LAB_COPY_GATE_ENV]: gate ? 'http://lab-copy-gate:7070/' : undefined,
  })
  const store = openPrimedStore(join(root, 'store'))
  t.after(() => {
    store.close()
    rmSync(root, { recursive: true, force: true })
  })
  const [home, repo] = [join(root, 'home'), join(root, 'shop')]
  mkdirSync(repo)
  const origin = `http://${labAlias(labProjectName(repo), 'web')}:3000`
  const project = store.createProject({
    ...{ requestId: 'request-project-1', name: 'shop', seeds: [origin] },
    environment: 'local-lab',
  } as Parameters<typeof store.createProject>[0])
  const run = store.createRun({
    ...{ requestId: 'request-run-1', projectId: project.id, goal: 'test the shop' },
    ...{ sourceMode: 'public', capabilityTier: 2 },
  } as Parameters<typeof store.createRun>[0])
  const asset = { id: 'a1', origin, source: 'Project seed', thirdParty: false }
  store.runsRepo.updateRun(run.id, { candidates: [asset], approved: ['a1'] })
  const stop = recordRunForkLaunches(run.id, (kind, message, detail) =>
    store.event(run.id, kind, message, detail),
  )
  for (const stoodMs of stood) {
    channel(LAB_STANDS_STILL).publish({ runId: run.id })
    channel(LAB_STOOD_STILL).publish({ runId: run.id, stoodMs })
  }
  for (const reason of refused) channel(LAB_COPIES_REFUSED).publish({ runId: run.id, reason })
  if (lost !== undefined)
    for (const name of [LAB_COPIES_REFUSED, LAB_COPIES_LOST])
      channel(name).publish({ runId: run.id, reason: lost })
  stop()
  for (const at of got) {
    const copy = String(at).repeat(32) as Parameters<typeof labCopyForkId>[0]
    const detail = { outcome: 'delivered', forkId: labCopyForkId(copy) }
    store.event(run.id, 'fork_checkout.settled', 'Fork checkout settled.', detail)
  }
  store.event(run.id, 'fork_checkout.settled', 'Fork checkout settled.', { outcome: 'refused' })
  const other = { precondition: 'persona', classes: ['idor'] }
  store.event(run.id, 'coverage.precondition_unmet', 'No second account.', other)

  const record = { projectId: project.id, origin, restore: null, hostPorts: [], database }
  writeLabRecord(home, labProjectName(repo), record)
  const copies = runLabCopies(store, store.run(run.id))
  const written = await exportRunToRepo({
    live: { kind: 'given', findings: [], sourceOnly: 0 },
    ...{ home, cwd: repo, nowMs: 0, endedAt: null, reportable: [], sarifContent: '{}' },
    ...{ repo: { kind: 'flag', repo }, dashboardUrl: 'http://127.0.0.1:8000' },
    runData: {
      ...{ run: { id: run.id, projectId: project.id }, findings: [] },
      ...(older ? {} : { labCopies: copies, labStandstill: runLabStandstill(store, run.id) }),
    },
  })
  assert.equal(written.kind, 'written', JSON.stringify(written))
  return { copies, report: readFileSync(written.report, 'utf8') }
}
const linesOf = (report: string): string[] =>
  report.split('\n').filter(line => line.startsWith('Private copies: '))

test('a scan on copies says how many, and why it could not have more', async t => {
  // The lab was booted before copies were turned on: what the run did counts, not what the boot said.
  const booted = { database: { ...PLACES, copies: 'none' } }
  const used = await scan(t, { got: [1, 2, 2], ...booted })
  assert.deepEqual(used.copies, { kind: 'used', copies: 2, refusals: [] })
  assert.deepEqual(linesOf(used.report), [
    'Private copies: this scan used 2 of the lab, so what it did there did not touch the lab itself.',
  ])
  assert.doesNotMatch(used.report, /no private copy|Not tested/)

  const some = await scan(t, { got: [1], refused: [NO_MEMORY, NO_MEMORY], ...booted })
  assert.match(
    linesOf(some.report).join(),
    /used 1 of the lab,.* More could not be had at times\. /,
  )
  assert.equal(some.report.split('too little memory').length, 2)
})

const RAN_OUT =
  'The helper that makes private copies of a lab ran out of its memory (512 MB) while it worked on this lab.'

test('a scan that lost its copies says that later tests were on the lab itself, and why', async t => {
  const lost = await scan(t, { got: [1, 2, 3], refused: [NO_MEMORY], lost: RAN_OUT })
  assert.equal(lost.copies.kind, 'lost')
  assert.deepEqual(linesOf(lost.report), [
    'Private copies: this scan used 3 of the lab, and what it did there did not touch the lab itself. ' +
      `Later tests ran on the lab itself. Kovo could not make a private copy of the lab: ${RAN_OUT} ` +
      'There the scan proved a change to its data only when the app showed it. Before that, more could not be had at times. ' +
      `Kovo could not make a private copy of the lab: ${NO_MEMORY}`,
  ])
  // No test had one yet: then all of them were on the lab.
  const early = await scan(t, { lost: RAN_OUT })
  assert.equal(early.copies.kind, 'refused')
  assert.match(
    linesOf(early.report).join(),
    /this scan had none of the lab\. .*The scan worked on the lab itself/,
  )
})

test('a scan that got no copy says why in the words of the refusal', async t => {
  const { copies, report } = await scan(t, {
    refused: [OTHER_SERVICE],
    database: { ...PLACES, copies: 'scan_decides' },
  })
  assert.equal(copies.kind, 'refused')
  assert.deepEqual(linesOf(report), [
    `Private copies: this scan had none of the lab. Kovo could not make a private copy of the lab: ${OTHER_SERVICE} ` +
      'The scan worked on the lab itself, and proved a change to its data only when the app showed that change in its answers.',
  ])
})

test('a report says how long the lab stood still in all, also when no copy came of it', async t => {
  const end = async (how: Scan) =>
    / While Kovo copied .*/.exec(linesOf((await scan(t, how)).report).join())?.[0]
  const still = ' While Kovo copied its data, the app in the lab stood still'
  assert.equal(await end({ got: [1], stood: [61_200, 2_900] }), `${still}: 1 min 4 s in all.`)
  assert.equal(
    await end({ refused: [OTHER_SERVICE], stood: [400] }),
    `${still}: less than a second in all.`,
  )
  assert.equal(await end({ stood: [3_000] }), `${still}: 3 s in all.`)
  assert.equal(
    await end({ got: [1], stood: [3_000, null] }),
    `${still}; Kovo does not know for how long.`,
  )
  assert.equal(await end({ got: [1] }), undefined)
})

test('a scan that asked for none, and one of a Kovo that makes none, say so', async t => {
  const idle = await scan(t, {})
  assert.deepEqual(idle.copies, { kind: 'not_asked' })
  assert.match(linesOf(idle.report).join(), /used none of the lab, because no proof needed one\./)

  const off = await scan(t, { gate: false })
  assert.deepEqual(off.copies, { kind: 'not_offered' })
  assert.match(linesOf(off.report).join(), /none, because this Kovo makes none of this lab\./)

  // Where the last boot already says it of the lab's database, it is said once.
  const known = await scan(t, { gate: false, database: { ...PLACES, copies: 'none' } })
  assert.deepEqual(linesOf(known.report), [])
  assert.match(
    known.report,
    /## Not tested\n\nThe lab's data is in db \(postgres:16\)\. Kovo makes no private copy/,
  )
})

test('nothing is claimed for an older server that does not say', async t => {
  const { report } = await scan(t, { older: true, database: { ...PLACES, copies: 'scan_decides' } })
  assert.doesNotMatch(report, /[Pp]rivate cop/)
})

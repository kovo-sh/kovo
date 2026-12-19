import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  inspectExternalReport,
  readExternalReportIntake,
  stageExternalReport,
  stampExternalReportIntake,
} from '../src/server/discovery/external-report-intake.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

function reportPaths(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-report-intake-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const shared = join(dir, 'shared')
  mkdirSync(shared)
  return { source: join(dir, 'report.txt'), shared, staged: join(shared, 'external-report.txt') }
}

test('staging rejects an equal-length replacement against the durable SHA-256 stamp', async t => {
  const { source, shared } = reportPaths(t)
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage)
  const original = 'benign report A\n'
  const replacement = 'benign report B\n'
  writeFileSync(source, original)
  const inspected = inspectExternalReport(source)
  stampExternalReportIntake(storage, runId, inspected)
  const stamped = readExternalReportIntake(storage, runId)
  assert.ok(stamped)
  assert.equal(stamped.sha256, createHash('sha256').update(original).digest('hex'))
  assert.equal(stamped.bytes, Buffer.byteLength(replacement))

  writeFileSync(`${source}.replacement`, replacement)
  renameSync(`${source}.replacement`, source)
  assert.throws(() => stageExternalReport(stamped, shared), /SHA-256 mismatch/)
  assert.deepEqual(readdirSync(shared), [])
})

test('a legacy size-only stamp fails closed', async t => {
  const { source } = reportPaths(t)
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage)
  writeFileSync(source, 'benign report\n')
  const inspected = inspectExternalReport(source)
  stampExternalReportIntake(storage, runId, inspected)
  storage.client
    .prepare("UPDATE events SET detail = json_remove(detail, '$.sha256') WHERE run_id = ?")
    .run(runId)
  assert.throws(() => readExternalReportIntake(storage, runId), /malformed provenance stamp/)
})

test('staging rejects exact host markers even across a read boundary and suppresses marker bytes', t => {
  const { source, shared } = reportPaths(t)
  const split = ' '.repeat(64 * 1024 - 4)
  for (const prefix of ['kovo_tc_', 'kovo_rb_']) {
    const canary = `${prefix}0123456789abcdef`
    for (const padding of ['', split]) {
      writeFileSync(source, `${padding}${canary}\n`)
      const intake = inspectExternalReport(source)
      assert.throws(
        () => stageExternalReport(intake, shared),
        (err: unknown) => {
          assert.ok(err instanceof Error)
          assert.match(err.message, /host canary marker found/)
          assert.ok(!err.message.includes(canary))
          return true
        },
      )
      assert.deepEqual(readdirSync(shared), [])
    }
  }
})

test('clean binary reports stage verbatim and a rejected retry preserves the verified copy', t => {
  const { source, shared, staged } = reportPaths(t)
  const report = Buffer.concat([
    Buffer.alloc(64 * 1024, 0xff),
    Buffer.from('benign kovo_tc_short and kovo_shared references\n'),
  ])
  writeFileSync(source, report)
  const intake = inspectExternalReport(source)
  stageExternalReport(intake, shared)
  assert.deepEqual(readFileSync(staged), report)

  writeFileSync(source, 'shorter report\n')
  assert.throws(() => stageExternalReport(intake, shared), /source changed since intake/)
  assert.deepEqual(readdirSync(shared), [intake.sharedDoc])
  assert.deepEqual(readFileSync(staged), report)
})

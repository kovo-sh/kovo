/**
 * `<5s` real-process pin: concurrent `--record-finding` / `--mark-audited` CLIs on one fingerprint ledger never drop
 * each other's change (`updateLedger` in scripts/lib/fingerprint-ledger.mjs), for both gates that write through it. A
 * crashed holder's lock is reclaimed and a corrupt ledger is never overwritten.
 */
import assert from 'node:assert/strict'
import { execFile, execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import { deadPid } from './helpers/lock-reclaim-race.ts'

const run = promisify(execFile)
const ROOT = resolve(import.meta.dirname, '..')
const GATES = ['scripts/bug-hunt-gate.mjs', 'scripts/shift-left-gate.mts']
const HEAD = execFileSync('git', ['-C', ROOT, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim()

const finding = (id: string) => JSON.stringify({ id, severity: 'P1', summary: id })
const read = (ledger: string) => JSON.parse(readFileSync(ledger, 'utf8'))

function tempLedger(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'fingerprint-ledger-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'ledger.json')
}

for (const gate of GATES) {
  const cli = (ledger: string, ...args: string[]) => [
    join(ROOT, gate),
    ...['--json', '--repo', ROOT, '--ledger', ledger],
    ...args,
  ]

  test(`${gate}: concurrent finding writers and mark-audited all land`, async t => {
    const ledger = tempLedger(t)
    // A realistic backlog: the load -> rename window is a few ms, so unlocked writers overlap.
    const seeded = Array.from({ length: 4000 }, (_, i) => `seed-${i}`)
    const findings = Object.fromEntries(
      seeded.map(id => [id, { id, status: 'open', summary: 'x'.repeat(300), history: [] }]),
    )
    writeFileSync(
      ledger,
      JSON.stringify({ lastAuditedSha: null, rotationCursor: 0, runs: [], findings }),
    )
    const ids = Array.from({ length: 7 }, (_, i) => `new-${i}`)
    const writers = [...ids.map(id => ['--record-finding', finding(id)]), ['--mark-audited', HEAD]]
    const results = await Promise.all(writers.map(w => run(process.execPath, cli(ledger, ...w))))
    assert.deepEqual(
      results.map(r => JSON.parse(r.stdout).action),
      [...ids.map(() => 'RECORDED_FINDING'), 'MARKED_AUDITED'],
    )
    const after = read(ledger)
    assert.deepEqual(
      ids.filter(id => !(id in after.findings)),
      [],
      'acknowledged findings missing from the ledger',
    )
    assert.equal(after.lastAuditedSha, HEAD, 'the acknowledged audit mark was rolled back')
    assert.equal(after.runs.length, 1)
    assert.equal(Object.keys(after.findings).length, seeded.length + ids.length)
    assert.equal(existsSync(`${ledger}.lock`), false)
  })

  test(`${gate}: a crashed holder's lock is reclaimed`, t => {
    const ledger = tempLedger(t)
    writeFileSync(`${ledger}.lock`, `${deadPid()}:deadbeef0000`)
    const r = spawnSync(process.execPath, cli(ledger, '--record-finding', finding('a')), {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(Object.keys(read(ledger).findings), ['a'])
    assert.equal(existsSync(`${ledger}.lock`), false)
  })

  test(`${gate}: a corrupt ledger fails with exit 2, untouched, and releases the lock`, t => {
    const ledger = tempLedger(t)
    writeFileSync(ledger, '{torn')
    for (const args of [
      ['--record-finding', finding('a')],
      ['--mark-audited', HEAD],
    ]) {
      const r = spawnSync(process.execPath, cli(ledger, ...args), { encoding: 'utf8' })
      assert.equal(r.status, 2, r.stderr)
      assert.match(r.stderr, /corrupt ledger/)
    }
    assert.equal(readFileSync(ledger, 'utf8'), '{torn')
    assert.equal(existsSync(`${ledger}.lock`), false)
  })
}

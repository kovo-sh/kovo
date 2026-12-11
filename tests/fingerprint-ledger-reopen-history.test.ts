/**
 * Shared `recordFinding` (scripts/lib/fingerprint-ledger.mjs) keeps per-finding `history`, so a P0/P1 that is
 * reopened through `bug-hunt-gate.mjs --record-finding` re-enters the class-flush window even when its
 * `firstSeenAt` is long past. Real-process: spawns the gate CLI against a temp ledger.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SCRIPTS = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'scripts')
const BUG_HUNT = join(SCRIPTS, 'bug-hunt-gate.mjs')
type Fn = (...args: any[]) => any
const lib = (await import(pathToFileURL(join(SCRIPTS, 'lib', 'fingerprint-ledger.mjs')).href)) as {
  detectClassFlushAlerts: Fn
  loadLedger: Fn
}

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function record(ledger: string, finding: object) {
  const r = spawnSync(
    process.execPath,
    [BUG_HUNT, '--json', '--ledger', ledger, '--record-finding', JSON.stringify(finding)],
    { encoding: 'utf8' },
  )
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout)
}

describe('shared recordFinding reopen history', () => {
  it('appends open -> fixed -> open transitions and re-flushes a stale reopened P1', () => {
    const dir = mkdtempSync(join(tmpdir(), 'fp-ledger-history-'))
    dirs.push(dir)
    const ledger = join(dir, 'ledger.json')
    const old = new Date(Date.now() - 72 * 3_600_000).toISOString()
    // A P1 first seen 72h ago (outside the 24h window) and fixed, with no recorded history yet.
    const stale = { id: 'BH-1', severity: 'P1', class: 'race', file: 'src/a.ts', status: 'fixed' }
    const findings = { 'BH-1': { ...stale, firstSeenAt: old, updatedAt: old } }
    writeFileSync(ledger, JSON.stringify({ lastAuditedSha: null, runs: [], findings }))
    const fresh = { id: 'BH-2', severity: 'P1', class: 'race', file: 'src/b.ts' }
    record(ledger, fresh)
    const nowMs = Date.now() + 1000
    assert.deepEqual(lib.detectClassFlushAlerts(lib.loadLedger(ledger), { nowMs }), [])

    const reopened = record(ledger, { id: 'BH-1', status: 'open' })
    assert.equal(reopened.transitioned, true)
    assert.equal(reopened.finding.firstSeenAt, old)
    const alerts = lib.detectClassFlushAlerts(lib.loadLedger(ledger), { nowMs })
    assert.deepEqual(
      alerts.map((a: { class: string; fingerprints: string[] }) => [a.class, a.fingerprints]),
      [['race', ['BH-1', 'BH-2']]],
    )

    record(ledger, { id: 'BH-2', status: 'fixed' })
    const again = record(ledger, { id: 'BH-2', status: 'open' })
    assert.deepEqual(
      again.finding.history.map((h: { status: string }) => h.status),
      ['open', 'fixed', 'open'],
    )
    const saved = JSON.parse(readFileSync(ledger, 'utf8'))
    assert.equal(saved.findings['BH-2'].history.length, 3)
    assert.equal(saved.findings['BH-2'].severity, 'P1', 'unspecified fields are preserved')
  })
})

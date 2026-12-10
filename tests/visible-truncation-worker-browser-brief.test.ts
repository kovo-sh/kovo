/**
 * Visible truncation (never silent): worker `execTool` stream capture + runner notices, browser visit-report list
 * windows, and the capability-ledger notebook (byte budget decides, no fixed item limits). Hermetic, <5s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { visitListTruncation } from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'
import { sanitizeWorkflowNotebook } from '../src/server/storage/capability-ledger-brief.ts'
import { boundedStreamText, execTool } from '../worker/bridge.ts'

const writer = (stdoutBytes: number, stderrBytes: number) => [
  '-e',
  `process.stdout.write('o'.repeat(${stdoutBytes})); process.stderr.write('e'.repeat(${stderrBytes}))`,
]

test('execTool reports { truncated, totalBytes, outputPath } and spills the full capture', async t => {
  const spillDir = mkdtempSync(join(tmpdir(), 'kovo-exec-spill-'))
  t.after(() => rmSync(spillDir, { recursive: true, force: true }))
  const res = await execTool(process.execPath, writer(5000, 10), {
    timeoutMs: 10_000,
    maxBytes: 1024,
    spill: { dir: spillDir, secretNeedles: [] },
  })
  assert.equal(res.exitCode, 0)
  assert.equal(res.stdout.length, 1024, 'inline head stays within the budget')
  assert.equal(res.stdoutCapture.truncated, true)
  assert.equal(res.stdoutCapture.totalBytes, 5000)
  assert.ok(res.stdoutCapture.outputPath?.startsWith(spillDir))
  assert.equal(readFileSync(res.stdoutCapture.outputPath!, 'utf8'), 'o'.repeat(5000))
  assert.deepEqual(res.stderrCapture, { truncated: false, totalBytes: 10 })
  assert.equal(res.stderr, 'e'.repeat(10))
})

test('execTool without a spill dir still flags truncation (no outputPath)', async () => {
  const res = await execTool(process.execPath, writer(10, 3000), {
    timeoutMs: 10_000,
    maxBytes: 1024,
  })
  assert.deepEqual(res.stderrCapture, { truncated: true, totalBytes: 3000 })
  assert.equal(res.stderr.length, 1024)
  assert.deepEqual(res.stdoutCapture, { truncated: false, totalBytes: 10 })
})

test('boundedStreamText appends a shown/total notice within the cap', () => {
  const capture = {
    truncated: true,
    totalBytes: 9000,
    outputPath: '/tmp/kovo-scratch/outputs/tool-x-stdout.txt',
  }
  const text = boundedStreamText('stdout', 'x'.repeat(2048), capture, 1024, [])
  assert.ok(text.length <= 1024)
  assert.match(
    text,
    /\[kovo: stdout truncated — showing \d+ of 9000 bytes; full masked output: \/tmp\/kovo-scratch\/outputs\/tool-x-stdout\.txt\]\n$/,
  )
  assert.equal(
    boundedStreamText('stderr', 'ok', { truncated: false, totalBytes: 2 }, 1024, []),
    'ok',
  )
  assert.match(
    boundedStreamText('stderr', 'y'.repeat(50), { truncated: true, totalBytes: 80 }, 1024, []),
    /showing 50 of 80 bytes; no spill file/,
  )
})

test('visitListTruncation reports only lists that dropped (or may have dropped) items', () => {
  const full = { shown: 3, total: 3, totalIsLowerBound: false }
  assert.deepEqual(
    visitListTruncation({
      links: full,
      forms: full,
      xhrRequests: full,
      allRequests: full,
      blockedOrigins: full,
    }),
    {},
  )
  const out = visitListTruncation({
    links: { shown: 120, total: 300, totalIsLowerBound: false },
    forms: full,
    xhrRequests: full,
    allRequests: { shown: 150, total: 150, totalIsLowerBound: true },
    blockedOrigins: full,
  })
  assert.deepEqual(out, {
    listTruncation: {
      links: { shown: 120, total: 300, totalIsLowerBound: false },
      allRequests: { shown: 150, total: 150, totalIsLowerBound: true },
    },
  })
})

test('sanitizeWorkflowNotebook keeps every distinct item (byte budget trims later, not fixed item limits)', () => {
  const routes = Array.from({ length: 25 }, (_, i) => `/route/${String.fromCharCode(97 + i)}`)
  const hyps = Array.from({ length: 9 }, (_, i) => `hypothesis ${String.fromCharCode(97 + i)}`)
  const nb = sanitizeWorkflowNotebook({
    discoveredRoutes: [...routes, routes[0]!],
    verifiedHypotheses: hyps,
  })
  assert.equal(nb?.discoveredRoutes?.length, 25)
  assert.equal(nb?.verifiedHypotheses?.length, 9)
})

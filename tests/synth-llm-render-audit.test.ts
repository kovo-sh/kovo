/**
 * Arbitrary-caps render-exemption audit (`scripts/check-no-arbitrary-caps.ts`), split out of the realistic-KV sim:
 * `runRenderAudit()` (in-process, one repo scan) inventories known blind spots while the default ratchet stays green;
 * one real-process `--strict-render` run over a tiny fixture root pins the CLI exit-code wiring; the source scanner
 * pins its lane / physical exemptions.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  DEFAULT_BASELINE_REL,
  EMPTY_BASELINE,
  loadBaseline,
  runRenderAudit,
  scanArbitraryCapsSource,
  scanRenderBlindSpotsSource,
} from '../scripts/check-no-arbitrary-caps.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// Fixture roots never contain the gate's base commit: an inherited KOVO_GATE_BASE_REF must not leak into the child.
const { KOVO_GATE_BASE_REF: _inheritedGateBase, ...CLI_ENV } = process.env
const capsCheck = (root: string, ...args: string[]) =>
  spawnSync(
    process.execPath,
    [join(REPO_ROOT, 'scripts/check-no-arbitrary-caps.ts'), '--root', root, ...args],
    { encoding: 'utf8', env: CLI_ENV, maxBuffer: 64 * 1024 * 1024 },
  )

test('arbitrary-caps render audit inventories blind spots while the default ratchet stays green', t => {
  const baseline = loadBaseline(join(REPO_ROOT, DEFAULT_BASELINE_REL))
  // One in-process scan: `ratchetOk` is the default ratchet verdict, `ok` the non-strict audit exit verdict.
  const report = runRenderAudit(REPO_ROOT, baseline ?? EMPTY_BASELINE, false)
  assert.equal(report.ratchetOk, true, 'default ratchet stays green')
  assert.equal(report.ok, true, 'diagnostic mode never fails the default gate')
  assert.ok(report.hits.length > 0, 'strict mode fails until C22-W1 cleans the render caps')
  const at = (file: string, rule: string): number[] =>
    report.hits.filter(h => h.file.endsWith(file) && h.rule === rule).map(h => h.line)
  // C22-W1 retired the fixed-window WorkingSetMemo render caps: the ContextCompactor is token-metered.
  assert.deepEqual(
    at('engine/swarm-worker.ts', 'RENDER-NOT-LANE'),
    [],
    'swarm-worker working-set render caps',
  )
  // C21 W1-B retired the literal REPL-pool clamp and the per-section architecture-map micro-caps.
  assert.equal(
    at('engine/live-adapters.ts', 'INLINE-MIN-CLAMP').length,
    0,
    'live-adapters capacity clamp',
  )
  assert.equal(at('engine/app-knowledge-index.ts', 'EVASIVE-CAP-CONST').length, 0)
  // Real-process CLI wiring over a tiny fixture root: a render blind spot fails `--strict-render` with exit 1.
  const root = mkdtempSync(join(tmpdir(), 'kovo-render-audit-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of [
    ['src/server/engine/x.ts', 'export const ITEMS_PER_PAGE = 8\n'],
    [DEFAULT_BASELINE_REL, JSON.stringify(EMPTY_BASELINE)],
  ] as const) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  assert.equal(
    capsCheck(root, '--strict-render').status,
    1,
    'strict mode fails until C22-W1 cleans the render caps',
  )
})

test('render audit scanner: lane / physical annotations exempt, prefix-evading names and literal clamps hit', () => {
  const src = [
    'const DEFAULT_A = 3 // kovo-cap: render:some-reason',
    'const DEFAULT_B = 3 // kovo-cap: render:lane=prompt.map',
    'const ITEMS_PER_PAGE = 8',
    'const ROWS_MAX = 9 // kovo-cap: physical:rows_guard',
    'const LIST_MAX_ITEMS = 5',
    'const BYTES_PER_ROW_BYTES = 5',
    'const ratio = Math.min(1, x)',
    'const cap = Math.min(4, y)',
    'const laned = Math.min(4, y) // kovo-cap: render:lane=engine.capacity',
  ].join('\n')
  const serverRel = 'engine/x.ts'
  const hits = scanRenderBlindSpotsSource(src, serverRel).map(h => `${h.line}:${h.rule}`)
  assert.deepEqual(hits, ['1:RENDER-NOT-LANE', '3:EVASIVE-CAP-CONST', '8:INLINE-MIN-CLAMP'])
  assert.deepEqual(
    scanArbitraryCapsSource(src, { serverRel }).hits.map(h => `${h.line}:${h.rule}`),
    ['5:ALIASED-CAP-CONST'],
  )
  assert.deepEqual(
    scanRenderBlindSpotsSource('const cap = Math.min(4, y)', 'orchestration/x.ts'),
    [],
    'inline clamps are scoped to engine/',
  )
})

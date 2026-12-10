/**
 * Cut C0 — unit tests for the structural kernel ratchet guards (`scripts/check-kernel-guards.ts`).
 * Every case runs against a synthetic temp repo (manifest + sources + baseline); the real kernel is never touched.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  MAX_LINE_LENGTH,
  buildKernelGuardsBaseline,
  loosenedRatchets,
  measureKernel,
  measureKernelSource,
  runKernelGuards,
  type KernelGuardsBaseline,
} from '../scripts/check-kernel-guards.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

const SMALL_SRC = [
  'export function statusIsOk(s: number): boolean {',
  '  return s >= 200 && s < 300',
  '}',
  '',
].join('\n')

const FILLER_LINE = `// ${'y'.repeat(96)}\n`

const LEGACY_SRC = [
  `export const legacyTable = '${'x'.repeat(200)}'`,
  'export const denied = (s: number) => s === 401 || s === 403',
  FILLER_LINE.repeat(500),
  '',
].join('\n')

interface Fixture {
  root: string
  write: (rel: string, text: string) => void
  setManifest: (files: string[]) => void
  baseline: () => KernelGuardsBaseline
}

function makeFixture(t: TestContext, files: Record<string, string>): Fixture {
  const root = mkdtempSync(join(tmpdir(), 'kovo-mk-c0-guards-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const write = (rel: string, text: string): void => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  const setManifest = (list: string[]): void => write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: list }))
  for (const [rel, text] of Object.entries(files)) write(rel, text)
  setManifest(Object.keys(files))
  const baseline = (): KernelGuardsBaseline => {
    const m = measureKernel(root, Object.keys(files).sort())
    return buildKernelGuardsBaseline(m.files, m.totals)
  }
  return { root, write, setManifest, baseline }
}

const BASE_FILES = { 'src/server/verify/a.ts': SMALL_SRC, 'src/server/verify/legacy.ts': LEGACY_SRC }

test('measureKernelSource: counts long lines and max length only (no byte or status-regex metrics)', () => {
  const m = measureKernelSource(LEGACY_SRC)
  assert.deepEqual(Object.keys(m).sort(), ['longLines', 'maxLineLength'])
  assert.equal(m.longLines, 1)
  assert.ok(m.maxLineLength > MAX_LINE_LENGTH)
  assert.deepEqual(measureKernelSource('a\r\nbb\r\n'), { longLines: 0, maxLineLength: 2 })
})

test('runKernelGuards: PASSES on an unchanged tree against its own baseline; baseline keeps only debt files', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const baseline = fx.baseline()
  assert.deepEqual(Object.keys(baseline.files), ['src/server/verify/legacy.ts'], 'zero-debt files are pruned')
  const res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, true, res.violations.join('\n'))
  assert.equal(res.summary, 'check-kernel-guards: PASS (manifestFiles=2, over160CharLines=1)')
})

test('runKernelGuards: byte growth, is2xx helpers and 401/403 sets no longer fail (retired ratchets)', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const baseline = fx.baseline()
  fx.write('src/server/verify/legacy.ts', `${LEGACY_SRC}${FILLER_LINE.repeat(500)}`)
  fx.write('src/server/verify/a.ts', `${SMALL_SRC}const is2xx = (s: number) => s >= 200 && s < 300\nexport const r = [401, 403]\n`)
  const res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, true, res.violations.join('\n'))
})

test('runKernelGuards: FAILS when a new >160-char code-golf line lands in a clean manifest file', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const baseline = fx.baseline()
  fx.write('src/server/verify/a.ts', `${SMALL_SRC}export const shortHelper = 1\n`)
  fx.write('src/server/verify/legacy.ts', LEGACY_SRC.replace(FILLER_LINE, ''))
  assert.equal(runKernelGuards({ repoRoot: fx.root, baseline }).ok, true, 'short edits offset by kernel shrinkage stay green')
  fx.write('src/server/verify/a.ts', `${SMALL_SRC}export const golf = [${Array.from({ length: 40 }, (_, i) => i).join(', ')}]\n`)
  const res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, false)
  assert.ok(res.violations.some(v => v.includes('a.ts') && v.includes('file without baselined debt has 1 line(s)')), res.violations.join('\n'))
})

test('runKernelGuards: FAILS when a legacy long line grows longer even if the count is unchanged', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const baseline = fx.baseline()
  fx.write('src/server/verify/legacy.ts', LEGACY_SRC.replace('x'.repeat(200), 'x'.repeat(260)).replace(FILLER_LINE, ''))
  const res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, false)
  assert.ok(res.violations.some(v => v.includes('max line length grew')), res.violations.join('\n'))
})

test('runKernelGuards: new manifest files must meet the targets outright; missing manifest files fail closed', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const baseline = fx.baseline()
  fx.write('src/server/verify/new-oracle.ts', `export const wide = '${'z'.repeat(MAX_LINE_LENGTH)}'\n`)
  fx.setManifest([...Object.keys(BASE_FILES), 'src/server/verify/new-oracle.ts'])
  let res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, false)
  assert.ok(res.violations.some(v => v.includes('new-oracle.ts: file without baselined debt has 1 line(s)')), res.violations.join('\n'))

  fx.setManifest([...Object.keys(BASE_FILES), 'src/server/verify/ghost.ts'])
  res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, false)
  assert.ok(res.violations.some(v => v.includes('ghost.ts: listed in kernel manifest but missing on disk')))
})

test('runKernelGuards: PASSES (and reports tightenable ratchets) when long-line debt shrinks', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const baseline = fx.baseline()
  fx.write('src/server/verify/legacy.ts', LEGACY_SRC.replace(`export const legacyTable = '${'x'.repeat(200)}'`, "export const legacyTable = 'x'"))
  const res = runKernelGuards({ repoRoot: fx.root, baseline })
  assert.equal(res.ok, true, res.violations.join('\n'))
  assert.equal(res.totals.over160CharLines, 0)
  assert.deepEqual(res.tightenable, ['src/server/verify/legacy.ts'])
})

test('loosenedRatchets: tighten-only baseline rewrite detects any loosening', (t) => {
  const fx = makeFixture(t, BASE_FILES)
  const current = fx.baseline()
  assert.deepEqual(loosenedRatchets(current, current), [])
  const looser: KernelGuardsBaseline = structuredClone(current)
  looser.totals.over160CharLines += 2
  looser.files['src/server/verify/legacy.ts']!.longLines += 1
  looser.files['src/server/verify/a.ts'] = { longLines: 1, maxLineLength: 170 }
  const out = loosenedRatchets(current, looser)
  assert.ok(out.some(l => l.startsWith('totals.over160CharLines')))
  assert.ok(out.some(l => l.includes('legacy.ts.longLines')))
  assert.ok(out.some(l => l.includes('a.ts.longLines 0 -> 1')), 'a pruned zero-debt file regaining debt is a loosening')
})

test('real kernel manifest: committed baseline PASSES and PASSES with only >160-char debt files baselined', () => {
  const res = runKernelGuards()
  assert.equal(res.ok, true, res.violations.join('\n'))
  assert.ok(res.totals.manifestFiles > 0)
  assert.match(res.summary, /^check-kernel-guards: PASS /)
  const committed = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-guards-baseline.json'), 'utf8')) as KernelGuardsBaseline
  assert.equal(committed.version, 2)
  for (const [rel, m] of Object.entries(committed.files)) assert.ok(m.longLines > 0, `${rel} is zero-debt and must be pruned`)
})

test('real process: both kernel gate CLIs PASS against the committed baselines exactly as worker-gate.sh invokes them', () => {
  const guards = spawnSync(process.execPath, ['scripts/check-kernel-guards.ts', '--json'], { cwd: REPO_ROOT, encoding: 'utf8' })
  assert.equal(guards.status, 0, guards.stderr)
  const parsed = JSON.parse(guards.stdout) as { ok: boolean; totals: Record<string, number> }
  assert.equal(parsed.ok, true)
  assert.deepEqual(Object.keys(parsed.totals).sort(), ['manifestFiles', 'over160CharLines'])
  const status = spawnSync(
    process.execPath,
    ['scripts/check-status-literals.ts', '--baseline', 'scripts/status-literals-baseline.json', '--json'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  )
  assert.equal(status.status, 0, status.stderr)
  const report = JSON.parse(status.stdout) as { ok: boolean; mode: string; growth: unknown[] }
  assert.equal(report.mode, 'ratchet')
  assert.deepEqual(report.growth, [])
})

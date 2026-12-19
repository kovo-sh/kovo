/**
 * Zero-contention registry ratchet (`scripts/check-zero-contention-registries.ts`): the real checkout passes in
 * under 2s, a fixture growing `TENANCY_PINS` or the prove-host settlement arm table by one entry fails closed naming the
 * file and ceiling, an uncountable spread shape fails closed, worker-gate registers the check in-process, and an inline
 * corpus `tenancyPin` resolves through the parity-pin loader without a `TENANCY_PINS` entry.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  parseStaticCheckSpecs,
  specId,
  supportsInProcess,
} from '../scripts/lib/static-check-specs.mts'
import { hasTenancyPin, resolveTenancyPin, type TenancyPin } from './helpers/parity-tenancy-pin.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-zero-contention-registries.ts')
const PINS_FILE = 'tests/kernel-parity-pin.test.ts'
const SETTLEMENT_FILE = 'src/server/verify/coding-prove/prove-host-settlement.ts'
const LEGACY_FREEZE_FILE = 'scripts/legacy-oracle-freeze.json'
/** NO-SCRIPT-BLOAT shrink-only allowlists (array-literal registries). */
const ALLOWLIST_FILES = [
  'scripts/static-invariants/no-script-bloat.mts',
  'scripts/lib/static-check-spawn-meter.mts',
]
const PINS_DECL = 'const TENANCY_PINS: Readonly<Record<string, TenancyPin>> = {\n'
const SETTLEMENT_TABLE = '  const settlementArms: ArmedSettlementTable<Settled> = {\n'

interface RunResult {
  status: number | null
  stdout: string
  stderr: string
  elapsedMs: number
}
interface JsonReport {
  id: string
  file: string
  status: string
  count?: number
  ceiling: number
}

function runCheck(args: readonly string[]): RunResult {
  const t0 = performance.now()
  // Fixture roots are not git checkouts: the legacy-freeze manifest diff must not inherit the gate base ref.
  const env = { ...process.env }
  delete env.KOVO_GATE_BASE_REF
  const res = spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 30_000,
    env,
  })
  return {
    status: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
    elapsedMs: performance.now() - t0,
  }
}

/** Fixture root holding copies of both registry files; `mutate` splices `insert` right after the unique `at` text. */
function fixtureRoot(
  t: TestContext,
  mutate?: { file: string; at: string; insert: string },
): string {
  const root = mkdtempSync(join(tmpdir(), 'zero-contention-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const rel of [PINS_FILE, SETTLEMENT_FILE, LEGACY_FREEZE_FILE, ...ALLOWLIST_FILES]) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    copyFileSync(join(REPO_ROOT, rel), join(root, rel))
  }
  if (mutate) {
    const path = join(root, mutate.file)
    const text = readFileSync(path, 'utf8')
    const at = text.split(mutate.at)
    assert.equal(at.length, 2, `fixture anchor must occur exactly once in ${mutate.file}`)
    writeFileSync(path, at.join(`${mutate.at}${mutate.insert}`))
  }
  return root
}

function realCeilings(): Map<string, JsonReport> {
  const res = runCheck(['--json'])
  assert.equal(res.status, 0, res.stderr)
  const parsed = JSON.parse(res.stdout) as { ok: boolean; reports: JsonReport[] }
  return new Map(parsed.reports.map(r => [r.file, r]))
}

test('the real checkout passes every registry ceiling in under 2s', () => {
  const res = runCheck([])
  assert.equal(res.status, 0, res.stderr)
  assert.ok(res.stdout.includes('zero-contention-registries PASS'), res.stdout)
  checkPerfBudget({
    file: import.meta.filename,
    name: 'the-real-checkout-passes-every-registry',
    ms: res.elapsedMs,
    budgetMs: 2000,
  })
  for (const r of realCeilings().values())
    assert.equal(r.status, 'ok', `${r.id}: ${JSON.stringify(r)}`)
})

test('an unmodified fixture copy passes at the exact ceiling', t => {
  const res = runCheck(['--root', fixtureRoot(t)])
  assert.equal(res.status, 0, res.stderr)
})

test('growing TENANCY_PINS by one hand-registered key fails closed naming the file and ceiling', t => {
  const { ceiling } = realCeilings().get(PINS_FILE)!
  const root = fixtureRoot(t, {
    file: PINS_FILE,
    at: PINS_DECL,
    insert: "  'new-hand-registered-case-fp': { mode: 'read' },\n",
  })
  const res = runCheck(['--root', root])
  assert.equal(res.status, 1, res.stdout)
  assert.ok(res.stderr.includes(PINS_FILE), res.stderr)
  assert.ok(
    res.stderr.includes(`${ceiling + 1} entries, over the shrink-only ceiling of ${ceiling}`),
    res.stderr,
  )
  assert.ok(res.stderr.includes('embed a typed `tenancyPin` block'), res.stderr)
})

test('adding a settlement arm fails closed naming the file and ceiling', t => {
  const { ceiling } = realCeilings().get(SETTLEMENT_FILE)!
  const root = fixtureRoot(t, {
    file: SETTLEMENT_FILE,
    at: SETTLEMENT_TABLE,
    insert: '    new_oracle_family: terminal,\n',
  })
  const res = runCheck(['--root', root])
  assert.equal(res.status, 1, res.stdout)
  assert.ok(res.stderr.includes(SETTLEMENT_FILE), res.stderr)
  assert.ok(res.stderr.includes(`over the shrink-only ceiling of ${ceiling}`), res.stderr)
  assert.ok(res.stderr.includes('per-oracle handler module'), res.stderr)
})

test('an uncountable TENANCY_PINS spread fails closed instead of under-counting', t => {
  const root = fixtureRoot(t, {
    file: PINS_FILE,
    at: PINS_DECL,
    insert: '  ...EXTRA_TENANCY_PINS,\n',
  })
  const res = runCheck(['--root', root])
  assert.equal(res.status, 1, res.stdout)
  assert.ok(res.stderr.includes('spread entry is not'), res.stderr)
})

test('a missing registry file fails closed', t => {
  const root = mkdtempSync(join(tmpdir(), 'zero-contention-empty-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const res = runCheck(['--root', root])
  assert.equal(res.status, 1, res.stdout)
  assert.ok(res.stderr.includes(`cannot read ${PINS_FILE}`), res.stderr)
})

test('worker-gate registers the zero-contention ratchet as an in-process static check', () => {
  const res = spawnSync(
    'bash',
    [join(REPO_ROOT, 'scripts/worker-gate.sh'), '--print-static-checks'],
    { cwd: REPO_ROOT, encoding: 'utf8', timeout: 30_000 },
  )
  assert.equal(res.status, 0, res.stderr)
  const spec = parseStaticCheckSpecs(res.stdout).find(
    s => specId(s) === 'check-zero-contention-registries',
  )
  assert.ok(spec, 'check-zero-contention-registries must be registered in worker-gate.sh')
  assert.ok(supportsInProcess(readFileSync(join(REPO_ROOT, spec.script), 'utf8')))
})

const LEGACY: Readonly<Record<string, TenancyPin>> = {
  'legacy-registered-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
}

test('an inline corpus tenancyPin resolves through the parity-pin loader without a TENANCY_PINS entry', () => {
  const inline = {
    id: 'inline-self-describing-fp',
    tenancyPin: {
      mode: 'write',
      anchor: 'before',
      after: 'after',
      anon: ['denied'],
      seq: { before: 1, prb: 2 },
      hostOrder: { prb: [1, 2] },
    },
  }
  assert.equal(hasTenancyPin(inline, LEGACY), true)
  assert.deepEqual(resolveTenancyPin(inline, LEGACY), inline.tenancyPin)
  assert.equal(
    resolveTenancyPin({ id: 'legacy-registered-fp' }, LEGACY),
    LEGACY['legacy-registered-fp'],
  )
  assert.equal(hasTenancyPin({ id: 'unpinned-fp' }, LEGACY), false)
})

test('the parity-pin loader rejects double registration and malformed inline pins', () => {
  assert.throws(
    () => resolveTenancyPin({ id: 'legacy-registered-fp', tenancyPin: { mode: 'read' } }, LEGACY),
    /pinned both inline/,
  )
  assert.throws(
    () => resolveTenancyPin({ id: 'x', tenancyPin: { mode: 'exfiltrate' } }, LEGACY),
    /tenancyPin\.mode must be mode/,
  )
  assert.throws(
    () => resolveTenancyPin({ id: 'x', tenancyPin: { anchor: 'a' } }, LEGACY),
    /tenancyPin\.mode is required/,
  )
  assert.throws(
    () => resolveTenancyPin({ id: 'x', tenancyPin: { mode: 'read', anchr: 'a' } }, LEGACY),
    /unknown key "anchr"/,
  )
  assert.throws(
    () => resolveTenancyPin({ id: 'x', tenancyPin: { mode: 'read', anon: 'denied' } }, LEGACY),
    /tenancyPin\.anon must be stringArray/,
  )
  assert.throws(
    () => resolveTenancyPin({ id: 'x', tenancyPin: [] }, LEGACY),
    /must be a JSON object/,
  )
  assert.throws(() => resolveTenancyPin({ id: 'unpinned-fp' }, LEGACY), /no tenancy pin/)
})

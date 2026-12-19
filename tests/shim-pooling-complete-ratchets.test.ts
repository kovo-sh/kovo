/**
 * Conserved-mass `liveShimUntil` pooling across the remaining path-keyed ratchets (c63 split-accel 6).
 *
 * A validated live-shim split (`scripts/path-moves.json`: `from` is a pure re-export shim of its `split` targets) is ONE
 * conserved group: a verbatim split of a baselined monolith passes with zero baseline churn, while +1 hit in any target,
 * an upward import `from` never held, or a retired (`liveShimUntil`-less) split still fails closed. Every modified CLI
 * runs as a real process against a hermetic temp fixture (no git, no network). Kernel purity has no allowances to pool
 * (zero tolerance), so it pins that a verbatim split into manifest targets stays clean and +1 still fails.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runKernelPurity } from '../scripts/check-kernel-purity.ts'
import { checkLayerBoundaries } from '../scripts/check-layer-boundaries.ts'
import { loadLayerMap } from '../scripts/lib/layer-map.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const script = (name: string) => join(REPO, 'scripts', name)
const { KOVO_GATE_BASE_REF: _base, KOVO_CURRENT_WAVE: _wave, ...ENV } = process.env

function root(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-shim-pool-${prefix}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
function write(dir: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
}
function cli(dir: string, name: string, ...args: string[]) {
  const r = spawnSync(process.execPath, [script(name), '--root', dir, ...args], {
    cwd: dir,
    env: ENV,
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.ifError(r.error)
  return { status: r.status, out: `${r.stdout}${r.stderr}` }
}

const splitLedger = (from: string, targets: readonly string[], live = true) =>
  JSON.stringify({
    version: 1,
    moves: targets.map(to => ({
      from,
      to,
      wave: 'W5',
      shimExpiresWave: 'W9',
      kind: 'split',
      ...(live ? { liveShimUntil: 'c63-w9z' } : {}),
    })),
  })
const shimOf = (from: string, targets: readonly string[]) =>
  targets
    .map(to => `export * from './${to.slice(dirname(from).length + 1)}'`)
    .join('\n')
    .concat('\n')

// ---------------------------------------------------------------------------------------------
// check-host-order-window: pooled pins + inherited SCAN_FILES / INDEX_SCAN_FILES scope
// ---------------------------------------------------------------------------------------------

const CR = 'src/server/composite-receipt.ts'
const CR_PARTS = ['src/server/receipt-parts/a.ts', 'src/server/receipt-parts/b.ts']
const OI = 'src/server/oracle-invariants.ts'
const OI_PARTS = ['src/server/invariant-parts/a.ts', 'src/server/invariant-parts/b.ts']
const SEQ = (n: string) =>
  `export const s${n} = (a: { seq: number }, b: { seq: number }) => a.seq < b.seq\n`
const IDX = (n: string) =>
  `export const i${n} = (xs: string[], a: string, b: string) => xs.indexOf(a) < xs.indexOf(b)\n`
const HOST_ORDER_BASELINE = 'scripts/host-order-window-baseline.json'

function hostOrderFixture(t: TestContext, o: { live?: boolean; extra?: string } = {}) {
  const dir = root(t, 'host-order')
  write(dir, {
    'scripts/kernel-manifest.json': JSON.stringify({
      version: 1,
      files: ['src/server/kernel/support/host-order.ts'],
    }),
    [HOST_ORDER_BASELINE]: JSON.stringify({
      version: 1,
      description: 'fixture',
      sites: { [CR]: 2 },
      indexSites: { [OI]: 2 },
    }),
    'src/server/kernel/support/host-order.ts': 'export const order = 1\n',
    // Verbatim split: the targets sit OUTSIDE `src/server/kernel`, so only inherited scope scans them.
    [CR]: shimOf(CR, CR_PARTS),
    [CR_PARTS[0]!]: SEQ('1') + (o.extra ?? ''),
    [CR_PARTS[1]!]: SEQ('2'),
    [OI]: shimOf(OI, OI_PARTS),
    [OI_PARTS[0]!]: IDX('1'),
    [OI_PARTS[1]!]: IDX('2'),
    'scripts/path-moves.json': JSON.stringify({
      version: 1,
      moves: [
        ...JSON.parse(splitLedger(CR, CR_PARTS, o.live)).moves,
        ...JSON.parse(splitLedger(OI, OI_PARTS, o.live)).moves,
      ],
    }),
  })
  return dir
}

describe('check-host-order-window: conserved live-shim pooling', () => {
  test('a verbatim split passes with no baseline edit; --write-baseline re-keys onto the targets', t => {
    const dir = hostOrderFixture(t)
    let r = cli(dir, 'check-host-order-window.ts', '--json')
    assert.equal(r.status, 0, r.out)
    const report = JSON.parse(r.out) as {
      counts: Record<string, number>
      indexCounts: Record<string, number>
    }
    assert.deepEqual(report.counts, { [CR_PARTS[0]!]: 1, [CR_PARTS[1]!]: 1 })
    assert.deepEqual(report.indexCounts, { [OI_PARTS[0]!]: 1, [OI_PARTS[1]!]: 1 })

    r = cli(dir, 'check-host-order-window.ts', '--write-baseline')
    assert.equal(r.status, 0, r.out)
    const pins = JSON.parse(readFileSync(join(dir, HOST_ORDER_BASELINE), 'utf8'))
    assert.deepEqual(pins.sites, { [CR_PARTS[0]!]: 1, [CR_PARTS[1]!]: 1 })
    assert.deepEqual(pins.indexSites, { [OI_PARTS[0]!]: 1, [OI_PARTS[1]!]: 1 })
    assert.equal(cli(dir, 'check-host-order-window.ts').status, 0)
  })

  test('+1 site in a target fails the pooled group, and --write-baseline refuses to pin it', t => {
    const dir = hostOrderFixture(t, { extra: SEQ('3') })
    let r = cli(dir, 'check-host-order-window.ts')
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /live-shim\[.*composite-receipt\.ts.*\]: 3 raw .* > baseline 2/)
    r = cli(dir, 'check-host-order-window.ts', '--write-baseline')
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /NOT pinned \(new sites\): live-shim\[/)
    assert.deepEqual(JSON.parse(readFileSync(join(dir, HOST_ORDER_BASELINE), 'utf8')).sites, {
      [CR]: 2,
    })
  })

  test('a retired (liveShimUntil-less) split earns no pooling or inherited scope', t => {
    const r = cli(hostOrderFixture(t, { live: false }), 'check-host-order-window.ts')
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /composite-receipt\.ts: sites baseline 2 is stale \(now 0\)/)
  })
})

// A verbatim split moves an order helper into one bucket and its callers into another: the imported helper still
// counts (cross-file resolution), so the pooled group nets to zero and +1 caller still fails closed.
const TS_MONO = 'src/server/ts-mono.ts'
const TS_PARTS = ['src/server/kernel/oracles/ts-a.ts', 'src/server/kernel/oracles/ts-b.ts']
const TS_HELPER = 'export const tsOf = (e: { timestampMs: number }) => e.timestampMs\n'
const TS_CALLER = (n: string) =>
  `export const c${n} = (a: { timestampMs: number }, b: { timestampMs: number }) => tsOf(a) < tsOf(b)\n`

function crossFileHelperFixture(t: TestContext, callers: number) {
  const dir = root(t, 'host-order-xfile')
  const calls = Array.from({ length: callers }, (_, i) => TS_CALLER(String(i))).join('')
  write(dir, {
    'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: [TS_MONO] }),
    [HOST_ORDER_BASELINE]: JSON.stringify({
      version: 1,
      description: 'fixture',
      sites: { [TS_MONO]: 2 },
    }),
    [TS_MONO]: shimOf(TS_MONO, TS_PARTS),
    [TS_PARTS[0]!]: TS_HELPER,
    [TS_PARTS[1]!]: `import { tsOf as at } from './ts-a.ts'\n${calls.replaceAll('tsOf(', 'at(')}`,
    'scripts/path-moves.json': splitLedger(TS_MONO, TS_PARTS),
  })
  return dir
}

describe('check-host-order-window: imported order helpers across a live-shim split', () => {
  test('a verbatim split whose callers import the helper keeps its pooled mass', t => {
    const r = cli(crossFileHelperFixture(t, 2), 'check-host-order-window.ts', '--json')
    assert.equal(r.status, 0, r.out)
    assert.deepEqual((JSON.parse(r.out) as { counts: Record<string, number> }).counts, {
      [TS_PARTS[1]!]: 2,
    })
  })

  test('+1 imported-helper caller fails the pooled group closed', t => {
    const r = cli(crossFileHelperFixture(t, 3), 'check-host-order-window.ts')
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /live-shim\[.*ts-mono\.ts\]: 3 raw .* > baseline 2/)
    assert.match(r.out, /ts-b\.ts:\d+ raw timestamp comparison 'at\(\.\.\.\) <'/)
  })
})

// ---------------------------------------------------------------------------------------------
// check-adt-boundary-bans + check-adt-primitive-debt: pooled per-file / per-subdir counts
// ---------------------------------------------------------------------------------------------

const MONO = 'src/server/mono.ts'
const MONO_PARTS = ['src/server/kernel/receipts/mono-a.ts', 'src/server/kernel/receipts/mono-b.ts']
const BRACKETS = (n: string) =>
  `export const host${n} = (h: string) => h.replace(/^\\[|\\]$/g, '')\n`
const PARAMS = (n: string) => `export const params${n} = (q: string) => new URLSearchParams(q)\n`
const SINK = (n: string) =>
  `export function sink${n}(origin: string): string {\n  return origin\n}\n`
const FLAG = (n: string) => `export interface Flag${n} {\n  ok: boolean\n  data?: unknown\n}\n`
const BANS_BASELINE = (files: Record<string, number>) =>
  `export const fixtureChecker = true\n\n/* ADT boundary bans baseline\n${JSON.stringify({ version: 1, files })}\n*/\n`
const DEBT_BASELINE = 'scripts/adt-primitive-debt-baseline.json'

/** Pre-split monolith content: two root-scoped hits per ratchet plus kernel-only shapes that root never counts. */
const MONO_A = BRACKETS('1') + PARAMS('1') + SINK('1') + FLAG('1')
const MONO_B = BRACKETS('2') + FLAG('2')

function adtFixture(t: TestContext, o: { live?: boolean; extraA?: string } = {}) {
  const dir = root(t, 'adt')
  write(dir, {
    'scripts/check-adt-boundary-bans.mts': BANS_BASELINE({ [MONO]: 2 }),
    [DEBT_BASELINE]: JSON.stringify({
      version: 1,
      generator: 'fixture',
      description: 'fixture',
      total: 2,
      subdirs: { '(root)': 2 },
    }),
    [MONO]: shimOf(MONO, MONO_PARTS),
    [MONO_PARTS[0]!]: MONO_A + (o.extraA ?? ''),
    [MONO_PARTS[1]!]: MONO_B,
    'scripts/path-moves.json': splitLedger(MONO, MONO_PARTS, o.live),
  })
  return dir
}

describe('check-adt-boundary-bans / check-adt-primitive-debt: conserved live-shim pooling', () => {
  test('a verbatim split into kernel/** keeps the monolith scope and passes with no baseline edit', t => {
    const dir = adtFixture(t)
    let r = cli(dir, 'check-adt-boundary-bans.mts')
    assert.equal(r.status, 0, r.out)
    r = cli(dir, 'check-adt-primitive-debt.mts', '--json')
    assert.equal(r.status, 0, r.out)
    assert.deepEqual(JSON.parse(r.out).current, { total: 2, subdirs: { '(root)': 2 } })
    // --write-baseline keeps the pooled attribution, so the rewritten baselines still pass unchanged.
    assert.equal(cli(dir, 'check-adt-boundary-bans.mts', '--write-baseline').status, 0)
    assert.match(
      readFileSync(join(dir, 'scripts/check-adt-boundary-bans.mts'), 'utf8'),
      /mono-a\.ts": 1/,
    )
    assert.equal(cli(dir, 'check-adt-boundary-bans.mts').status, 0)
    assert.equal(cli(dir, 'check-adt-primitive-debt.mts', '--write-baseline').status, 0)
    assert.equal(JSON.parse(readFileSync(join(dir, DEBT_BASELINE), 'utf8')).subdirs['(root)'], 2)
  })

  test('+1 hit in any target fails both ratchets closed', t => {
    const dir = adtFixture(t, { extraA: BRACKETS('3') + FLAG('3') })
    let r = cli(dir, 'check-adt-boundary-bans.mts')
    assert.equal(r.status, 1, r.out)
    assert.match(
      r.out,
      /live-shim\[src\/server\/kernel\/receipts\/mono-a\.ts \+ .*\]: violation count rose 2 -> 3/,
    )
    r = cli(dir, 'check-adt-primitive-debt.mts')
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /\(root\): 3 primitive-obsession hit\(s\) > baseline 2/)
  })

  test('a retired split is judged per file under the target path scope', t => {
    const dir = adtFixture(t, { live: false })
    const bans = cli(dir, 'check-adt-boundary-bans.mts')
    assert.equal(bans.status, 1, bans.out)
    assert.match(bans.out, /adhoc-form-urlsearchparams/)
    const debt = cli(dir, 'check-adt-primitive-debt.mts')
    assert.equal(debt.status, 1, debt.out)
    assert.match(debt.out, /kernel: 3 primitive-obsession hit\(s\) > baseline 0/)
  })
})

// ---------------------------------------------------------------------------------------------
// check-layer-boundaries: targets inherit `from`'s baselined upward-sublayer-import allowances
// ---------------------------------------------------------------------------------------------

const KERNEL = 'src/server/kernel'
const FAM = `${KERNEL}/support/fam.ts`
const FAM_PARTS = [`${KERNEL}/support/fam-a.ts`, `${KERNEL}/support/fam-b.ts`]
const REC = `${KERNEL}/receipts/rec.ts`
const REC2 = `${KERNEL}/receipts/rec2.ts`

function layerFixture(t: TestContext) {
  const dir = root(t, 'layers')
  const map = {
    ...loadLayerMap(join(REPO, 'scripts/layer-map.json')),
    layers: {
      kernel: {
        rank: 2,
        globs: [`${KERNEL}/**`],
        fileAcyclic: true,
        sublayers: {
          k2: { rank: 2, globs: [`${KERNEL}/support/**`] },
          k4: { rank: 4, globs: [`${KERNEL}/receipts/**`] },
        },
      },
    },
    allow: { kernel: { value: ['kernel'], typeOnly: [] } },
    legacyAssign: {},
  }
  write(dir, {
    'scripts/layer-map.json': JSON.stringify(map),
    'scripts/layer-baseline.json': JSON.stringify({
      version: 1,
      forbiddenEdges: [],
      layerCycles: [],
      cycleEdges: [],
    }),
    // Pre-split: the k2 monolith holds ONE baselined upward value import (k2 -> k4 rec.ts).
    [FAM]:
      "import { rec } from '../receipts/rec.ts'\nexport const a = () => rec\nexport const b = 2\n",
    [REC]: 'export const rec = 1\n',
    [REC2]: 'export const rec2 = 1\n',
  })
  const boot = checkLayerBoundaries({ rootDir: dir, writeBaseline: true })
  assert.ok(boot.wroteFileBaseline, JSON.stringify(boot.violations))
  return {
    dir,
    split(o: { live?: boolean; partB?: string } = {}) {
      write(dir, {
        [FAM]: shimOf(FAM, FAM_PARTS),
        [FAM_PARTS[0]!]: "import { rec } from '../receipts/rec.ts'\nexport const a = () => rec\n",
        [FAM_PARTS[1]!]: o.partB ?? 'export const b = 2\n',
        'scripts/path-moves.json': splitLedger(FAM, FAM_PARTS, o.live),
      })
      return checkLayerBoundaries({ rootDir: dir })
    },
  }
}

const upward = (r: ReturnType<typeof checkLayerBoundaries>) =>
  r.violations.filter(v => v.kind === 'upward-sublayer-import').map(v => `${v.file} ${v.detail}`)

describe('check-layer-boundaries: conserved upward-sublayer-import allowances', () => {
  test('a target inherits the baselined upward import of its monolith (real CLI)', t => {
    const f = layerFixture(t)
    const r = f.split()
    assert.equal(r.ok, true, JSON.stringify(r.violations, null, 2))
    assert.ok(
      r.warnings.includes(`live-shim split ${FAM}: 1 conserved sublayer import(s) exempt`),
      r.warnings.join('\n'),
    )
    const run = cli(f.dir, 'check-layer-boundaries.ts', '--json')
    assert.equal(run.status, 0, run.out)
    assert.equal(JSON.parse(run.out).ok, true)
  })

  test('a typeOnly import rides a value allowance, but a new upward target never does', t => {
    const f = layerFixture(t)
    assert.equal(
      f.split({
        partB: "import type { rec } from '../receipts/rec.ts'\nexport const b: typeof rec = 2\n",
      }).ok,
      true,
    )
    const r = f.split({
      partB: "import { rec2 } from '../receipts/rec2.ts'\nexport const b = rec2\n",
    })
    assert.equal(r.ok, false)
    assert.deepEqual(upward(r).length, 1)
    assert.match(upward(r)[0]!, /fam-b\.ts .*from 'src\/server\/kernel\/receipts\/rec2\.ts'$/)
    const run = cli(f.dir, 'check-layer-boundaries.ts')
    assert.equal(run.status, 1, run.out)
  })

  test('a retired (liveShimUntil-less) split earns no inherited allowance', t => {
    const r = layerFixture(t).split({ live: false })
    assert.equal(r.ok, false)
    assert.ok(
      upward(r).some(v => v.startsWith(`${FAM_PARTS[0]} `)),
      upward(r).join('\n'),
    )
  })
})

// ---------------------------------------------------------------------------------------------
// check-kernel-purity: zero tolerance, so a verbatim split stays clean and +1 still fails
// ---------------------------------------------------------------------------------------------

describe('check-kernel-purity: zero-allowance split', () => {
  const K_FROM = `${KERNEL}/oracles/mono.ts`
  const K_PARTS = [`${KERNEL}/oracles/mono-a.ts`, `${KERNEL}/oracles/mono-b.ts`]
  const run = (extra: string) =>
    runKernelPurity({
      rootDir: REPO,
      kernelFiles: new Set([K_FROM, ...K_PARTS]),
      sourceOverrides: new Map([
        [K_FROM, shimOf(K_FROM, K_PARTS)],
        [K_PARTS[0]!, `export const a = (x: number) => x + 1\n${extra}`],
        [K_PARTS[1]!, "import { a } from './mono-a.ts'\nexport const b = (x: number) => a(x)\n"],
      ]),
    })

  test('a verbatim split into manifest targets (pure re-export shim) is clean', () => {
    const r = run('')
    assert.equal(r.error, null)
    assert.equal(r.ok, true, JSON.stringify(r.violations))
  })

  test('+1 nondeterministic call in a target fails closed', () => {
    const r = run('export const now = () => Date.now()\n')
    assert.equal(r.ok, false)
    assert.deepEqual(
      r.regressions.map(x => `${x.file} ${x.category}`),
      [`${K_PARTS[0]} nondeterministic-call`],
    )
  })
})

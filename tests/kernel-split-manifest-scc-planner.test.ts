/**
 * Pure `Kernel-move:` split unblockers (C63-SPLIT-ACCEL-1). Every CLI runs as a real process against a hermetic temp
 * fixture (no git remote, no network):
 *   - `gen-kernel-manifest` roots a live re-export shim at the moved declaration, keeps type-only `kernel/ir/` leaves,
 *     and follows `export … from` targets of manifest files;
 *   - `check-layer-boundaries` (file-SCC gate) pools a validated `liveShimUntil` split into its baseline SCC slot while a
 *     genuinely new cycle, or an unvalidated split, still fails closed;
 *   - `plan-kernel-split.mts` emits an acyclic, budget-respecting partition of a synthetic kernel monolith in under 3s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import type { KernelManifest } from '../scripts/gen-kernel-manifest.ts'
import type { LayerBoundaryReport } from '../scripts/check-layer-boundaries.ts'
import { FILE_CYCLE_BASELINE } from '../scripts/lib/file-scc.ts'
import { loadLayerMap } from '../scripts/lib/layer-map.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

type TT = Pick<TestContext, 'after'>

const REPO = join(import.meta.dirname, '..')
const { KOVO_GATE_BASE_REF: _base, ...ENV } = process.env
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function tempRoot(prefix: string) {
  const root = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(root)
  const put = (rel: string, text: string): void => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return { root, put }
}

async function run(t: TT, script: string, args: string[]) {
  const { child } = spawnDisposable(t, process.execPath, [join(REPO, script), ...args], {
    ...{ cwd: REPO, env: ENV, stdio: ['ignore', 'pipe', 'pipe'] },
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (d: Buffer) => (stdout += d.toString()))
  child.stderr?.on('data', (d: Buffer) => (stderr += d.toString()))
  const status = await new Promise<number | null>(done => child.once('close', code => done(code)))
  return { status, stdout, stderr }
}

describe('gen-kernel-manifest: live re-export shims and extracted kernel leaves', () => {
  it('roots the walk at the moved declaration and keeps type/constant leaves in the manifest', async t => {
    const { root, put } = tempRoot('kernel-manifest-shim-')
    put('package.json', '{"type":"module"}')
    put(
      'src/server/proof-receipt.ts',
      [
        "export * from './kernel/receipts/receipt-core.ts'",
        "export type { ReceiptShape } from './kernel/ir/receipt-types.ts'",
        "export { RECEIPT_TAG } from './receipt-tags.ts'",
        '',
      ].join('\n'),
    )
    put(
      'src/server/kernel/receipts/receipt-core.ts',
      [
        "import type { ReceiptShape } from '../ir/receipt-types.ts'",
        "import { canonicalize } from '../../receipt-helper.ts'",
        "export function verifyReceipt(r: ReceiptShape): boolean { return canonicalize(r.body) !== '' }",
        '',
      ].join('\n'),
    )
    put('src/server/kernel/ir/receipt-types.ts', 'export interface ReceiptShape { body: string }\n')
    put(
      'src/server/receipt-helper.ts',
      'export function canonicalize(s: string): string { return s.trim() }\n',
    )
    put('src/server/receipt-tags.ts', "export const RECEIPT_TAG = 'r'\n")
    put('src/server/unrelated.ts', 'export const unrelated = 1\n')

    const res = await run(t, 'scripts/gen-kernel-manifest.ts', ['--json', '--root', root])
    assert.equal(res.status, 0, res.stderr)
    const manifest = JSON.parse(res.stdout) as KernelManifest
    const entry = (file: string) => manifest.entries.find(e => e.file === file)
    assert.deepEqual(manifest.files, [
      'src/server/kernel/ir/receipt-types.ts',
      'src/server/kernel/receipts/receipt-core.ts',
      'src/server/proof-receipt.ts',
      'src/server/receipt-helper.ts',
      'src/server/receipt-tags.ts',
    ])
    assert.deepEqual(entry('src/server/proof-receipt.ts')?.matchedExports, ['verifyReceipt'])
    // The shim's root walks the moved `verifyReceipt` body, so its callee stays attributed to the shim root.
    assert.deepEqual(entry('src/server/receipt-helper.ts')?.reachableFrom, [
      'src/server/proof-receipt.ts::verifyReceipt',
    ])
    assert.deepEqual(entry('src/server/kernel/ir/receipt-types.ts')?.reasons, [
      'kernel_directory',
      're_export_target',
    ])
    assert.deepEqual(entry('src/server/receipt-tags.ts'), {
      file: 'src/server/receipt-tags.ts',
      reasons: ['re_export_target'],
      matchedExports: [],
      reachableFrom: ['src/server/proof-receipt.ts::re-export'],
    })
  })
})

const KERNEL = 'src/server/kernel'
const MONO = `${KERNEL}/mono.ts`
const PEER = `${KERNEL}/peer.ts`
const PART = (name: string) => `${KERNEL}/parts/${name}.ts`
const SHIM = ['a', 'b', 'c'].map(p => `export * from './parts/${p}.ts'`).join('\n') + '\n'
const LIVE_LEDGER = {
  version: 1,
  moves: ['a', 'b', 'c'].map(p => ({
    from: MONO,
    to: PART(p),
    wave: 'W5',
    shimExpiresWave: 'W5',
    kind: 'split',
    liveShimUntil: 'c63-w1z',
  })),
}

/** Kernel layer (file-acyclic) holding the baseline SCC {mono, peer}; baseline bootstrapped over the pre-split tree. */
async function sccFixture(t: TT) {
  const f = tempRoot('file-scc-live-shim-')
  const map = loadLayerMap(join(REPO, 'scripts/layer-map.json'))
  const config = {
    ...map,
    layers: {
      core: { rank: 1, globs: ['src/server/core/**'] },
      kernel: { rank: 2, globs: [`${KERNEL}/**`], fileAcyclic: true },
    },
    allow: {
      core: { value: ['core'], typeOnly: [] },
      kernel: { value: ['core', 'kernel'], typeOnly: [] },
    },
    legacyAssign: {},
  }
  f.put('scripts/layer-map.json', JSON.stringify(config))
  f.put(
    MONO,
    "import { peer } from './peer.ts'\nexport const mono = () => peer\nexport const b = 1\nexport const c = 2\n",
  )
  f.put(PEER, "import { mono } from './mono.ts'\nexport const peer = () => mono\n")
  const check = (...extra: string[]) =>
    run(t, 'scripts/check-layer-boundaries.ts', ['--root', f.root, '--json', ...extra])
  const boot = await check('--write-baseline')
  assert.equal(boot.status, 0, boot.stderr || boot.stdout)
  // Split mono into three leaves: a joins the {mono, peer} cycle; b <-> c form a second, smaller cycle.
  f.put(MONO, SHIM)
  f.put(PART('a'), "import { peer } from '../peer.ts'\nexport const mono = () => peer\n")
  f.put(PART('b'), "import { c } from './c.ts'\nexport const b = () => c\n")
  f.put(PART('c'), "import { b } from './b.ts'\nexport const c = () => b\n")
  const cycles = async () => {
    const res = await check()
    const report = JSON.parse(res.stdout) as LayerBoundaryReport
    return {
      status: res.status,
      report,
      cycles: report.violations.filter(v => v.kind === 'file-cycle'),
    }
  }
  return { ...f, cycles }
}

describe('file-scc: conserved-mass liveShimUntil SCC pooling', () => {
  it('fails an unrecorded split of a baseline-SCC monolith into smaller SCCs', async t => {
    const f = await sccFixture(t)
    const { status, cycles } = await f.cycles()
    assert.equal(status, 1)
    assert.deepEqual(
      cycles.map(v => v.file),
      [MONO, PART('b')],
    )
  })

  it('pools a validated live-shim split into its baseline slot, yet fails closed on a genuine new cycle', async t => {
    const f = await sccFixture(t)
    f.put('scripts/path-moves.json', JSON.stringify(LIVE_LEDGER))
    const pooled = await f.cycles()
    assert.equal(pooled.status, 0, JSON.stringify(pooled.report.violations))
    assert.deepEqual(pooled.report.fileSccMembers, [
      [MONO, PART('a'), PEER],
      [PART('b'), PART('c')],
    ])

    // A file outside the baseline slot joining the pooled cycle is new cycle mass.
    f.put(
      `${KERNEL}/outsider.ts`,
      "import { peer } from './peer.ts'\nexport const outsider = () => peer\n",
    )
    f.put(
      PEER,
      "import { mono } from './mono.ts'\nimport { outsider } from './outsider.ts'\nexport const peer = () => [mono, outsider]\n",
    )
    const joined = await f.cycles()
    assert.equal(joined.status, 1)
    assert.deepEqual(
      joined.cycles.map(v => v.file),
      [MONO],
    )

    // A brand-new cycle wholly outside the slot also fails.
    f.put(PEER, "import { mono } from './mono.ts'\nexport const peer = () => mono\n")
    f.put(
      `${KERNEL}/outsider.ts`,
      "import { other } from './other.ts'\nexport const outsider = () => other\n",
    )
    f.put(
      `${KERNEL}/other.ts`,
      "import { outsider } from './outsider.ts'\nexport const other = () => outsider\n",
    )
    const fresh = await f.cycles()
    assert.equal(fresh.status, 1)
    assert.deepEqual(
      fresh.cycles.map(v => v.file),
      [`${KERNEL}/other.ts`],
    )
  })

  it('grants no pooling when the live shim fails ledger validation (non-re-export logic in `from`)', async t => {
    const f = await sccFixture(t)
    f.put('scripts/path-moves.json', JSON.stringify(LIVE_LEDGER))
    f.put(MONO, `${SHIM}export const extra = (s: string) => s.trim()\n`)
    const res = await f.cycles()
    assert.equal(res.status, 1)
    assert.deepEqual(
      res.cycles.map(v => v.file),
      [PART('b')],
    )
  })
})

describe('plan-kernel-split: $0 TS-AST partition planner', () => {
  it('partitions a synthetic multi-declaration monolith into acyclic <= 700-line modules in under 3s', async t => {
    const { root, put } = tempRoot('plan-split-synthetic-')
    put('mono.ts', syntheticMonolith())
    const started = performance.now()
    const res = await run(t, 'scripts/plan-kernel-split.mts', [
      join(root, 'mono.ts'),
      '--max-lines',
      '700',
    ])
    const elapsed = performance.now() - started
    assert.equal(res.status, 0, res.stderr)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'plan-kernel-split',
      ms: elapsed,
      budgetMs: 3000,
    })
    const plan = JSON.parse(res.stdout) as {
      acyclic: boolean
      declarationCount: number
      modules: Array<{
        index: number
        lines: number
        oversized: boolean
        dependsOn: number[]
        declarations: Array<{ names: string[] }>
      }>
    }
    assert.equal(plan.acyclic, true)
    assert.ok(plan.modules.length >= 2)
    const placed = plan.modules.flatMap(m => m.declarations)
    assert.equal(placed.length, plan.declarationCount)
    for (const m of plan.modules) {
      assert.ok(m.oversized || m.lines <= 700, `module ${m.index} has ${m.lines} lines`)
      assert.ok(
        m.dependsOn.every(d => d < m.index),
        `module ${m.index} has a forward edge`,
      )
    }
  })

  it('keeps an oversized declaration SCC intact and rejects bad arguments', async t => {
    const { root, put } = tempRoot('plan-split-')
    const body = Array.from({ length: 12 }, (_, i) => `  const v${i} = ${i}`).join('\n')
    put(
      'mono.ts',
      [
        "import { x } from './x.ts'",
        'export interface Shape { n: number }',
        `export function big(s: Shape): number {\n${body}\n  return small(s) + x\n}`,
        'function small(s: Shape): number { return s.n > 0 ? big({ n: s.n - 1 }) : 0 }',
        'export const leaf = 1',
        'export { leaf as alias }',
        '',
      ].join('\n'),
    )
    const md = await run(t, 'scripts/plan-kernel-split.mts', [
      join(root, 'mono.ts'),
      '--max-lines',
      '5',
      '--format',
      'md',
    ])
    assert.equal(md.status, 0, md.stderr)
    assert.match(md.stdout, /oversized \(stays intact\): module \d+, \d+ lines: big, small/)
    assert.match(md.stdout, /imports: \.\/x\.ts/)
    const bad = await run(t, 'scripts/plan-kernel-split.mts', [
      join(root, 'mono.ts'),
      '--max-lines',
      '0',
    ])
    assert.equal(bad.status, 2)
  })
})

/**
 * Self-contained synthetic kernel monolith (~1k lines; hermetic stand-in for a real monolith that may since have become a
 * re-export shim): interfaces / type aliases / a const-object enum / overloads / a class, a backward call chain, a mutually recursive
 * SCC, forward references to hoisted functions, and module-init side effects (`note(...)`) interleaved with declarations.
 */
function syntheticMonolith(groups = 48): string {
  const out = [
    "import { note } from './log.ts'",
    'export const Kind = { A: 0, B: 1 } as const',
    'export type Kind = (typeof Kind)[keyof typeof Kind]',
  ]
  for (let i = 0; i < groups; i++) {
    const prev = i > 0 ? [`  prev?: Shape${i - 1}`] : []
    const chain = i > 0 ? ` + step${i - 1}({ n: v0, kind: s.kind })` : ''
    out.push(`export interface Shape${i} {`, '  n: number', '  kind: Kind', ...prev, '}')
    out.push(`export type Id${i} = string & { readonly brand${i}: true }`)
    out.push(`export function step${i}(s: Shape${i}): number {`)
    out.push(...Array.from({ length: 10 }, (_, k) => `  const v${k} = s.n + ${k}`))
    out.push(`  return v9${chain} + leaf${i + 3}()`, '}')
    out.push(`export function leaf${i + 3}(): number {`, `  return ${i}`, '}')
    if (i % 6 === 0)
      out.push(
        `export const REG${i} = note(\`r${i}:\${step${i}({ n: 1, kind: Kind.A })}:\${late()}\`)`,
      )
  }
  out.push(
    ...['export function isEven(n: number): boolean {', '  return n === 0 || isOdd(n - 1)', '}'],
    ...['function isOdd(n: number): boolean {', '  return n !== 0 && isEven(n - 1)', '}'],
    ...['export function pick(x: string): string', 'export function pick(x: number): number'],
    ...['export function pick(x: string | number): string | number {', '  return x', '}'],
    ...[
      'export class Box {',
      '  v = 2',
      '  even(): boolean {',
      '    return isEven(this.v)',
      '  }',
      '}',
    ],
    `export const LAST = note(\`last:\${new Box().even()}:\${pick('p')}\`)`,
    ...['export function late(): string {', "  return 'late'", '}', ''],
  )
  return out.join('\n')
}

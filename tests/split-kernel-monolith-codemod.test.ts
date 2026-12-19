/**
 * Real-process contract for `scripts/split-kernel-monolith.mts` (C63-SPLIT-SPEED-A-AST-CODEMOD): the
 * deterministic TS-AST codemod splits a synthetic monolith into acyclic `<= --max-lines` buckets +
 * a pure re-export shim + a `scripts/path-moves.d/<prefix>.json` live-shim ledger drop-in, with
 * verbatim declarations (verified by `verifyKernelMoveAst`), clean compilation, and identical
 * runtime exports; inputs the verifier rejects fail closed without writing.
 */
import assert from 'node:assert/strict'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { verifyKernelMoveAst } from '../scripts/lib/kernel-move-ast.ts'
import type { KernelMoveFilePair } from '../scripts/lib/kernel-move-ast.ts'
import { inspectReexportShimSource, parseMoveLedger } from '../scripts/lib/path-aliases.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts/split-kernel-monolith.mts')
const SOURCE = 'pkg/fx/big.ts'
const TARGET_DIR = 'pkg/fx/parts'
const MAX_LINES = 30
const BASE_ARGS = [SOURCE, '--target-dir', TARGET_DIR, '--prefix', 'big', '--milestone', 'c63-w1z']
const ARGS = [...BASE_ARGS, '--max-lines', String(MAX_LINES)]

const HELPER = [
  'export const base = 10',
  'export const unusedElsewhere = 7',
  'export function twice(n: number): number {',
  '  return n * 2',
  '}',
  "export type Tag = 'a' | 'b'",
  '',
].join('\n')

const reportLines = Array.from(
  { length: 36 },
  (_, i) => `  out.push(describeShape({ kind: 'a', size: ${i} }))`,
)

const MONOLITH = [
  '/** Fixture monolith header. */',
  "import { base, twice } from './helper.ts'",
  "import type { Tag } from './helper.ts'",
  "import { unusedElsewhere } from './helper.ts'",
  '',
  'export interface Shape {',
  '  kind: Tag',
  '  size: number',
  '}',
  '',
  'export type ShapeList = readonly Shape[]',
  '',
  'const SCALE = 3 // trailing comment stays with SCALE',
  '',
  '/** Overloads share one unit. */',
  'export function scaled(n: number): number',
  'export function scaled(n: string): string',
  'export function scaled(n: number | string): number | string {',
  "  return typeof n === 'number' ? n * SCALE + base : `${n}x${SCALE}`",
  '}',
  '',
  'function internalArea(s: Shape): number {',
  '  return twice(s.size) * s.size',
  '}',
  '',
  "export const AREA_KEYS = new Set(['circle', 'square'])",
  '',
  'export function totalArea(list: ShapeList): number {',
  '  let sum = 0',
  '  for (const s of list) {',
  '    const SCALE = 1 // shadowing local: no edge to the top-level SCALE',
  '    sum += internalArea(s) * SCALE',
  '  }',
  '  return sum',
  '}',
  '',
  'export class Registry {',
  '  readonly items: Shape[] = []',
  '  add(s: Shape): number {',
  '    this.items.push(s)',
  '    return totalArea(this.items)',
  '  }',
  '}',
  '',
  'const describeShape = (s: Shape): string => `${s.kind}:${scaled(s.size)}:${unusedElsewhere}`',
  '',
  '/** Oversized declaration: keeps its own bucket verbatim. */',
  'function bigReport(list: ShapeList): string[] {',
  '  const out: string[] = []',
  ...reportLines,
  '  out.push(String(list.length))',
  '  return out',
  '}',
  '',
  'export { describeShape as describe, bigReport }',
  'export { twice as doubled }',
  '',
].join('\n')

const CONSUMER = [
  "import { AREA_KEYS, bigReport, describe, doubled, Registry, scaled, totalArea } from './big.ts'",
  "import type { Shape, ShapeList } from './big.ts'",
  "const s: Shape = { kind: 'a', size: 2 }",
  'const list: ShapeList = [s]',
  'const r = new Registry()',
  'export const probe: Array<number | string | boolean | string[]> = [',
  "  scaled(1), scaled('q'), totalArea(list), r.add(s), describe(s), bigReport(list), doubled(4),",
  "  AREA_KEYS.has('circle'),",
  ']',
  '',
].join('\n')

type TT = TestContext
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function fixture(monolith = MONOLITH): string {
  const dir = mkdtempSync(join(tmpdir(), 'split-monolith-'))
  dirs.push(dir)
  mkdirSync(join(dir, 'pkg/fx'), { recursive: true })
  writeFileSync(join(dir, 'package.json'), '{"type":"module"}\n')
  writeFileSync(join(dir, 'pkg/fx/helper.ts'), HELPER)
  writeFileSync(join(dir, SOURCE), monolith)
  writeFileSync(join(dir, 'pkg/fx/consumer.ts'), CONSUMER)
  return dir
}

async function run(t: TT, cwd: string, args: readonly string[]) {
  const { child } = spawnDisposable(t, process.execPath, [SCRIPT, ...args], {
    ...{ cwd, stdio: ['ignore', 'pipe', 'pipe'] },
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (d: Buffer) => (stdout += d.toString()))
  child.stderr?.on('data', (d: Buffer) => (stderr += d.toString()))
  const status = await new Promise<number | null>(done => child.once('close', code => done(code)))
  return { status, stdout, stderr }
}

interface BucketSummary {
  file: string
  lines: number
  declarations: number
  oversized: boolean
  dependsOn: string[]
}
interface Summary {
  mode: string
  writable: boolean
  acyclic: boolean
  astIdentity: { ok: boolean; violations: string[] }
  buckets: BucketSummary[]
  ledger: { file: string; entries: number }
  elapsedMs: number
}

function compileDiagnostics(dir: string, rels: readonly string[]): string[] {
  const options: ts.CompilerOptions = {
    ...{ strict: true, noEmit: true, target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
    ...{ moduleResolution: ts.ModuleResolutionKind.Bundler, allowImportingTsExtensions: true },
    ...{ verbatimModuleSyntax: true, lib: ['lib.es2024.d.ts'], types: [], skipLibCheck: true },
  }
  const program = ts.createProgram(
    rels.map(r => join(dir, r)),
    options,
  )
  return ts
    .getPreEmitDiagnostics(program)
    .map(d => `${d.file?.fileName ?? ''}: ${ts.flattenDiagnosticMessageText(d.messageText, ' ')}`)
}

describe('split-kernel-monolith codemod (real process)', () => {
  it('--dry-run prints an acyclic, line-bounded, deterministic plan and writes nothing', async t => {
    const dir = fixture()
    const [a, b] = await Promise.all([run(t, dir, [...ARGS, '--dry-run']), run(t, dir, ARGS)])
    assert.equal(a.status, 0, a.stderr)
    assert.equal(b.status, 0, b.stderr)
    const sa = JSON.parse(a.stdout) as Summary
    const sb = JSON.parse(b.stdout) as Summary
    assert.deepEqual({ ...sa, elapsedMs: 0 }, { ...sb, elapsedMs: 0 }, 'byte-deterministic plan')
    assert.equal(sa.mode, 'dry-run')
    assert.equal(sa.writable, true, sa.astIdentity.violations.join('\n'))
    assert.equal(sa.acyclic, true)
    assert.ok(sa.buckets.length >= 3, `expected >= 3 buckets, got ${sa.buckets.length}`)
    const oversized = sa.buckets.filter(bk => bk.oversized)
    assert.equal(oversized.length, 1, 'bigReport alone exceeds --max-lines')
    assert.equal(oversized[0]!.declarations, 1)
    for (const bk of sa.buckets.filter(x => !x.oversized)) assert.ok(bk.lines <= MAX_LINES, bk.file)
    const order = sa.buckets.map(bk => bk.file)
    sa.buckets.forEach((bk, i) => {
      for (const dep of bk.dependsOn) assert.ok(order.indexOf(dep) < i, `${bk.file} -> ${dep}`)
    })
    assert.equal(readFileSync(join(dir, SOURCE), 'utf8'), MONOLITH)
    for (const bk of sa.buckets) assert.equal(existsSync(join(dir, bk.file)), false)
    assert.equal(existsSync(join(dir, sa.ledger.file)), false)
  })

  it('--write emits verbatim buckets, a pure shim and a valid live-shim ledger drop-in', async t => {
    const dir = fixture()
    copyFileSync(join(dir, SOURCE), join(dir, 'pkg/fx/big-orig.ts'))
    const res = await run(t, dir, [...ARGS, '--write'])
    assert.equal(res.status, 0, res.stderr)
    const summary = JSON.parse(res.stdout) as Summary
    const bucketTexts = new Map(
      summary.buckets.map(bk => [bk.file, readFileSync(join(dir, bk.file), 'utf8')]),
    )
    const shim = readFileSync(join(dir, SOURCE), 'utf8')

    const inspection = inspectReexportShimSource(shim, SOURCE)
    assert.equal(inspection.ok, true, inspection.reason ?? '')

    const files = new Map<string, KernelMoveFilePair>([[SOURCE, { base: MONOLITH, head: shim }]])
    for (const [rel, text] of bucketTexts) files.set(rel, { base: null, head: text })
    const verdict = verifyKernelMoveAst({
      files,
      baseKernelFiles: new Set(),
      headKernelFiles: new Set(),
    })
    assert.deepEqual(verdict.violations, [])
    assert.equal(verdict.ok, true)

    const sf = ts.createSourceFile(SOURCE, MONOLITH, ts.ScriptTarget.Latest, true)
    const all = [...bucketTexts.values()].join('\n')
    for (const stmt of sf.statements) {
      if (ts.isImportDeclaration(stmt) || ts.isExportDeclaration(stmt)) continue
      const text = stmt.getText(sf)
      assert.ok(
        all.includes(text) || all.includes(`export ${text}`),
        `verbatim: ${text.slice(0, 60)}`,
      )
    }
    const order = summary.buckets.map(bk => bk.file)
    summary.buckets.forEach((bk, i) => {
      for (const imp of ts.preProcessFile(bucketTexts.get(bk.file)!).importedFiles) {
        const target = join(TARGET_DIR, imp.fileName)
        if (order.includes(target))
          assert.ok(order.indexOf(target) < i, `${bk.file} imports ${target}`)
      }
    })

    const diags = compileDiagnostics(dir, ['pkg/fx/consumer.ts', ...order])
    assert.deepEqual(diags, [])

    type Mod = Record<string, unknown>
    const orig = (await import(pathToFileURL(join(dir, 'pkg/fx/big-orig.ts')).href)) as Mod
    const split = (await import(pathToFileURL(join(dir, SOURCE)).href)) as Mod
    assert.deepEqual(Object.keys(split).sort(), Object.keys(orig).sort())
    for (const key of Object.keys(orig)) {
      if (typeof orig[key] === 'function') assert.equal(String(split[key]), String(orig[key]), key)
      else assert.deepEqual(split[key], orig[key], key)
    }
    const consumer = (await import(pathToFileURL(join(dir, 'pkg/fx/consumer.ts')).href)) as Mod
    assert.deepEqual(consumer.probe, [
      13,
      'qx3',
      8,
      8,
      'a:16:7',
      [...Array.from({ length: 36 }, (_, i) => `a:${i * 3 + 10}:7`), '1'],
      8,
      true,
    ])

    const ledgerText = readFileSync(join(dir, 'scripts/path-moves.d/big.json'), 'utf8')
    const ledger = parseMoveLedger(JSON.parse(ledgerText), 'scripts/path-moves.d/big.json')
    assert.deepEqual(
      ledger.moves.map(m => m.to),
      order,
    )
    for (const m of ledger.moves) {
      assert.equal(m.from, SOURCE)
      assert.equal(m.kind, 'split')
      assert.equal(m.liveShimUntil, 'c63-w1z')
    }

    const reshim = await run(t, dir, [...ARGS, '--write'])
    assert.equal(reshim.status, 2, 'a pure shim has nothing left to split')
    assert.ok(/no movable top-level declarations/.test(reshim.stderr), reshim.stderr)
    writeFileSync(join(dir, SOURCE), MONOLITH)
    const again = await run(t, dir, [...ARGS, '--write'])
    assert.equal(again.status, 2, 'refuses to overwrite existing bucket files')
    assert.ok(/refusing to overwrite/.test(again.stderr), again.stderr)
    assert.equal(readFileSync(join(dir, SOURCE), 'utf8'), MONOLITH, 'refusal writes nothing')
  })

  it('--plan names buckets; a count mismatch fails closed', async t => {
    const dir = fixture()
    const dry = JSON.parse((await run(t, dir, [...ARGS, '--dry-run'])).stdout) as Summary
    const names = dry.buckets.map((_, i) => `part-${String.fromCharCode(97 + i)}`)
    writeFileSync(join(dir, 'plan.json'), JSON.stringify({ bucketNames: names }))
    writeFileSync(join(dir, 'short.json'), JSON.stringify({ bucketNames: names.slice(1) }))
    const [named, short] = await Promise.all([
      run(t, dir, [...ARGS, '--plan', 'plan.json']),
      run(t, dir, [...ARGS, '--plan', 'short.json']),
    ])
    assert.equal(named.status, 0, named.stderr)
    const files = (JSON.parse(named.stdout) as Summary).buckets.map(bk => bk.file)
    assert.deepEqual(
      files,
      names.map(n => `${TARGET_DIR}/big-${n}.ts`),
    )
    assert.equal(short.status, 2)
    assert.ok(/bucketNames for \d+ buckets/.test(short.stderr), short.stderr)
  })

  it('moves effectful initializers in ES evaluation order; fails closed on top-level statements', async t => {
    // C63-SPLIT-ACCEL-4: effects may cross files when the bucket DFS order replays them 1-for-1.
    const effectful = fixture(MONOLITH.replace('const SCALE = 3', 'const SCALE = twice(1) + 1'))
    const statement = fixture(`${MONOLITH}console.log(base)\n`)
    const [dry, write, stmt] = await Promise.all([
      run(t, effectful, ARGS),
      run(t, effectful, [...ARGS, '--write']),
      run(t, statement, ARGS),
    ])
    assert.equal(dry.status, 0, dry.stderr)
    const summary = JSON.parse(dry.stdout) as Summary
    assert.equal(summary.writable, true, summary.astIdentity.violations.join('\n'))
    assert.equal(write.status, 0, write.stderr)
    assert.equal(readFileSync(join(effectful, SOURCE), 'utf8').includes('twice(1) + 1'), false)
    assert.equal(existsSync(join(effectful, 'scripts/path-moves.d/big.json')), true)
    assert.equal(stmt.status, 2)
    assert.ok(/not a movable declaration/.test(stmt.stderr), stmt.stderr)
  })
})

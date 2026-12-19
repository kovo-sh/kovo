/**
 * Exact ES-module effect-order equivalence for 1-to-many `Kernel-move:` shim splits
 * (C63-SPLIT-ACCEL-4-ESM-EFFECT-ORDER): `verifyKernelMoveAst` replays ECMA-262 module evaluation
 * (DFS post-order over source-ordered module requests) across the shim + its new target files and
 * accepts only a 1-for-1 identical module-init effect trace; the split codemod must emit buckets
 * whose evaluation order replays the monolith's effects (checked at runtime in a real process).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { verifyKernelMoveAst } from '../scripts/lib/kernel-move-ast.ts'
import type { KernelMoveResult } from '../scripts/lib/kernel-move-ast.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts/split-kernel-monolith.mts')
const F = 'src/server/mono.ts'
const T1 = 'src/server/parts/mono-1.ts'
const T2 = 'src/server/parts/mono-2.ts'
const G = 'src/server/consumer.ts'

const BASE_F = [
  "export const A = reg('a')",
  "export const B = reg('b')",
  'export function helper(): number {',
  '  return 1',
  '}',
  "export const C = reg('c', A)",
  '',
].join('\n')
const T1_AB = "export const A = reg('a')\nexport const B = reg('b')\n"
const T2_C = [
  "import { A } from './mono-1.ts'",
  'export function helper(): number {',
  '  return 1',
  '}',
  "export const C = reg('c', A)",
  '',
].join('\n')
const SHIM_12 =
  "export { A, B } from './parts/mono-1.ts'\nexport { C, helper } from './parts/mono-2.ts'\n"
const SHIM_21 =
  "export { C, helper } from './parts/mono-2.ts'\nexport { A, B } from './parts/mono-1.ts'\n"

function verify(files: Record<string, [string | null, string | null]>): KernelMoveResult {
  const kernel = new Set(Object.keys(files))
  return verifyKernelMoveAst({
    files: new Map(Object.entries(files).map(([f, [base, head]]) => [f, { base, head }])),
    baseKernelFiles: kernel,
    headKernelFiles: kernel,
  })
}
const kinds = (r: KernelMoveResult): string[] => [...new Set(r.violations.map(v => v.kind))].sort()
const split = (shim: string, t1: string, t2: string): KernelMoveResult =>
  verify({ [F]: [BASE_F, shim], [T1]: [null, t1], [T2]: [null, t2] })

describe('verifyKernelMoveAst: ES-module effect order across a 1-to-many shim split', () => {
  it('passes an acyclic split whose DFS post-order replays the effects 1-for-1', () => {
    const ok = split(SHIM_12, T1_AB, T2_C)
    assert.deepEqual(ok.violations, [])
    assert.equal(ok.ok, true)
    // DFS, not shim statement order: mono-2 requests mono-1 first, so a/b still run before c.
    assert.deepEqual(split(SHIM_21, T1_AB, T2_C).violations, [])
  })

  it('fails closed when effects reorder across target files', () => {
    // Shim requests mono-2 first and mono-2 no longer imports mono-1: c runs before a, b.
    const t2Free =
      "export function helper(): number {\n  return 1\n}\nexport const C = reg('c', 1)\n"
    const base = BASE_F.replace("reg('c', A)", "reg('c', 1)")
    const res = verify({ [F]: [base, SHIM_21], [T1]: [null, T1_AB], [T2]: [null, t2Free] })
    assert.deepEqual(kinds(res), ['effect_reordered'])
    assert.equal(
      verify({ [F]: [base, SHIM_12], [T1]: [null, T1_AB], [T2]: [null, t2Free] }).ok,
      true,
    )
    // Swap b and c between files: [a, c, b] != [a, b, c].
    const t1AC = "export const A = reg('a')\nexport const C = reg('c', A)\n"
    const t2B = "export function helper(): number {\n  return 1\n}\nexport const B = reg('b')\n"
    const shim =
      "export { A, C } from './parts/mono-1.ts'\nexport { B, helper } from './parts/mono-2.ts'\n"
    assert.deepEqual(
      kinds(verify({ [F]: [BASE_F, shim], [T1]: [null, t1AC], [T2]: [null, t2B] })),
      ['effect_reordered'],
    )
  })

  it('fails closed when one effect token is added, dropped, or mutated', () => {
    const mutated = split(SHIM_12, T1_AB, T2_C.replace("reg('c', A)", "reg('d', A)"))
    assert.equal(mutated.ok, false)
    assert.ok(kinds(mutated).includes('effect_reordered'), kinds(mutated).join())
    const added = split(SHIM_12, `${T1_AB}reg('x')\n`, T2_C)
    assert.ok(
      kinds(added).includes('effect_reordered') && kinds(added).includes('declaration_added'),
    )
    const dropped = split(SHIM_12.replace('A, B', 'A'), "export const A = reg('a')\n", T2_C)
    assert.ok(
      kinds(dropped).includes('effect_reordered') && kinds(dropped).includes('declaration_missing'),
    )
  })

  it('fails closed on target cycles, direct non-shim importers, orphans, and top-level await', () => {
    // mono-1 <-> mono-2 cycle whose trace still matches (mono-2 carries no effects): still rejected.
    const base = BASE_F.replace("reg('a')", "reg('a', helper)").replace(
      'return 1',
      'return B ? 1 : 0',
    )
    const t1Cyclic = [
      "import { helper } from './mono-2.ts'",
      "export const A = reg('a', helper)",
      "export const B = reg('b')",
      "export const C = reg('c', A)",
      '',
    ].join('\n')
    const t2Cyclic =
      "import { B } from './mono-1.ts'\nexport function helper(): number {\n  return B ? 1 : 0\n}\n"
    const shimCyclic =
      "export { A, B, C } from './parts/mono-1.ts'\nexport { helper } from './parts/mono-2.ts'\n"
    const cyc = verify({ [F]: [base, shimCyclic], [T1]: [null, t1Cyclic], [T2]: [null, t2Cyclic] })
    assert.deepEqual(kinds(cyc), ['effect_reordered'])
    assert.ok(
      cyc.violations.some(v => v.kind === 'effect_reordered' && /import cycle/.test(v.detail)),
      JSON.stringify(cyc.violations),
    )

    const gBase = "import { C } from './mono.ts'\nexport const g = reg('g', C)\n"
    const gHead = "import { C } from './parts/mono-2.ts'\nexport const g = reg('g', C)\n"
    const shared = verify({
      [F]: [BASE_F, SHIM_12],
      [T1]: [null, T1_AB],
      [T2]: [null, T2_C],
      [G]: [gBase, gHead],
    })
    assert.ok(
      shared.violations.some(v => v.file === T2 && /requested by/.test(v.detail)),
      JSON.stringify(shared.violations),
    )
    assert.equal(
      verify({
        [F]: [BASE_F, SHIM_12],
        [T1]: [null, T1_AB],
        [T2]: [null, T2_C],
        [G]: [gBase, gBase],
      }).ok,
      true,
    )

    const orphan = verify({
      [F]: [BASE_F, "export { A, B } from './parts/mono-1.ts'\n"],
      [T1]: [null, T1_AB],
      [T2]: [null, T2_C],
    })
    assert.ok(
      orphan.violations.some(v => v.file === T2 && /no pre-existing touched file/.test(v.detail)),
    )

    const tlaBase = `${BASE_F}await reg('z')\n`
    const tla = verify({
      [F]: [tlaBase, SHIM_12],
      [T1]: [null, T1_AB],
      [T2]: [null, `${T2_C}await reg('z')\n`],
    })
    assert.ok(
      tla.violations.some(v => /top-level await/.test(v.detail)),
      JSON.stringify(tla.violations),
    )
  })

  it('treats side-effect imports as request-time events and keeps per-file reorders failing', () => {
    const swap = verify({
      [F]: [
        "import './a.ts'\nimport './b.ts'\nexport const x = 1\n",
        "import './b.ts'\nimport './a.ts'\nexport const x = 1\n",
      ],
    })
    assert.deepEqual(kinds(swap), ['effect_reordered'])
    const moved = verify({
      [F]: [`import './boot.ts'\n${BASE_F}`, `import './boot.ts'\n${SHIM_12}`],
      [T1]: [null, T1_AB],
      [T2]: [null, T2_C],
    })
    assert.deepEqual(moved.violations, [])
  })
})

// ---------------------------------------------------------------------------------------------
// Real-process codemod checks
// ---------------------------------------------------------------------------------------------

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

async function runCodemod(t: TestContext, cwd: string, args: readonly string[]) {
  return runNode(t, cwd, [SCRIPT, ...args])
}

async function runNode(t: TestContext, cwd: string, args: readonly string[]) {
  const { child } = spawnDisposable(t, process.execPath, [...args], {
    cwd,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (d: Buffer) => (stdout += d.toString()))
  child.stderr?.on('data', (d: Buffer) => (stderr += d.toString()))
  const status = await new Promise<number | null>(done => child.once('close', code => done(code)))
  return { status, stdout, stderr }
}

const pad = (name: string): string[] => [
  `export function ${name}(): string {`,
  ...Array.from({ length: 12 }, (_, i) => `  void ${i}`),
  `  return '${name}'`,
  '}',
]
// Without ordering edges, Kahn ties-by-source-order would emit `second` before `first` (which
// waits on the late `helperZ`), and bucket evaluation would replay the effects out of order.
const EFFECT_MONOLITH = [
  "import { note } from './log.ts'",
  'export const first = note(`first:${helperZ()}`)',
  "export const second = note('second')",
  ...pad('padOne'),
  'export const third = note(`third:${padOne()}`)',
  ...pad('helperZ'),
  "export const fourth = note('fourth')",
  ...pad('padTwo'),
  'export const fifth = note(`fifth:${padTwo()}`)',
  '',
].join('\n')
const LOG =
  'export const trace: string[] = []\nexport function note(s: string): string {\n  trace.push(s)\n  return s\n}\n'
const PROBE =
  "await import('./pkg/fx/big.ts')\nconst { trace } = await import('./pkg/fx/log.ts')\nconsole.log(JSON.stringify(trace))\n"

describe('verifyKernelMoveAst: grouping parens are transparent, semantics-bearing parens are not', () => {
  // `stmt` becomes the first statement of `helper` (directive-prologue position) before and after the split.
  const withStmt = (src: string, stmt: string): string =>
    src.replace('  return 1\n', `  ${stmt}\n  return 1\n`)
  const move = (body: string, moved: string): KernelMoveResult =>
    verify({
      [F]: [withStmt(BASE_F, body), SHIM_12],
      [T1]: [null, T1_AB],
      [T2]: [null, withStmt(T2_C, moved)],
    })

  it('accepts a move whose only change is a redundant grouping paren (oxfmt normalization)', () => {
    for (const [body, moved] of [
      ['const n = ((x || y)) && z', 'const n = (x || y) && z'],
      ['const m = (((x)))', 'const m = x'],
      ['const k = (a.b)()', 'const k = a.b()'],
      ['const q = (a?.b)?.c', 'const q = a?.b?.c'],
    ]) {
      assert.deepEqual(move(body!, moved!).violations, [], `${body} -> ${moved}`)
    }
  })

  it('rejects precedence, optional-chain extent, and directive-prologue changes', () => {
    for (const [body, moved] of [
      ['const n = (x || y) && z', 'const n = x || y && z'],
      ['const p = (a?.b).c', 'const p = a?.b.c'],
      ['const r = (a?.b)()', 'const r = a?.b()'],
      ['const s = (a?.b)!.c', 'const s = a?.b!.c'],
    ]) {
      assert.ok(kinds(move(body!, moved!)).includes('declaration_changed'), `${body} -> ${moved}`)
    }
    const directive = move("('use strict')", "'use strict'")
    assert.ok(kinds(directive).includes('declaration_changed'))
  })
})

describe('split-kernel-monolith preserves ES-module effect order (real process)', () => {
  it('emits buckets whose runtime evaluation replays the monolith effects 1-for-1', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'esm-effect-order-'))
    dirs.push(dir)
    mkdirSync(join(dir, 'pkg/fx'), { recursive: true })
    writeFileSync(join(dir, 'package.json'), '{"type":"module"}\n')
    writeFileSync(join(dir, 'pkg/fx/log.ts'), LOG)
    writeFileSync(join(dir, 'pkg/fx/big.ts'), EFFECT_MONOLITH)
    writeFileSync(join(dir, 'probe.mts'), PROBE)
    const before = await runNode(t, dir, ['probe.mts'])
    assert.equal(before.status, 0, before.stderr)
    const args = [
      'pkg/fx/big.ts',
      '--target-dir',
      'pkg/fx/parts',
      '--prefix',
      'big',
      '--milestone',
      'c63-w1z',
      '--max-lines',
      '20',
    ]
    const write = await runCodemod(t, dir, [...args, '--write'])
    assert.equal(write.status, 0, write.stderr)
    const summary = JSON.parse(write.stdout) as { writable: boolean; buckets: unknown[] }
    assert.equal(summary.writable, true)
    assert.ok(
      summary.buckets.length >= 3,
      `expected a multi-bucket split, got ${summary.buckets.length}`,
    )
    assert.notEqual(readFileSync(join(dir, 'pkg/fx/big.ts'), 'utf8'), EFFECT_MONOLITH)
    const afterRun = await runNode(t, dir, ['probe.mts'])
    assert.equal(afterRun.status, 0, afterRun.stderr)
    assert.deepEqual(JSON.parse(afterRun.stdout), JSON.parse(before.stdout))
    assert.deepEqual(JSON.parse(before.stdout), [
      'first:helperZ',
      'second',
      'third:padOne',
      'fourth',
      'fifth:padTwo',
    ])
  })

  it('splits a synthetic multi-declaration monolith with a clean verdict and replays its effects', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-synthetic-split-'))
    dirs.push(dir)
    const mono = syntheticMonolith()
    mkdirSync(join(dir, 'pkg/fx'), { recursive: true })
    writeFileSync(join(dir, 'package.json'), '{"type":"module"}\n')
    writeFileSync(join(dir, 'pkg/fx/log.ts'), LOG)
    writeFileSync(join(dir, 'pkg/fx/big.ts'), mono)
    writeFileSync(join(dir, 'probe.mts'), PROBE)
    const before = await runNode(t, dir, ['probe.mts'])
    assert.equal(before.status, 0, before.stderr)
    const args = ['pkg/fx/big.ts', '--target-dir', 'pkg/fx/parts', '--prefix', 'big']
    const dry = await runCodemod(t, dir, [...args, '--milestone', 'c63-w1z', '--dry-run'])
    assert.equal(dry.status, 0, dry.stderr)
    const summary = JSON.parse(dry.stdout) as {
      writable: boolean
      buckets: unknown[]
      astIdentity: { ok: boolean; violations: string[] }
    }
    assert.deepEqual(summary.astIdentity.violations, [])
    assert.equal(summary.astIdentity.ok, true)
    assert.equal(summary.writable, true)
    assert.ok(summary.buckets.length >= 2, `expected >= 2 buckets, got ${summary.buckets.length}`)
    assert.equal(readFileSync(join(dir, 'pkg/fx/big.ts'), 'utf8'), mono, '--dry-run writes nothing')
    const write = await runCodemod(t, dir, [...args, '--milestone', 'c63-w1z', '--write'])
    assert.equal(write.status, 0, write.stderr)
    const afterRun = await runNode(t, dir, ['probe.mts'])
    assert.equal(afterRun.status, 0, afterRun.stderr)
    assert.deepEqual(JSON.parse(afterRun.stdout), JSON.parse(before.stdout))
    assert.equal((JSON.parse(before.stdout) as string[]).length, 9)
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

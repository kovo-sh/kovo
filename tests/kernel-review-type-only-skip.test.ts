/**
 * R3-05 fail-closed emit-equivalence exemptions (`scripts/lib/kernel-emit-equivalence.ts` +
 * `scripts/lib/kernel-dead-export-refs.ts`): paired SKIP vs REQUIRE REVIEW base/head cases, plus the real
 * `check-kernel-review.ts` CLI end to end against a temp git repo.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  classifyKernelEmitPair,
  emitCompilerOptions,
  type KernelEmitClass,
} from '../scripts/lib/kernel-emit-equivalence.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const KERNEL_REVIEW_CLI = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const TSCONFIG = readFileSync(join(REPO_ROOT, 'tsconfig.json'), 'utf8')
const K = 'src/server/kernel/alpha.ts'

const opts = emitCompilerOptions(TSCONFIG)
assert.ok(opts.ok)

const BASE = [
  "import type { Shape } from './shape.ts'",
  "import { gate } from './gate.ts'",
  'export interface Probe {',
  '  id: string',
  '}',
  "export const MODE = 'strict'",
  'export function isProbe(v: unknown): v is Probe {',
  "  return typeof v === 'object' && v !== null && 'id' in v",
  '}',
  'export function check(p: Probe | Shape): boolean {',
  '  return gate(p)',
  '}',
  'export function unusedHelper(n: number): number {',
  '  return n + 1',
  '}',
  '',
].join('\n')

const edit = (from: string, to: string, base = BASE): string => {
  assert.ok(base.includes(from), `fixture anchor missing: ${from}`)
  return base.replace(from, to)
}
const WITHOUT_HELPER = edit(
  'export function unusedHelper(n: number): number {\n  return n + 1\n}\n',
  '',
)

function classify(
  base: string,
  head: string,
  extraTree: Record<string, string> = {},
): KernelEmitClass {
  const tree = new Map<string, string>([
    [K, head],
    ['src/server/kernel/gate.ts', 'export const gate = (x: unknown) => !!x\n'],
    ...Object.entries(extraTree),
  ])
  return classifyKernelEmitPair({
    file: K,
    base,
    head,
    options: opts.ok ? opts.value : {},
    headTree: () => ({ ok: true, value: tree }),
  })
}

const SKIP_CASES: Array<[string, string, KernelEmitClass['kind'], Record<string, string>?]> = [
  [
    'interface field added',
    edit('  id: string\n', '  id: string\n  label?: string\n'),
    'type-only',
  ],
  ['`import type` added', `import type { Extra } from './extra.ts'\n${BASE}`, 'type-only'],
  ['annotation narrowed', edit('check(p: Probe | Shape)', 'check(p: Probe)'), 'type-only'],
  [
    '`satisfies` clause added alone',
    edit("MODE = 'strict'", "MODE = 'strict' satisfies string"),
    'type-only',
  ],
  ['generic argument added', edit('return gate(p)', 'return gate<Probe>(p)'), 'type-only'],
  [
    'dead exported helper with 0 references removed',
    WITHOUT_HELPER,
    'dead-export',
    {
      'tests/other.test.ts':
        "import { check } from '../src/server/kernel/alpha.ts'\nconst unusedHelper = 1\ncheck({ id: String(unusedHelper) })\n",
    },
  ],
  [
    'dead export removed; a static guard reads the kernel source as text (no loader)',
    WITHOUT_HELPER,
    'dead-export',
    {
      'tests/guard.test.ts':
        "import { readFileSync } from 'node:fs'\nreadFileSync('src/server/kernel/alpha.ts', 'utf8')\n",
      'src/server/boundary/browser/launch.ts': 'export const pw = (name: string) => import(name)\n',
    },
  ],
]

const SELF_REF_BASE = edit('return gate(p)', 'return gate(p) && unusedHelper(1) > 0')
type ReviewCase = {
  name: string
  head: string
  base?: string
  tree?: Record<string, string>
  why?: string
}
const REVIEW_CASES: ReviewCase[] = [
  {
    name: 'unreferenced export removed whose initializer runs a call at load',
    base: `${BASE}export const REGISTERED = gate('probe')\n`,
    head: BASE,
    why: 'removed variable initializer is not provably side-effect free',
  },
  {
    name: 'unreferenced export removed whose object literal spreads (getter side effect)',
    base: `${BASE}export const MERGED = { ...{ id: 'x' } }\n`,
    head: BASE,
    why: 'removed variable initializer is not provably side-effect free',
  },
  {
    name: 'unreferenced class export removed',
    base: `${BASE}export class Dead {\n  static x = gate(1)\n}\n`,
    head: BASE,
    why: 'class removal is not provably side-effect free',
  },
  {
    name: 'unreferenced enum export removed whose member initializer calls',
    base: `${BASE}export enum Lvl {\n  A = gate(1) ? 1 : 0,\n}\n`,
    head: BASE,
    why: 'removed enum member initializer is not provably side-effect free',
  },
  {
    name: '`enum` member added',
    head: edit('export interface Probe', 'export enum Level { A, B }\nexport interface Probe'),
  },
  {
    name: '`as const` changing the emitted literal',
    head: edit("MODE = 'strict'", "MODE = 'lenient' as const"),
  },
  {
    name: 'value import replacing a type import',
    head: edit('import type { Shape }', 'import { Shape }'),
  },
  {
    name: 'type guard function body changed',
    head: edit("&& 'id' in v", "&& 'id' in v && 'kind' in v"),
  },
  {
    name: 'dead export removed but referenced from a test',
    head: WITHOUT_HELPER,
    tree: {
      'tests/alpha.test.ts':
        "import { unusedHelper } from '../src/server/kernel/alpha.ts'\nunusedHelper(1)\n",
    },
    why: 'still referenced at tests/alpha.test.ts:1',
  },
  {
    name: 'dead export removed but referenced via an aliased import from a .mjs script',
    head: WITHOUT_HELPER,
    tree: {
      'scripts/use.mjs':
        "import { unusedHelper as h } from '../src/server/kernel/alpha.ts'\nh(2)\n",
    },
    why: 'still referenced at scripts/use.mjs:1',
  },
  {
    name: 'dead export removed but referenced from its own file',
    base: SELF_REF_BASE,
    head: edit(
      'export function unusedHelper(n: number): number {\n  return n + 1\n}\n',
      '',
      SELF_REF_BASE,
    ),
    why: `still referenced at ${K}:11`,
  },
  {
    name: 'dead export removed but the file is `export *`-re-exported',
    head: WITHOUT_HELPER,
    tree: { 'src/server/kernel/index.ts': "export * from './alpha.ts'\n" },
    why: 'namespace-shaped access',
  },
  {
    name: 'dead export removed but the module is namespace-imported and indexed',
    head: WITHOUT_HELPER,
    tree: {
      'tests/ns.test.ts':
        "import * as k from '../src/server/kernel/alpha.ts'\nconst n = 'unused' + 'Helper'\n(k as any)[n]\n",
    },
    why: 'namespace-shaped access',
  },
  {
    name: 'dead export removed but the module is loaded by a computed specifier',
    head: WITHOUT_HELPER,
    tree: { 'scripts/load.ts': "const rel = 'src/server/kernel/alpha.ts'\nawait import(rel)\n" },
    why: 'scripts/load.ts names the kernel module path and reaches a computed module load at scripts/load.ts:2',
  },
  {
    name: 'dead export removed but a test passes its path to a computed-load helper module',
    head: WITHOUT_HELPER,
    tree: {
      'tests/helpers/load.ts': 'export const load = (rel: string) => import(rel)\n',
      'tests/use.test.ts':
        "import { load } from './helpers/load.ts'\nawait load('src/server/kernel/alpha.ts')\n",
    },
    why: 'reaches a computed module load at tests/helpers/load.ts:1',
  },
  {
    name: 'dead export removed but product runtime has a computed module load',
    head: WITHOUT_HELPER,
    tree: { 'src/server/plugins.ts': 'export const loadPlugin = (spec: string) => import(spec)\n' },
    why: 'src/server/plugins.ts:1: computed module load in product runtime',
  },
  {
    name: 'dead export removed but an importer of the name cannot be resolved',
    head: WITHOUT_HELPER,
    tree: { 'tests/pkg.test.ts': "import { unusedHelper } from 'kovo/kernel'\nunusedHelper(3)\n" },
    why: "cannot resolve 'kovo/kernel'",
  },
  {
    name: '`satisfies` added alongside a runtime change',
    head: edit("MODE = 'strict'", "MODE = 'relaxed' satisfies string"),
  },
  {
    name: 'decorator added',
    head: edit('export function check', 'class Box { @gate run() {} }\nexport function check'),
  },
  {
    name: 'parse failure on the head side',
    head: edit('  return n + 1\n', '  return n +\n'),
    why: 'head: TS',
  },
  {
    name: 'parse failure on the base side',
    base: `${BASE}export const = (\n`,
    head: BASE,
    why: 'base: TS',
  },
  {
    name: 'parameter property added',
    head: `${BASE}export class Holder { constructor(private readonly n: number) {} }\n`,
  },
]

describe('emit-equivalence exemption table', () => {
  for (const [name, head, kind, extra] of SKIP_CASES) {
    test(`SKIP: ${name}`, () => {
      const c = classify(BASE, head, extra)
      assert.equal(c.kind, kind, c.kind === 'behavioral' ? c.reason : '')
      if (c.kind === 'dead-export') assert.deepEqual(c.exports, ['unusedHelper'])
    })
  }
  for (const { name, head, base = BASE, tree, why } of REVIEW_CASES) {
    test(`REQUIRE REVIEW: ${name}`, () => {
      const c = classify(base, head, tree)
      assert.equal(c.kind, 'behavioral')
      if (c.kind === 'behavioral') assert.ok(c.reason.includes(why ?? 'emitted JS'), c.reason)
    })
  }
  test('SKIP: unreferenced exports with load-time-pure initializers removed', () => {
    const pure =
      "export const LIMIT = -5 as const\nexport const TABLE = { a: [1, 'b'], f: () => gate(1) }\n"
    const c = classify(`${BASE}${pure}export enum Mode {\n  A = 1,\n  B,\n}\n`, BASE)
    assert.equal(c.kind, 'dead-export', c.kind === 'behavioral' ? c.reason : '')
    if (c.kind === 'dead-export') assert.deepEqual(c.exports.sort(), ['LIMIT', 'Mode', 'TABLE'])
  })
})

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-emit-eq-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

describe('check-kernel-review CLI wiring (real git, real process)', () => {
  test('type-only + dead-export files skip review; a behavioral sibling still requires Reviewed-by', t => {
    const repo = tmp(t)
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(repo, rel)), { recursive: true })
      writeFileSync(join(repo, rel), text)
    }
    const BETA = 'src/server/kernel/beta.ts'
    const GAMMA = 'src/server/kernel/gamma.ts'
    git('init', '-q', '-b', 'main')
    git('config', 'user.email', 'emit-eq@example.invalid')
    git('config', 'user.name', 'Emit Eq Tester')
    write('tsconfig.json', TSCONFIG)
    write(
      'scripts/kernel-manifest.json',
      `${JSON.stringify({ version: 1, files: [K, BETA, GAMMA] })}\n`,
    )
    write('src/server/kernel/gate.ts', 'export const gate = (x: unknown) => !!x\n')
    write(K, BASE)
    write(BETA, BASE)
    write(GAMMA, 'export function gamma(n: number): boolean {\n  return n > 0\n}\n')
    git('add', '.')
    git('commit', '-q', '-m', 'init')
    git('checkout', '-q', '-b', 'feat')
    write(K, edit('  id: string\n', '  id: string\n  label?: string\n'))
    write(BETA, WITHOUT_HELPER)
    git('commit', '-qam', 'types: widen Probe; drop dead helper')

    const run = () =>
      spawnSync(process.execPath, [KERNEL_REVIEW_CLI, '--root', repo, '--base', 'main', '--json'], {
        encoding: 'utf8',
      })
    const skip = run()
    assert.equal(skip.status, 0, skip.stderr)
    const res = JSON.parse(skip.stdout)
    assert.deepEqual(res.typeOnlyEquivalentFiles, [K])
    assert.deepEqual(res.deadExportDeletions, [{ file: BETA, exports: ['unusedHelper'] }])
    assert.deepEqual(res.kernelFilesTouched, [])
    const text = spawnSync(
      process.execPath,
      [KERNEL_REVIEW_CLI, '--root', repo, '--base', 'main'],
      { encoding: 'utf8' },
    )
    assert.match(text.stdout, /type-only emit-equivalent.*dead-export deletion.*no review required/)
    assert.match(text.stdout, /beta\.ts \(unusedHelper\)/)

    write(GAMMA, 'export function gamma(n: number): boolean {\n  return n >= 0\n}\n')
    git('commit', '-qam', 'feat: widen gamma')
    const review = run()
    assert.equal(review.status, 1)
    const gated = JSON.parse(review.stdout)
    assert.deepEqual(gated.kernelFilesTouched, [GAMMA])
    assert.deepEqual(gated.typeOnlyEquivalentFiles, [K])
    assert.equal(gated.emitEquivalenceFailures?.[0]?.file, GAMMA)
    const failText = spawnSync(
      process.execPath,
      [KERNEL_REVIEW_CLI, '--root', repo, '--base', 'main'],
      {
        encoding: 'utf8',
      },
    )
    assert.match(
      failText.stderr,
      /not emit-exempt, src\/server\/kernel\/gamma\.ts: type-only: emitted JS/,
    )
  })
})

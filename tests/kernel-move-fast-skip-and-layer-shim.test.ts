/**
 * C63-SPLIT-ACCEL-5: (1) `kovo-dispatch` skips the LLM R3-05 review ONLY for an AST-verified pure `Kernel-move:`
 * (the real `check-kernel-review.ts --json` verdict, spawned as a real process over a hermetic git fixture); a
 * malformed trailer, a 1-token behavioral edit, or a demotion falls through to the full review fail-closed.
 * (2) `check-layer-boundaries.ts` treats a validated `liveShimUntil` split as one conserved group: the pure shim's
 * forwarding edges and intra-split sibling edges skip the k3 peer / upward sublayer findings and the split pools into
 * `from`'s baselined file SCC, while non-split peer imports, intra-split upward imports, brand-new cycles, an impure
 * shim, or a retired (`liveShimUntil`-less) ledger still fail closed.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync as nodeSpawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { checkLayerBoundaries } from '../scripts/check-layer-boundaries.ts'
import { loadLayerMap } from '../scripts/lib/layer-map.ts'

const REPO = join(import.meta.dirname, '..')
type ChainResult = { ok: boolean; skipped?: boolean; kernelFiles?: string[] }
const { runKernelReviewChain } = (await import(
  new URL('../scripts/lib/kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as { runKernelReviewChain: (job: object, deps: object) => ChainResult }
const { KOVO_GATE_BASE_REF: _gateBase, ...BASE_ENV } = process.env
const GIT_ENV = {
  ...BASE_ENV,
  GIT_AUTHOR_NAME: 'Split Tester',
  GIT_AUTHOR_EMAIL: 'split-test@example.invalid',
  GIT_COMMITTER_NAME: 'Split Tester',
  GIT_COMMITTER_EMAIL: 'split-test@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
}
const savedGateBase = process.env.KOVO_GATE_BASE_REF
delete process.env.KOVO_GATE_BASE_REF
after(() => {
  if (savedGateBase !== undefined) process.env.KOVO_GATE_BASE_REF = savedGateBase
})

function tempRoot(t: TestContext, prefix: string): string {
  const root = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
}

// ---------------------------------------------------------------------------------------------
// 1. kovo-dispatch: AST-verified `Kernel-move:` fast skip
// ---------------------------------------------------------------------------------------------

const A = 'src/server/a.ts'
const B = 'src/server/b.ts'
const C = 'src/server/c.ts'
const BASE_A = [
  "import { threshold } from './limits.ts'",
  'export function isOverThreshold(score: number): boolean {',
  '  return score >= threshold',
  '}',
  'export function verifySampleReceipt(score: number): boolean {',
  '  return isOverThreshold(score)',
  '}',
  '',
].join('\n')
const HEAD_A = [
  "import { isOverThreshold } from './b.ts'",
  "export { isOverThreshold } from './b.ts'",
  'export function verifySampleReceipt(score: number): boolean {',
  '  return isOverThreshold(score)',
  '}',
  '',
].join('\n')
const BASE_B = 'export const unrelated = 7\n'
const headB = (op = '>=') =>
  [
    "import { threshold } from './limits.ts'",
    'export const unrelated = 7',
    'export function isOverThreshold(score: number): boolean {',
    `  return score ${op} threshold`,
    '}',
    '',
  ].join('\n')
const manifestJson = (files: string[]) =>
  `${JSON.stringify({ version: 1, generator: 'scripts/gen-kernel-manifest.ts', files, entries: [] }, null, 2)}\n`

function kernelMoveRepo(t: TestContext) {
  const repo = tempRoot(t, 'kmove-skip-')
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'commit.gpgsign=false', ...args], {
      cwd: repo,
      env: GIT_ENV,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
  git('init', '-q', '-b', 'main')
  writeFiles(repo, {
    'scripts/kernel-manifest.json': manifestJson([A, B]),
    [A]: BASE_A,
    [B]: BASE_B,
    'src/server/limits.ts': 'export const threshold = 3\n',
  })
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const branch = (name: string, trailer: string, files: Record<string, string>) => {
    git('checkout', '-q', '-b', name, 'main')
    writeFiles(repo, files)
    git('add', '-A')
    git('commit', '-q', '-m', `refactor(kernel): move helper\n\n${trailer}\n`)
  }
  return { repo, branch }
}

const FULL_REVIEW = 'FULL_REVIEW_PATH'

/**
 * Run the real chain: git and the real `check-kernel-review.ts` (pinned to the fixture via `--root`) run as real
 * processes; format-equivalence reports "behavioral" (a move is never format-equivalent). The first spawn past the
 * skip decision (the overlap head read, `git rev-parse`) is the full LLM review path: it throws `FULL_REVIEW_PATH`.
 */
function runChain(repo: string, stream: string) {
  const lines: string[] = []
  let checked = false
  const spawnSync = (cmd: string, args: string[], o: { cwd?: string } = {}) => {
    if (cmd === 'git' && args.includes('rev-parse'))
      throw new Error(`${FULL_REVIEW}: ${cmd} ${args.join(' ')}`)
    if (cmd === 'git') return nodeSpawnSync(cmd, args, { ...o, env: GIT_ENV, encoding: 'utf8' })
    if (args[0] === 'scripts/lib/kernel-format-equivalence.ts')
      return { status: 1, stdout: '{"formatEquivalent":[],"behavioral":["x"]}', stderr: '' }
    if (args[0] === 'scripts/check-kernel-review.ts') {
      checked = true
      const script = join(REPO, 'scripts/check-kernel-review.ts')
      const argv = [script, ...args.slice(1), '--root', o.cwd!]
      return nodeSpawnSync(process.execPath, argv, { cwd: o.cwd, env: GIT_ENV, encoding: 'utf8' })
    }
    throw new Error(`unexpected spawn ${cmd} ${args.join(' ')}`)
  }
  const job = {
    stream,
    branch: stream,
    localWorktree: repo,
    autoMerge: true,
    kernelLane: true,
  }
  const deps = {
    repoRoot: repo,
    env: GIT_ENV,
    say: (l: string) => lines.push(l),
    spawnSync,
    exists: () => true,
  }
  return { run: () => runKernelReviewChain(job, deps), lines, wasChecked: () => checked }
}

describe('kovo-dispatch Kernel-move fast skip', () => {
  test('valid single-token Kernel-move + clean AST move skips the LLM review', t => {
    const { repo, branch } = kernelMoveRepo(t)
    branch('pure', 'Kernel-move: C63-SPLIT-7', { [A]: HEAD_A, [B]: headB() })
    const chain = runChain(repo, 'pure')
    const res = chain.run()
    assert.equal(res.ok, true)
    assert.equal(res.skipped, true)
    assert.deepEqual(res.kernelFiles, [A, B])
    assert.ok(chain.wasChecked())
    assert.ok(
      chain.lines.includes(
        '[kovo-dispatch] KERNEL_REVIEW_SKIP job=pure (AST-verified pure Kernel-move: C63-SPLIT-7)',
      ),
      chain.lines.join('\n'),
    )
  })

  for (const [name, trailer, files] of [
    ['malformed', 'Kernel-move: !', { [A]: HEAD_A, [B]: headB() }],
    ['tweak', 'Kernel-move: C63-SPLIT-7', { [A]: HEAD_A, [B]: headB('>') }],
    [
      'demote',
      'Kernel-move: C63-SPLIT-7',
      { [A]: HEAD_A.replaceAll("'./b.ts'", "'./c.ts'"), [C]: headB() },
    ],
    ['absent', 'Author-model: anthropic-claude/claude-opus-5-5', { [A]: HEAD_A, [B]: headB() }],
  ] as const) {
    test(`${name}: falls through to the full LLM review fail-closed`, t => {
      const { repo, branch } = kernelMoveRepo(t)
      branch(name, trailer, files)
      const chain = runChain(repo, name)
      assert.throws(() => chain.run(), new RegExp(FULL_REVIEW))
      // No trailer: the move lane is impossible, so the checker is never spawned before the review.
      assert.equal(chain.wasChecked(), name !== 'absent')
      assert.ok(!chain.lines.some(l => l.includes('KERNEL_REVIEW_SKIP')), chain.lines.join('\n'))
    })
  }
})

// ---------------------------------------------------------------------------------------------
// 2. check-layer-boundaries: live-shim split conserved identity
// ---------------------------------------------------------------------------------------------

const KERNEL = 'src/server/kernel'
const FROM = 'src/server/fam.ts'
const FAM_A = `${KERNEL}/oracles/family-a.ts`
const FAM_B = `${KERNEL}/oracles/family-b.ts`
const FAM_R = `${KERNEL}/receipts/family-r.ts`
const OTHER = `${KERNEL}/oracles/other.ts`
const HELPER = `${KERNEL}/support/helper.ts`
const SHIM = [FAM_A, FAM_B, FAM_R]
  .map(p => `export * from './${p.slice('src/server/'.length)}'`)
  .join('\n')

const splitEntry = (to: string, live: boolean) => ({
  from: FROM,
  to,
  wave: 'W5',
  shimExpiresWave: 'W9',
  kind: 'split',
  ...(live ? { liveShimUntil: 'c63-w9z' } : {}),
})

function layerFixture(t: TestContext) {
  const root = tempRoot(t, 'live-split-layers-')
  const map = {
    ...loadLayerMap(join(REPO, 'scripts/layer-map.json')),
    layers: {
      kernel: {
        rank: 2,
        globs: [`${KERNEL}/**`],
        fileAcyclic: true,
        sublayers: {
          k2: { rank: 2, globs: [`${KERNEL}/support/**`] },
          k3: { rank: 3, globs: [`${KERNEL}/oracles/**`, FROM], forbidPeerOracleImports: true },
          k4: { rank: 4, globs: [`${KERNEL}/receipts/**`] },
        },
      },
    },
    allow: { kernel: { value: ['kernel'], typeOnly: [] } },
    legacyAssign: { [FROM]: 'kernel' },
  }
  writeFiles(root, {
    'scripts/layer-map.json': JSON.stringify(map),
    'scripts/layer-baseline.json': JSON.stringify({
      version: 1,
      forbiddenEdges: [],
      layerCycles: [],
      cycleEdges: [],
    }),
    // Pre-split: the k3 monolith sits in a baselined file SCC with a k2 helper (baselined upward type import).
    [FROM]: [
      "import { h } from './kernel/support/helper.ts'",
      'export type T = number',
      'export const A = () => h()',
      'export const B = () => A()',
      'export const R = () => B()',
      '',
    ].join('\n'),
    [HELPER]: "import type { T } from '../../fam.ts'\nexport const h = (): T => 1\n",
    [OTHER]: 'export const O = 1\n',
  })
  const boot = checkLayerBoundaries({ rootDir: root, writeBaseline: true })
  assert.ok(boot.wroteFileBaseline, JSON.stringify(boot.violations))
  assert.deepEqual(boot.fileSccMembers, [[FROM, HELPER]])
  return {
    root,
    split(o: { live?: boolean; shim?: string; famB?: string; other?: string } = {}) {
      const famB = o.famB ?? "import { A } from './family-a.ts'\nexport const B = () => A()\n"
      writeFiles(root, {
        [FROM]: `${o.shim ?? SHIM}\n`,
        [FAM_A]:
          "import { h } from '../support/helper.ts'\nexport type T = number\nexport const A = () => h()\n",
        [FAM_B]: famB,
        [FAM_R]: 'export const R = () => 1\n',
        [OTHER]: o.other ?? 'export const O = 1\n',
        'scripts/path-moves.json': JSON.stringify({
          version: 1,
          moves: [FAM_A, FAM_B, FAM_R].map(to => splitEntry(to, o.live ?? true)),
        }),
      })
      return checkLayerBoundaries({ rootDir: root })
    },
  }
}

const kindsOf = (r: ReturnType<typeof checkLayerBoundaries>) =>
  r.violations.map(v => `${v.kind} ${v.file}`).sort()

describe('check-layer-boundaries live-shim split conserved identity', () => {
  test('active split: shim + intra-split sibling edges are exempt and the cycle pools into the baselined SCC', t => {
    const f = layerFixture(t)
    const r = f.split()
    assert.equal(r.ok, true, JSON.stringify(r.violations, null, 2))
    assert.deepEqual(r.fileSccMembers, [[FROM, FAM_A, FAM_B, HELPER].sort()])
    assert.ok(
      r.warnings.includes(`live-shim split ${FROM}: 4 conserved sublayer import(s) exempt`),
      r.warnings.join('\n'),
    )
  })

  test('a peer import outside the split and an intra-split upward import still fail closed', t => {
    const f = layerFixture(t)
    const r = f.split({
      famB: [
        "import { A } from './family-a.ts'",
        "import { O } from './other.ts'",
        "import { R } from '../receipts/family-r.ts'",
        'export const B = () => A() + O + R()',
        '',
      ].join('\n'),
    })
    assert.equal(r.ok, false)
    assert.deepEqual(kindsOf(r), [`peer-oracle-import ${FAM_B}`, `upward-sublayer-import ${FAM_B}`])
    assert.match(
      r.violations.find(v => v.kind === 'peer-oracle-import')!.detail,
      /from 'src\/server\/kernel\/oracles\/other\.ts'$/,
    )
  })

  test('a brand-new cycle outside the split group is never pooled', t => {
    const f = layerFixture(t)
    const r = f.split({
      famB: "import { A } from './family-a.ts'\nimport { O } from './other.ts'\nexport const B = () => A() + O\n",
      other:
        "import type { B } from './family-b.ts'\nexport const O = 1\nexport type OB = typeof B\n",
    })
    assert.equal(r.ok, false)
    assert.deepEqual(kindsOf(r), [
      `file-cycle ${FROM}`,
      `peer-oracle-import ${FAM_B}`,
      `peer-oracle-import ${OTHER}`,
    ])
    assert.ok(
      r.fileSccMembers.some(scc => scc.includes(OTHER) && scc.includes(FROM)),
      'other.ts joined the slot SCC',
    )
  })

  test('a retired (liveShimUntil-less) split or an impure shim earns no exemption', t => {
    const retired = layerFixture(t).split({ live: false })
    assert.equal(retired.ok, false)
    assert.deepEqual(
      kindsOf(retired).filter(k => k.startsWith('peer-oracle-import')),
      [`peer-oracle-import ${FROM}`, `peer-oracle-import ${FROM}`, `peer-oracle-import ${FAM_B}`],
    )
    const impure = layerFixture(t).split({ shim: `${SHIM}\nexport const extra = 1` })
    assert.equal(impure.ok, false)
    assert.ok(kindsOf(impure).includes(`peer-oracle-import ${FAM_B}`), kindsOf(impure).join('\n'))
  })
})

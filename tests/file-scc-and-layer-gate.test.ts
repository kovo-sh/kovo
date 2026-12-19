import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { checkLayerBoundaries } from '../scripts/check-layer-boundaries.ts'
import type { LayerBoundaryReport } from '../scripts/check-layer-boundaries.ts'
import { FILE_CYCLE_BASELINE, fileSccs } from '../scripts/lib/file-scc.ts'
import { loadLayerMap, validateLayerMap } from '../scripts/lib/layer-map.ts'

const REPO = join(import.meta.dirname, '..')
const KERNEL = 'src/server/kernel'
const IR = `${KERNEL}/ir`
const ORACLES = `${KERNEL}/oracles`
const PROTOCOL = 'src/server/protocol'
const HOST_FACT_LOG = 'src/server/host-fact-log.ts'

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'file-scc-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const put = (path: string, contents: string) => {
    const absolute = join(root, path)
    mkdirSync(dirname(absolute), { recursive: true })
    writeFileSync(absolute, contents)
  }
  const config = {
    ...loadLayerMap(join(REPO, 'scripts/layer-map.json')),
    layers: {
      core: {
        rank: 1,
        globs: ['src/server/core/**', `${PROTOCOL}/**`],
        fileAcyclic: true,
        fileAcyclicGlobs: [`${PROTOCOL}/**`],
      },
      kernel: {
        rank: 2,
        globs: [`${KERNEL}/**`],
        fileAcyclic: true,
        forbidDeclareModule: [`${KERNEL}/**`, HOST_FACT_LOG],
        sublayers: {
          k0: { rank: 0, globs: [`${IR}/**`] },
          k1: { rank: 1, globs: [HOST_FACT_LOG] },
          k3: { rank: 3, globs: [`${ORACLES}/**`], forbidPeerOracleImports: true },
        },
      },
      storage: { rank: 3, globs: ['src/server/storage/**'] },
    },
    allow: {
      core: { value: ['core'], typeOnly: [] },
      kernel: { value: ['core', 'kernel'], typeOnly: [] },
      storage: { value: ['storage'], typeOnly: [] },
    },
    legacyAssign: { [HOST_FACT_LOG]: 'kernel' },
  }
  const saveConfig = () => put('scripts/layer-map.json', JSON.stringify(config))
  saveConfig()
  const run = (writeBaseline = false) => checkLayerBoundaries({ rootDir: root, writeBaseline })
  const bootstrap = () => assert.ok(run(true).wroteFileBaseline)
  return { root, put, config, saveConfig, run, bootstrap }
}

test('Tarjan reports deterministic disjoint member sets, including self-loops', () => {
  const edges = [
    ['b', 'c'],
    ['c', 'a'],
    ['a', 'b'],
    ['a', 'leaf'],
    ['c', 'b'],
    ['d', 'e'],
    ['e', 'd'],
    ['e', 'a'],
    ['self', 'self'],
    ['root', 'd'],
    ['b', 'c'],
  ] as const
  const expected = [['a', 'b', 'c'], ['d', 'e'], ['self']]
  assert.deepEqual(fileSccs(edges), expected)
  assert.deepEqual(fileSccs([...edges].reverse()), expected)
  assert.deepEqual(fileSccs([]), [])
})

test('file SCCs include type imports, re-exports, dynamic imports and protocol cycles', t => {
  const f = fixture(t)
  f.bootstrap()
  f.put('tsconfig.json', JSON.stringify({ compilerOptions: { paths: { '@ir/*': [`./${IR}/*`] } } }))
  f.put(`${IR}/a.ts`, "import type { B } from '@ir/b.js'\nexport type A = B")
  f.put(`${IR}/b.ts`, "import type { A } from './a.ts'\nexport interface B { next: A }")
  f.put(`${IR}/self.ts`, "export type Self = import('./self.ts').Self")
  f.put(`${PROTOCOL}/a.ts`, "export * from './b.ts'")
  f.put(`${PROTOCOL}/b.ts`, "export { f } from '../core/c.ts'")
  f.put('src/server/core/c.ts', 'export const f = () => import(`../protocol/a.ts`)')
  for (const layer of ['core', 'storage']) {
    f.put(`src/server/${layer}/ignored-a.ts`, "export * from './ignored-b.ts'")
    f.put(`src/server/${layer}/ignored-b.ts`, "export * from './ignored-a.ts'")
  }

  const result = f.run()
  assert.equal(result.ok, false)
  assert.equal(result.intraLayerFileSccs, 3)
  assert.deepEqual(result.fileSccMembers, [
    ['src/server/core/c.ts', `${PROTOCOL}/a.ts`, `${PROTOCOL}/b.ts`],
    [`${IR}/a.ts`, `${IR}/b.ts`],
    [`${IR}/self.ts`],
  ])
  assert.deepEqual(
    result.violations.map(v => v.kind),
    ['file-cycle', 'file-cycle', 'file-cycle'],
  )
  assert.deepEqual(result.forbiddenEdges, [])
})

test('file SCC baseline can shrink but cannot add, grow, split, or restore SCC members', t => {
  const f = fixture(t)
  for (const [from, to] of [
    ['a', 'b'],
    ['b', 'c'],
    ['c', 'a'],
  ] as const)
    f.put(`${IR}/${from}.ts`, `export * from './${to}.ts'`)
  f.bootstrap()
  assert.equal(f.run().ok, true)
  const path = join(f.root, FILE_CYCLE_BASELINE)
  const original = readFileSync(path, 'utf8')

  f.put(`${IR}/b.ts`, "export * from './c.ts'\nexport * from './d.ts'")
  f.put(`${IR}/d.ts`, "export * from './a.ts'")
  const update = () =>
    checkLayerBoundaries({
      rootDir: f.root,
      writeBaseline: true,
      allowAdd: true,
      allowCycleAdd: true,
    })
  assert.deepEqual(
    update().violations.map(v => v.kind),
    ['file-cycle'],
  )
  assert.equal(readFileSync(path, 'utf8'), original)

  f.put(`${IR}/d.ts`, "export * from './d.ts'")
  f.put(`${IR}/b.ts`, "export * from './c.ts'")
  assert.deepEqual(
    update().violations.map(v => v.file),
    [`${IR}/d.ts`],
  )
  assert.equal(readFileSync(path, 'utf8'), original)

  f.put(`${IR}/b.ts`, "export * from './a.ts'")
  f.put(`${IR}/c.ts`, "export * from './c.ts'")
  f.put(`${IR}/d.ts`, 'export {}')
  assert.deepEqual(
    update().violations.map(v => v.file),
    [`${IR}/c.ts`],
  )
  assert.equal(readFileSync(path, 'utf8'), original)

  f.put(`${IR}/c.ts`, 'export {}')
  assert.equal(f.run().staleFileBaselineEntries, 1)
  assert.equal(update().wroteFileBaseline, path)
  assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')).fileSccs, [[`${IR}/a.ts`, `${IR}/b.ts`]])
  f.put(`${IR}/b.ts`, "export * from './c.ts'")
  f.put(`${IR}/c.ts`, "export * from './a.ts'")
  assert.deepEqual(
    update().violations.map(v => v.kind),
    ['file-cycle'],
  )

  const malformed = JSON.parse(original)
  malformed.fileSccs.push([`${IR}/a.ts`])
  f.put(FILE_CYCLE_BASELINE, JSON.stringify(malformed))
  assert.throws(() => f.run(), /duplicate SCC member/)
})

test('every strict kernel file must match exactly one sublayer glob', t => {
  const f = fixture(t)
  f.bootstrap()
  f.config.layers.kernel.sublayers.k0.globs.push(`${IR}/overlap.ts`)
  f.config.layers.kernel.sublayers.k1.globs.push(`${IR}/overlap.ts`)
  f.saveConfig()
  f.put(`${KERNEL}/unranked.ts`, 'export {}')
  f.put(`${IR}/overlap.ts`, 'export {}')
  f.put(`${IR}/ok.ts`, 'export {}')
  const violations = f.run().violations
  assert.deepEqual(
    violations.map(v => [v.kind, v.file]),
    [
      ['sublayer-assignment', `${IR}/overlap.ts`],
      ['sublayer-assignment', `${KERNEL}/unranked.ts`],
    ],
  )
  assert.match(violations[0]!.detail, /matched 3/)
  assert.match(violations[1]!.detail, /matched 0/)
  assert.equal(f.run(true).wroteFileBaseline, undefined)

  const misplaced = `${IR}/misplaced.ts`
  Object.assign(f.config.legacyAssign, { [misplaced]: 'core' })
  f.saveConfig()
  f.put(misplaced, 'export {}')
  assert.match(f.run().violations.find(v => v.file === misplaced)?.detail ?? '', /resolves to core/)

  const { kernel } = f.config.layers
  assert.match(
    validateLayerMap({
      ...f.config,
      layers: { ...f.config.layers, kernel: { ...kernel, fileAcyclic: false } },
    }).join('\n'),
    /require fileAcyclic: true/,
  )
})

test('oracles can import lower sublayers, and direct peers and upward imports fail', t => {
  const f = fixture(t)
  f.bootstrap()
  f.put(`${IR}/a.ts`, 'export interface Model {}')
  f.put(`${ORACLES}/a.ts`, "export type { Model } from '../ir/a.ts'")
  f.put(`${ORACLES}/b.ts`, 'export interface B {}')
  assert.equal(f.run().ok, true)

  f.put(`${IR}/a.ts`, "export type { B } from '../oracles/b.ts'\nexport interface Model {}")
  f.put(`${ORACLES}/a.ts`, "import type { B } from './b.ts'\nexport type A = B")
  assert.deepEqual(
    f.run().violations.map(v => [v.kind, v.file, v.line]),
    [
      ['upward-sublayer-import', `${IR}/a.ts`, 1],
      ['peer-oracle-import', `${ORACLES}/a.ts`, 1],
    ],
  )
  assert.equal(f.run(true).wroteFileBaseline, undefined)
})

test('ambient module declarations are banned, including duplicate legacy augmentations', t => {
  const f = fixture(t)
  const ambient = "declare module './receipt.ts' { interface Entry {} }"
  f.put(HOST_FACT_LOG, ambient)
  f.bootstrap()
  f.put(
    `${IR}/ok.ts`,
    `// ${ambient}\nexport const text = ${JSON.stringify(ambient)}\ndeclare namespace Safe {}`,
  )
  f.put('src/server/storage/ambient.d.ts', "declare module 'external' {}")
  assert.equal(f.run().ok, true)

  f.put(`${IR}/ambient.d.ts`, "module 'external' {}")
  f.put(`${IR}/named.ts`, 'declare module Named {}')
  f.put(HOST_FACT_LOG, `${ambient}\n${ambient}`)
  assert.deepEqual(
    f.run().violations.map(v => [v.kind, v.file, v.line]),
    [
      ['declare-module', HOST_FACT_LOG, 2],
      ['declare-module', `${IR}/ambient.d.ts`, 1],
      ['declare-module', `${IR}/named.ts`, 1],
    ],
  )
  assert.equal(f.run(true).wroteFileBaseline, undefined)
  f.put(`${IR}/ambient.d.ts`, 'export {}')
  f.put(`${IR}/named.ts`, 'export {}')
  f.put(HOST_FACT_LOG, 'export {}')
  assert.equal(f.run().staleFileBaselineEntries, 1)
  assert.ok(f.run(true).wroteFileBaseline)
  f.put(HOST_FACT_LOG, ambient)
  assert.deepEqual(
    f.run().violations.map(v => v.kind),
    ['declare-module'],
  )
})

test('the real boundary CLI accepts the checked-in map and shrink-only baseline', () => {
  const result = spawnSync(
    process.execPath,
    [join(REPO, 'scripts/check-layer-boundaries.ts'), '--json'],
    {
      cwd: REPO,
      encoding: 'utf8',
    },
  )
  assert.equal(result.status, 0, result.stderr || result.stdout)
  const report = JSON.parse(result.stdout) as LayerBoundaryReport
  assert.equal(report.ok, true)
  assert.equal(report.intraLayerFileSccs, report.fileSccMembers.length)
  assert.ok(report.filesScanned > 0)
})

test('the CLI rejects baseline growth relative to the merge base even in write mode', t => {
  const f = fixture(t)
  f.bootstrap()
  const baseline = JSON.parse(readFileSync(join(f.root, FILE_CYCLE_BASELINE), 'utf8'))
  f.put('base.json', JSON.stringify(baseline))
  const member = `${IR}/self.ts`
  f.put(member, "export * from './self.ts'")
  baseline.fileSccs.push([member])
  f.put(FILE_CYCLE_BASELINE, JSON.stringify(baseline))

  // Stand in for the two revisions without writing commits or refs to any worktree.
  f.put(
    'bin/git',
    `#!/bin/sh
case "$3 $4 $5" in
  'rev-parse --is-inside-work-tree ') echo true ;;
  'rev-parse --verify --quiet') echo "$6" ;;
  'cat-file -e HEAD^{commit}:./${FILE_CYCLE_BASELINE}') exit 1 ;;
  'cat-file -e merge-base^{commit}:./${FILE_CYCLE_BASELINE}') exit 0 ;;
  'show merge-base^{commit}:./${FILE_CYCLE_BASELINE} ') cat "$2/base.json" ;;
  *) exit 2 ;;
esac
`,
  )
  chmodSync(join(f.root, 'bin/git'), 0o700)
  const result = spawnSync(
    process.execPath,
    [
      join(REPO, 'scripts/check-layer-boundaries.ts'),
      '--root',
      f.root,
      '--json',
      '--write-baseline',
      '--allow-add',
      '--allow-cycle-add',
    ],
    {
      encoding: 'utf8',
      env: {
        ...process.env,
        PATH: `${join(f.root, 'bin')}:${process.env.PATH}`,
        KOVO_GATE_BASE_REF: 'merge-base',
      },
    },
  )
  assert.equal(result.status, 1, result.stderr || result.stdout)
  const report = JSON.parse(result.stdout) as LayerBoundaryReport
  assert.equal(report.wroteFileBaseline, undefined)
  assert.match(
    report.violations[0]?.detail ?? '',
    /baseline raised above merge-base: cyclic file SCC/,
  )
})

test('the CLI keeps a ledger-recorded move inside its merge-base SCC and rejects an unrecorded rename', t => {
  const f = fixture(t)
  f.put(`${IR}/a.ts`, "export * from './b.ts'")
  f.put(`${IR}/b.ts`, "export * from './a.ts'")
  f.bootstrap()
  const baseline = JSON.parse(readFileSync(join(f.root, FILE_CYCLE_BASELINE), 'utf8'))
  f.put('base.json', JSON.stringify(baseline))
  // Move b.ts out of the SCC's old path; the committed baseline names the new member.
  rmSync(join(f.root, `${IR}/b.ts`))
  f.put(`${IR}/a.ts`, "export * from './moved/b.ts'")
  f.put(`${IR}/moved/b.ts`, "export * from '../a.ts'")
  baseline.fileSccs = [[`${IR}/a.ts`, `${IR}/moved/b.ts`]]
  f.put(FILE_CYCLE_BASELINE, JSON.stringify(baseline))
  f.put(
    'bin/git',
    `#!/bin/sh
case "$3 $4 $5" in
  'rev-parse --is-inside-work-tree ') echo true ;;
  'rev-parse --verify --quiet') echo "$6" ;;
  'cat-file -e HEAD^{commit}:./${FILE_CYCLE_BASELINE}') exit 1 ;;
  'cat-file -e merge-base^{commit}:./${FILE_CYCLE_BASELINE}') exit 0 ;;
  'show merge-base^{commit}:./${FILE_CYCLE_BASELINE} ') cat "$2/base.json" ;;
  *) exit 2 ;;
esac
`,
  )
  chmodSync(join(f.root, 'bin/git'), 0o700)
  const cli = () =>
    spawnSync(
      process.execPath,
      [join(REPO, 'scripts/check-layer-boundaries.ts'), '--root', f.root, '--json'],
      {
        encoding: 'utf8',
        env: {
          ...process.env,
          PATH: `${join(f.root, 'bin')}:${process.env.PATH}`,
          KOVO_GATE_BASE_REF: 'merge-base',
        },
      },
    )

  const unrecorded = cli()
  assert.equal(unrecorded.status, 1, unrecorded.stderr || unrecorded.stdout)
  const report = JSON.parse(unrecorded.stdout) as LayerBoundaryReport
  assert.ok(
    report.violations.some(v =>
      (v.detail ?? '').startsWith('baseline raised above merge-base: cyclic file SCC'),
    ),
    unrecorded.stdout,
  )

  const move = { from: `${IR}/b.ts`, to: `${IR}/moved/b.ts`, wave: 'W4', shimExpiresWave: 'W4-D' }
  f.put(
    'scripts/path-moves.json',
    JSON.stringify({ version: 1, moves: [{ ...move, kind: 'move' }] }),
  )
  const recorded = cli()
  assert.equal(recorded.status, 0, recorded.stderr || recorded.stdout)
})

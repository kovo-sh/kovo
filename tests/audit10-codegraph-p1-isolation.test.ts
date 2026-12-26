/**
 * Code-graph fault isolation and gap telemetry, on real repositories, parser threads and SQLite files:
 *   - a file whose extraction throws costs that file, not the graph; deep syntax alone does not throw at all;
 *   - every coverage gap of the repo walk and the parser is a `coverage_gaps` row;
 *   - an answer that rests on absence (`no symbols`, `--without`) names the gaps of a partial graph, and only then;
 *   - the plane tells workers whether the graph is pending, failed (why) or absent.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { buildCodeGraph, runCodeGraphQuery } from '../src/server/discovery/code-graph/index.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { buildRepoSourceIndex } from '../src/server/discovery/repo-walk.ts'
import {
  codeGraphOpeningLine,
  runKovoGraphBuiltin,
  stageCodeGraph,
} from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { resolveDataAccessObligationScanBudgets } from '../src/server/run-safety-budgets.ts'

const dirs: string[] = []
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-cg-p1-'))
  dirs.push(d)
  return d
}
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function repo(files: Readonly<Record<string, string>>): string {
  const root = tmp()
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const OPTS = {
  json: false,
  tier: 'name-unique',
  depth: { kind: 'command_default' },
  up: false,
  without: null,
  stdin: '',
  spawnChild: spawnDisposable,
} as const

async function graph(files: Readonly<Record<string, string>>) {
  const db = join(tmp(), 'g.sqlite')
  const stats = await buildCodeGraph(repo(files), db, null, UNRECORDED_TURN0)
  const ask = (argv: string[], without: string | null = null) =>
    runCodeGraphQuery(db, argv, { ...OPTS, without })
  return { stats, ask, stderr: async (argv: string[]) => (await ask(argv)).stderr.join('\n') }
}

/** A class header nested deeply enough to overflow the recursive heritage reader. */
const POISON = `class E extends ${'f('.repeat(30_000)}B${')'.repeat(30_000)} { m() {} }\n`
const OVERSIZE = `export function hugeOnly() {}\n${'// pad\n'.repeat(60_000)}`
const GUARDED = `class A {
  @Route('/a')
  @Guard()
  a() {}
}
`

describe('one bad file never removes the graph', () => {
  it('skips a file whose extraction throws, with its cause, and indexes the files around it', async () => {
    const good = Object.fromEntries(
      Array.from({ length: 200 }, (_, i) => [`src/f${i}.ts`, `export function fn${i}() {}\n`]),
    )
    const g = await graph({ ...good, 'src/a-poison.ts': POISON })
    assert.equal(g.stats.files, 200, 'the rest of the poisoned shard was resumed')
    assert.deepEqual(g.stats.skipped, { parse_failed: 1 })
    assert.deepEqual(
      (await g.ask(['sql', 'SELECT path, reason, detail FROM coverage_gaps'])).stdout,
      ['src/a-poison.ts\tparse_failed\tRangeError: Maximum call stack size exceeded'],
    )
    assert.match(
      await g.stderr(['file', 'src/a-poison.ts']),
      /not indexed: .* \(parse_failed: RangeErr/,
    )
  })

  it('walks very deep syntax without the JS stack, so the defs after it are indexed', async () => {
    const g = await graph({
      'concat.ts': `export const s = ${Array(40_000).fill('1').join('+')}\nexport function tail() {}\n`,
      'chain.ts': `class A { m() { this${'.x'.repeat(60_000)}() } }\n`,
    })
    assert.deepEqual(g.stats.skipped, {})
    assert.equal(g.stats.files, 2)
    assert.equal((await g.ask(['symbols', 'tail'])).code, 0)
    assert.equal((await g.ask(['symbols', 'A.m'])).code, 0)
  })

  it('fails with the first cause when nothing could be parsed, instead of an empty graph', async () => {
    await assert.rejects(
      graph({ 'only.ts': POISON }),
      /none of 1 source file\(s\) could be parsed \(only\.ts: RangeError/,
    )
  })
})

describe('the repo walk records every gap', () => {
  const walk = (root: string, over: Partial<ReturnType<typeof budgets>> = {}) =>
    buildRepoSourceIndex(root, { ...budgets(), ...over }, { exts: new Set(['.ts']) })
  const budgets = () => resolveDataAccessObligationScanBudgets()
  const gaps = (index: ReturnType<typeof walk>) => index.skipped.map(s => `${s.rel} ${s.reason}`)

  it('oversize, NUL-byte and too-deep source are rows; ignored and test trees are not gaps', () => {
    const root = repo({
      '.gitignore': 'gen/\n',
      'a/b/deep.ts': 'export {}\n',
      'bin.ts': 'x\u0000y',
      'big.ts': 'x'.repeat(100),
      'gen/out.ts': 'x'.repeat(100),
      'ok.ts': 'export {}\n',
      'tests/t.ts': 'x'.repeat(100),
    })
    const index = walk(root, { maxFileBytes: 50, maxDepth: 1 })
    assert.deepEqual(
      index.files.map(f => f.rel),
      ['ok.ts'],
    )
    assert.deepEqual(gaps(index), ['a/b max_depth', 'big.ts oversize', 'bin.ts binary'])
    assert.equal(index.truncated, true)
  })

  it('names the first path a spent budget left out, once', () => {
    const index = walk(repo({ 'a/1.ts': '1', 'a/2.ts': '2', 'b/3.ts': '3' }), { maxFiles: 1 })
    assert.deepEqual(gaps(index), ['a/2.ts walk_budget'])
    assert.equal(index.truncated, true)
  })

  it('a missing root is an unreadable walk, not an empty repository', () => {
    const index = walk(join(tmp(), 'gone'))
    assert.deepEqual(index.skipped, [{ rel: '.', reason: 'unreadable', detail: 'ENOENT' }])
    assert.equal(index.truncated, true)
  })

  it('unreadable files and unsearchable directories cost only themselves', () => {
    const root = repo({ 'a-locked/x.ts': 'x', 'secret.ts': 'x', 'z.ts': 'z' })
    chmodSync(join(root, 'a-locked'), 0o444)
    chmodSync(join(root, 'secret.ts'), 0o000)
    try {
      const index = walk(root)
      // Root bypasses file modes, so there is no gap to report in a root container.
      const denied = process.getuid?.() !== 0
      assert.deepEqual(
        gaps(index),
        denied ? ['a-locked/x.ts unreadable', 'secret.ts unreadable'] : [],
      )
      assert.ok(index.files.some(f => f.rel === 'z.ts'))
    } finally {
      chmodSync(join(root, 'a-locked'), 0o755)
    }
  })
})

describe('a partial graph never gives a confident negative', () => {
  it('names its gaps on empty and --without answers, and in the overview', async () => {
    const g = await graph({ 'a.ts': GUARDED, 'huge.ts': OVERSIZE })
    const partial =
      /PARTIAL graph, so this is not proof of absence: 1 path\(s\) missing or partly extracted \(oversize 1\)/
    assert.match(await g.stderr(['symbols', 'hugeOnly']), partial)
    assert.match(await g.stderr(['callers', 'hugeOnly']), partial)
    assert.match(await g.stderr(['sql', "SELECT id FROM defs WHERE name = 'hugeOnly'"]), partial)
    const without = await g.ask(['decorated', 'Route'], 'Guard')
    assert.match(without.stderr.join('\n'), partial)
    assert.match(
      await g.stderr(['file', 'huge.ts']),
      /not indexed: huge\.ts \(oversize: \d+ bytes > \d+\)/,
    )
    assert.match(
      (await g.ask(['overview'])).stdout.join('\n'),
      /^coverage {4}PARTIAL: 1 path\(s\)/m,
    )
    // A positive answer, a usage error and a failed query are not claims of absence.
    for (const argv of [['symbols', 'A'], ['symbols'], ['sql', 'SELECT nope']])
      assert.doesNotMatch(await g.stderr(argv), /PARTIAL/, argv.join(' '))
  })

  it('counts syntax-error regions as gaps', async () => {
    const g = await graph({ 'a.ts': 'export function ok() {}\nclass { ) ( broken\n' })
    assert.equal(g.stats.parseErrorFiles, 1)
    assert.match(await g.stderr(['symbols', 'broken']), /PARTIAL graph.*\(syntax_errors 1\)/)
    assert.match(
      await g.stderr(['file', 'a.ts']),
      /syntax-error region\(s\) in a\.ts were not extracted/,
    )
  })

  it('stays silent on a complete graph', async () => {
    const g = await graph({ 'a.ts': GUARDED })
    assert.deepEqual((await g.ask(['symbols', 'nope'])).stderr, [
      'kovo-graph: no symbols matching nope',
    ])
    assert.equal((await g.ask(['decorated', 'Route'], 'Guard')).stderr.length, 1)
    assert.doesNotMatch((await g.ask(['overview'])).stdout.join('\n'), /coverage/)
  })
})

describe('the plane states whether the graph is pending, failed or absent', () => {
  const planeOf = (hostDir: string) => ({ hostDir, mountedAt: '/kovo-shared' })
  const ask = (hostDir: string) =>
    runKovoGraphBuiltin(planeOf(hostDir), ['overview'], undefined, () => {})

  it('pending while the build runs, then ready with its gaps counted', async () => {
    const shared = tmp()
    const counters: Record<string, number> = {}
    const build = stageCodeGraph(
      repo({ 'a.ts': GUARDED, 'huge.ts': OVERSIZE }),
      shared,
      (n, d = 1) => {
        counters[n] = (counters[n] ?? 0) + d
      },
      new AbortController().signal,
      UNRECORDED_TURN0,
    )
    assert.match((await ask(shared)).text, /still building; use rg now and retry on a later turn/)
    assert.match(codeGraphOpeningLine(planeOf(shared)), /^Code graph: still building/)
    await build
    assert.equal((await ask(shared)).exitCode, 0)
    assert.match(codeGraphOpeningLine(planeOf(shared)), /coverage {4}PARTIAL/)
    assert.equal(counters['surface.code_graph.skipped.oversize'], 1)
  })

  it('a failed build reports its cause and says not to retry', async () => {
    const shared = tmp()
    const counters: Record<string, number> = {}
    const bump = (n: string, d = 1) => void (counters[n] = (counters[n] ?? 0) + d)
    await stageCodeGraph(
      repo({ 'only.ts': POISON }),
      shared,
      bump,
      new AbortController().signal,
      UNRECORDED_TURN0,
    )
    assert.equal(counters['surface.code_graph.build_failed'], 1)
    const r = await ask(shared)
    assert.equal(r.exitCode, 1)
    assert.match(r.text, /build failed: .*only\.ts: RangeError.*do not retry, use rg/)
    assert.match(codeGraphOpeningLine(planeOf(shared)), /unavailable for this whole run/)
  })

  it('a run without a repository has no graph to wait for', async () => {
    const shared = tmp()
    assert.match((await ask(shared)).text, /this run has no code graph .*do not retry/)
    assert.equal(codeGraphOpeningLine(planeOf(shared)), '')
  })
})

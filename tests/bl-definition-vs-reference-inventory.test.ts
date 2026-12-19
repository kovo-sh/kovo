/**
 * Bitter-Lesson scanner regex inventory: AST regex definitions (literals, `RegExp(...)`, `new RegExp(...)`)
 * are counted apart from identifier references, while the historical line metric (`regexHits`,
 * `wordlistSets`) that feeds `scripts/bl-heuristic-baseline.json` stays byte-for-byte unchanged.
 */
import { after, describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  buildBlHeuristicBaseline,
  collectGate2Vetoes,
  rankBlClusters,
  scanBlDebt,
  scanBlHeuristicFiles,
} from '../scripts/lib/bl-audit-debt.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const FACTORY = join(ROOT, 'scripts', 'bitter-lesson-factory.mts')
const { KOVO_GATE_BASE_REF: _base, ...ENV } = process.env
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}
function write(base: string, rel: string, text: string): void {
  mkdirSync(dirname(join(base, rel)), { recursive: true })
  writeFileSync(join(base, rel), text)
}

const INVENTORY = [
  "import { IMPORTED_RE } from './other.ts'",
  'export const A_RE = /a+/',
  "const dyn = new RegExp(src, 'g')",
  "const bare = RegExp('x')",
  'export function f(s: string) {',
  '  return A_RE.test(s) && dyn.test(s) && IMPORTED_RE.test(s) && bare.test(s)',
  '}',
  'export const holder = { A_RE, other: dyn }',
  'export const obj = { NOT_A_RE: 1 }',
  '// @syntactic-regex: wire-grammar',
  'const exemptDef = /;/',
  'export const n = 10 / 2',
].join('\n')

describe('bl definition-vs-reference regex inventory', { concurrency: true }, () => {
  it('splits definitions from references without moving the historical line metric', () => {
    const dir = tmp('bl-inv-')
    write(dir, 'srv/mod/x.ts', INVENTORY)
    write(dir, 'srv/mod/x.test.ts', INVENTORY)
    const [file, ...rest] = scanBlHeuristicFiles(join(dir, 'srv'))
    assert.equal(rest.length, 0, 'test files stay exempt')
    // Line hits: import, A_RE decl, new RegExp, return line, holder, NOT_A_RE -- the bare `RegExp(` call and
    // the tagged literal never hit the line metric.
    assert.deepEqual(
      { ...file },
      {
        ...{ file: 'mod/x.ts', loc: 12, regexHits: 5, wordlistSets: 0 },
        ...{ regexDefinitions: 3, regexReferences: 6 },
      },
    )
    // Ratchet surfaces keep the historical two-metric shape.
    assert.deepEqual(scanBlDebt(join(dir, 'srv')), [
      { subdir: 'mod', files: 1, loc: 12, regexHits: 5, wordlistSets: 0 },
    ])
    const baseline = buildBlHeuristicBaseline('srv', [file!])
    assert.deepEqual(baseline.total, { regexHits: 5, wordlistSets: 0 })
    assert.deepEqual(baseline.subdirs, { mod: { regexHits: 5, wordlistSets: 0 } })
    assert.deepEqual(Object.keys(baseline.files), ['regexHits', 'wordlistSets'])
  })

  it('many references on one line add references, never line hits; definitions-only files have none', () => {
    const dir = tmp('bl-inv-refs-')
    write(dir, 'srv/a/one.ts', 'const P = /p/\nexport const z = [P, P, P, P]\n')
    write(dir, 'srv/a/two.ts', "export const Q = new RegExp('q')\nexport const R = /r/u\n")
    write(dir, 'srv/a/plain.ts', "export const path = 'a/b/'\n")
    const files = scanBlHeuristicFiles(join(dir, 'srv'))
    assert.deepEqual(
      files.map(f => [f.file, f.regexHits, f.regexDefinitions, f.regexReferences]),
      [
        ['a/one.ts', 1, 1, 4],
        ['a/plain.ts', 0, 0, 0],
        ['a/two.ts', 2, 2, 0],
      ],
    )
    const [cluster] = rankBlClusters({
      root: join(dir, 'srv'),
      vetoes: collectGate2Vetoes(null, { nowMs: 0 }),
    })
    assert.deepEqual(
      [cluster!.cluster, cluster!.regexHits, cluster!.regexDefinitions, cluster!.regexReferences],
      ['a', 3, 3, 4],
    )
  })

  it('bitter-lesson-factory --rank --json emits the per-cluster inventory (real process)', async t => {
    const dir = tmp('bl-inv-cli-')
    write(dir, 'src/server/mod/x.ts', INVENTORY)
    const { child } = spawnDisposable(
      t as TestContext,
      process.execPath,
      [
        FACTORY,
        '--rank',
        '--json',
        '--runs-dir',
        join(dir, 'no-runs'),
        '--now',
        '2026-12-13T12:00:00.000Z',
      ],
      { cwd: dir, env: ENV, stdio: ['ignore', 'pipe', 'pipe'] },
    )
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', (d: Buffer) => (stdout += d.toString()))
    child.stderr?.on('data', (d: Buffer) => (stderr += d.toString()))
    const status = await new Promise<number | null>(done => child.once('close', code => done(code)))
    assert.equal(status, 0, stderr)
    const out = JSON.parse(stdout) as {
      clusters: Array<Record<string, unknown>>
    }
    assert.deepEqual(
      out.clusters.map(c => [c.cluster, c.regexHits, c.regexDefinitions, c.regexReferences]),
      [['mod', 5, 3, 6]],
    )
  })
})

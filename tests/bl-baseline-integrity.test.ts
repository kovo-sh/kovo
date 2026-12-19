/**
 * `BlRatchetVerdict` (`pass | growth | invalid_input`) end to end: the real `check-bl-heuristic-ratchet.mts` process
 * exits 0 on pass, 1 on growth, and 2 when the baseline's subdir or total counts disagree with its per-file tables
 * (integrity recomputed on decode, fail closed). `--write-baseline` emits the compact layout.
 */
import { after, describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { blRatchetExitCode, compareBlHeuristicBaseline } from '../scripts/lib/bl-audit-debt.mts'
import type { BlHeuristicBaseline } from '../scripts/lib/bl-audit-debt.mts'
import {
  decodeBlHeuristicBaseline,
  formatBlHeuristicBaseline,
} from '../scripts/lib/bl-baseline-format.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RATCHET = join(ROOT, 'scripts', 'check-bl-heuristic-ratchet.mts')
const BASELINE_REL = 'scripts/bl-heuristic-baseline.json'
const { KOVO_GATE_BASE_REF: _base, ...ENV } = process.env
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function write(base: string, rel: string, text: string): void {
  mkdirSync(dirname(join(base, rel)), { recursive: true })
  writeFileSync(join(base, rel), text)
}
/** `hot` 2 regex lines, `cold` 1 wordlist, root 1 regex line. */
function fixture(): string {
  const dir = mkdtempSync(join(tmpdir(), 'bl-integrity-'))
  dirs.push(dir)
  write(dir, 'src/server/hot/a.ts', 'export const A_RE = /a/\nexport const B_RE = /b/\n')
  write(dir, 'src/server/cold/w.ts', "export const W = new Set(['x', 'y'])\n")
  write(dir, 'src/server/top.ts', 'export const T_RE = /t/\n')
  return dir
}
async function run(t: TestContext, cwd: string, args: string[]) {
  const { child } = spawnDisposable(t, process.execPath, [RATCHET, ...args], {
    ...{ cwd, env: ENV, stdio: ['ignore', 'pipe', 'pipe'] },
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (d: Buffer) => (stdout += d.toString()))
  child.stderr?.on('data', (d: Buffer) => (stderr += d.toString()))
  const status = await new Promise<number | null>(done => child.once('close', code => done(code)))
  return { status, stdout, stderr }
}
const readBaseline = (dir: string) =>
  JSON.parse(readFileSync(join(dir, BASELINE_REL), 'utf8')) as BlHeuristicBaseline
const tamper = (dir: string, edit: (b: BlHeuristicBaseline) => void) => {
  const b = readBaseline(dir)
  edit(b)
  writeFileSync(join(dir, BASELINE_REL), `${JSON.stringify(b, null, 2)}\n`)
}

describe('bl ratchet verdict ADT + baseline integrity', { concurrency: true }, () => {
  it('pass -> 0, growth -> 1 (non-empty growth lines), compact --write-baseline', async t => {
    const dir = fixture()
    const init = await run(t, dir, ['--write-baseline'])
    assert.equal(init.status, 0, init.stderr)
    const text = readFileSync(join(dir, BASELINE_REL), 'utf8')
    assert.equal(
      text,
      formatBlHeuristicBaseline(readBaseline(dir)),
      'written in the compact layout',
    )
    const pass = await run(t, dir, ['--json'])
    assert.equal(pass.status, 0, pass.stderr)
    assert.equal(JSON.parse(pass.stdout).kind, 'pass')

    write(dir, 'src/server/cold/new.ts', 'export const N_RE = /n/\n')
    const grown = await run(t, dir, [])
    assert.equal(grown.status, 1, grown.stderr)
    assert.ok(grown.stderr.includes('src/server/cold/: regexHits 0 -> 1 (+1)'), grown.stderr)
    const json = await run(t, dir, ['--json'])
    assert.equal(json.status, 1)
    const out = JSON.parse(json.stdout)
    assert.equal(out.kind, 'growth')
    assert.ok(out.growth.length > 0)
  })

  it('subdir or total mismatch against the per-file tables -> invalid_input (exit 2)', async t => {
    const cases: [string, (b: BlHeuristicBaseline) => void, string][] = [
      ['raised subdir', b => (b.subdirs.hot!.regexHits += 5), "subdir 'hot' declares 7/0"],
      ['raised total', b => (b.total.wordlistSets += 1), 'total declares 3/2'],
      ['phantom subdir', b => (b.subdirs.ghost = { regexHits: 1, wordlistSets: 0 }), "'ghost'"],
      ['dropped file entry', b => delete b.files.regexHits['top.ts'], "subdir '<root>'"],
    ]
    await Promise.all(
      cases.map(async ([name, edit, needle]) => {
        const dir = fixture()
        assert.equal((await run(t, dir, ['--write-baseline'])).status, 0)
        tamper(dir, edit)
        for (const args of [[], ['--write-baseline']]) {
          const r = await run(t, dir, args)
          assert.equal(r.status, 2, `${name} ${args.join(' ')}: ${r.stderr}`)
          assert.ok(r.stderr.includes('integrity mismatch') && r.stderr.includes(needle), r.stderr)
        }
        const json = await run(t, dir, ['--json'])
        assert.equal(json.status, 2)
        assert.equal(JSON.parse(json.stdout).kind, 'invalid_input')
      }),
    )
  })

  it('blRatchetExitCode maps every verdict kind', () => {
    const b: BlHeuristicBaseline = {
      schema: 'kovo.bl-heuristic-baseline/v1',
      root: 'src/server',
      total: { regexHits: 1, wordlistSets: 0 },
      subdirs: { hot: { regexHits: 1, wordlistSets: 0 } },
      files: { regexHits: { 'hot/a.ts': 1 }, wordlistSets: {} },
    }
    const grown = structuredClone(b)
    grown.total.regexHits = 2
    grown.subdirs.hot!.regexHits = 2
    grown.files.regexHits['hot/a.ts'] = 2
    const pass = compareBlHeuristicBaseline(b, b)
    const growth = compareBlHeuristicBaseline(b, grown)
    assert.equal(pass.kind, 'pass')
    assert.equal(growth.kind, 'growth')
    const bad = decodeBlHeuristicBaseline('{', 'x')
    assert.equal(bad.kind, 'invalid_input')
    assert.deepEqual(
      [pass, growth, bad.kind === 'invalid_input' ? bad : pass].map(blRatchetExitCode),
      [0, 1, 2],
    )
  })
})

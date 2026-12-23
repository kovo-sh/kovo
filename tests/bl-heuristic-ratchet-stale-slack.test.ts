/**
 * `check-bl-heuristic-ratchet` phantom stale slack: a `baseline.files` entry naming a file the scan no longer sees
 * (deleted or moved) must fail closed even while its subdir sum is under cap, since that freed allowance would let a
 * sibling grow unnoticed. Live-shim pooled members keep passing. Real CLI against a hermetic temp fixture.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO, 'scripts', 'check-bl-heuristic-ratchet.mts')
const { KOVO_GATE_BASE_REF: _base, KOVO_CURRENT_WAVE: _wave, ...ENV } = process.env

const regexes = (n: number) =>
  Array.from({ length: n }, (_, i) => `export const r${i} = /tok${i}x/\n`).join('') || 'export {}\n'

type Tree = Record<string, string>

function write(dir: string, tree: Tree) {
  for (const [rel, text] of Object.entries(tree)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
}

function run(dir: string, ...args: string[]) {
  return spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd: dir,
    env: ENV,
    encoding: 'utf8',
    timeout: 20_000,
  })
}

function fixture(t: TestContext, pre: Tree): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-bl-stale-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  write(dir, pre)
  const init = run(dir, '--write-baseline')
  assert.equal(init.status, 0, init.stderr)
  return dir
}

describe('stale per-file allowance for a missing file', () => {
  const GONE = 'src/server/kernel/gone.ts'
  const SIB = 'src/server/kernel/sib.ts'
  const PRE: Tree = { [GONE]: regexes(2), [SIB]: regexes(1) }

  test('fails closed even when the subdir total is under cap', t => {
    const dir = fixture(t, PRE)
    rmSync(join(dir, GONE))
    write(dir, { [SIB]: regexes(2) }) // kernel 2 <= 3: the subdir sum alone would pass
    const r = run(dir)
    assert.equal(r.status, 1, r.stdout)
    assert.match(
      r.stderr,
      /stale allowance for missing file src\/server\/kernel\/gone\.ts: run --write-baseline/,
    )
    const j = run(dir, '--json')
    assert.equal(j.status, 1)
    const out = JSON.parse(j.stdout) as { ok: boolean; growth: string[] }
    assert.equal(out.ok, false)
    assert.ok(out.growth.some(g => g.includes('missing file src/server/kernel/gone.ts')))
  })

  test('--write-baseline prunes the stale entry, then the check passes', t => {
    const dir = fixture(t, PRE)
    rmSync(join(dir, GONE))
    const w = run(dir, '--write-baseline')
    assert.equal(w.status, 0, w.stderr)
    const r = run(dir)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /PASS bl-heuristic ratchet: regexHits 1\/1/)
  })
})

describe('live-shim pooled files', () => {
  const FROM = 'src/server/foo.ts'
  const A = 'src/server/kernel/foo-a.ts'
  const K_SIB = 'src/server/kernel/k.ts'
  const ledger = JSON.stringify({
    version: 1,
    moves: [
      {
        from: FROM,
        to: A,
        wave: 'W5',
        shimExpiresWave: 'W9',
        kind: 'split',
        liveShimUntil: 'c63-w9z',
      },
    ],
  })

  test('a pooled cross-subdir split still passes', t => {
    const dir = fixture(t, { [FROM]: regexes(2), [K_SIB]: regexes(1) })
    write(dir, {
      'scripts/path-moves.json': ledger,
      [FROM]: "export * from './kernel/foo-a.ts'\n",
      [A]: regexes(2),
    })
    const r = run(dir)
    assert.equal(r.status, 0, r.stderr)
    assert.doesNotMatch(r.stderr, /stale allowance/)
    assert.match(r.stdout, /passes only via live-shim pooling/)
  })
})

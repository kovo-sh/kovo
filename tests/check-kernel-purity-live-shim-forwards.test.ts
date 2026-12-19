/**
 * `check-kernel-purity` live-shim import targets must be judged by what the shim ACTUALLY re-exports on disk.
 *
 * Ledger pooling validation accepts a pure re-export shim when at least ONE specifier resolves into its ledger lineage,
 * so a validated shim can forward one kernel split target plus an extra non-kernel module or a node built-in. A kernel
 * file importing through such a shim must still raise `external-value-import`; only a shim whose every forward resolves
 * to a manifest file stays a kernel import target. Real CLI against a hermetic temp fixture (no git, no network).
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
const { KOVO_GATE_BASE_REF: _base, KOVO_CURRENT_WAVE: _wave, ...ENV } = process.env

const MONO = 'src/server/mono.ts'
const PARTS = ['src/server/kernel/receipts/mono-1.ts', 'src/server/kernel/receipts/mono-2.ts']
const USER = 'src/server/kernel/support/user.ts'
const OUTSIDE = 'src/server/outside.ts'

const LEDGER = JSON.stringify({
  version: 1,
  moves: PARTS.map(to => ({
    from: MONO,
    to,
    wave: 'W5',
    shimExpiresWave: 'W9',
    kind: 'split',
    liveShimUntil: 'c63-w9z',
  })),
})
const FORWARD_PARTS =
  "export * from './kernel/receipts/mono-1.ts'\nexport * from './kernel/receipts/mono-2.ts'\n"

function purityOn(t: TestContext, shim: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-purity-shim-forwards-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const files: Record<string, string> = {
    'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: [USER, ...PARTS] }),
    'scripts/path-moves.json': LEDGER,
    [MONO]: shim,
    [PARTS[0]!]: 'export const a = (x: number) => x + 1\n',
    [PARTS[1]!]: 'export const b = (x: number) => x * 2\n',
    [OUTSIDE]: 'export const leak = () => Date.now()\n',
    [USER]: "import { a, b } from '../../mono.ts'\nexport const u = (x: number) => a(b(x))\n",
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  const r = spawnSync(
    process.execPath,
    [join(REPO, 'scripts', 'check-kernel-purity.ts'), '--root', dir, '--strict-verdict-core'],
    { cwd: dir, env: ENV, encoding: 'utf8', timeout: 20_000 },
  )
  assert.ifError(r.error)
  return { status: r.status, out: `${r.stdout}${r.stderr}` }
}

describe('check-kernel-purity: live-shim forwards resolved on disk (real CLI)', () => {
  test('a shim forwarding only to kernel split targets stays a kernel import target', t => {
    const r = purityOn(t, FORWARD_PARTS)
    assert.equal(r.status, 0, r.out)
    assert.match(r.out, /PASS \(3 kernel files; 0 purity violations\)/)
  })

  for (const [label, extra] of [
    ['an extra non-ledger relative module', "export * from './outside.ts'\n"],
    ['a node built-in', "export { readFileSync } from 'node:fs'\n"],
    ['a bare package', "export * from 'typescript-v6'\n"],
  ] as const) {
    test(`a validated shim that also forwards ${label} is an external import`, t => {
      const r = purityOn(t, `${FORWARD_PARTS}${extra}`)
      assert.equal(r.status, 1, r.out)
      assert.match(r.out, /user\.ts:1 \[external-value-import\] .*"\.\.\/\.\.\/mono\.ts"/)
    })
  }
})

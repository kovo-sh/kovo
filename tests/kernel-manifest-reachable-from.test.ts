/**
 * Kernel manifest `reachableFrom` attribution: every root that reaches a helper is recorded, independent of
 * worklist order (the retired shared-visited walk credited a shared helper only to the first root that walked it).
 * Spawns the real `scripts/gen-kernel-manifest.ts --json --root <fixture>` CLI against a hermetic fixture repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GENERATOR = join(REPO_ROOT, 'scripts', 'gen-kernel-manifest.ts')

const FIXTURE: Readonly<Record<string, string>> = {
  'src/server/deep-helper.ts':
    'export function normalizeLeaf(v: string): string {\n  return v.trim()\n}\n',
  'src/server/shared-helper.ts': [
    "import { normalizeLeaf } from './deep-helper.ts'",
    'export function sharedHelper(v: string): boolean {',
    '  return normalizeLeaf(v).length > 0',
    '}',
    '',
  ].join('\n'),
  'src/server/proof-receipt.ts': [
    "import { sharedHelper } from './shared-helper.ts'",
    'export function verifyReceipt(v: string): boolean {',
    '  return sharedHelper(v)',
    '}',
    '',
  ].join('\n'),
  'src/server/composite-receipt.ts': [
    "import { sharedHelper } from './shared-helper.ts'",
    'export function verifyCompositeReceipt(v: string): boolean {',
    '  return sharedHelper(v)',
    '}',
    '',
  ].join('\n'),
}

test('gen-kernel-manifest CLI attributes a shared helper chain to every reaching root', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-kernel-manifest-reach-'))
  try {
    for (const [rel, text] of Object.entries(FIXTURE)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    const run = spawnSync(process.execPath, [GENERATOR, '--json', '--root', root], {
      encoding: 'utf8',
      timeout: 30_000,
    })
    assert.equal(run.status, 0, run.stderr)
    const manifest = JSON.parse(run.stdout) as {
      files: string[]
      entries: Array<{ file: string; reachableFrom: string[] }>
    }
    assert.deepEqual(manifest.files, Object.keys(FIXTURE).sort())
    const reachable = new Map(manifest.entries.map(e => [e.file, e.reachableFrom]))
    const bothRoots = [
      'src/server/composite-receipt.ts::verifyCompositeReceipt',
      'src/server/proof-receipt.ts::verifyReceipt',
    ]
    assert.deepEqual(reachable.get('src/server/shared-helper.ts'), bothRoots)
    assert.deepEqual(
      reachable.get('src/server/deep-helper.ts'),
      bothRoots,
      'transitive helpers keep every root too',
    )
    assert.deepEqual(
      reachable.get('src/server/proof-receipt.ts'),
      [],
      'a root never attributes its own file',
    )
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

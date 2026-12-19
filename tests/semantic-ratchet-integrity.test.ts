/**
 * `scripts/check-no-semantic-regex.ts` fail-closed integrity: an unreadable `src/server` subtree and malformed
 * tombstones exit 2, and `--update-baseline` with an outstanding tombstone violation exits 1 without writing.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-no-semantic-regex.ts')
const BASELINE_REL = join('scripts', 'semantic-regex-ratchet.json')

function scratchRepo(
  t: { after: (fn: () => void) => void },
  files: Record<string, string>,
  ratchetText: string,
): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-semantic-integrity-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src', 'server'), { recursive: true })
  for (const [rel, text] of Object.entries(files)) {
    const abs = join(root, 'src', 'server', rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, text)
  }
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(join(root, BASELINE_REL), ratchetText)
  return root
}

function cli(root: string, ...args: string[]): { code: number | null; out: string } {
  const res = spawnSync(process.execPath, [SCRIPT, '--root', root, ...args], {
    encoding: 'utf8',
    timeout: 20_000,
  })
  return { code: res.status, out: `${res.stdout}${res.stderr}` }
}

const ratchetJson = (tombstones: unknown): string =>
  JSON.stringify({ version: 1, tombstones, files: {} })

test('unreadable nested src/server directory exits 2 (incomplete scan)', t => {
  if (process.getuid?.() === 0) return t.skip('root bypasses directory permissions')
  const root = scratchRepo(
    t,
    { 'engine/ok.ts': 'export const A = 1\n', 'engine/locked/x.ts': 'export const B = 2\n' },
    ratchetJson([]),
  )
  const locked = join(root, 'src', 'server', 'engine', 'locked')
  chmodSync(locked, 0o000)
  let res: ReturnType<typeof cli>
  try {
    res = cli(root, '--update-baseline')
  } finally {
    chmodSync(locked, 0o755)
  }
  assert.equal(res.code, 2, res.out)
  assert.match(res.out, /incomplete scan/)
})

test('malformed tombstones exit 2 instead of folding to []', t => {
  for (const bad of ['"nope"', '[{"identifier": 3, "reason": "x"}]', '[null]']) {
    const root = scratchRepo(
      t,
      { 'engine/ok.ts': 'export const A = 1\n' },
      `{"version":1,"files":{},"tombstones":${bad}}`,
    )
    const res = cli(root, '--update-baseline')
    assert.equal(res.code, 2, `${bad}: ${res.out}`)
    assert.match(res.out, /malformed semantic regex ratchet/)
  }
  const missing = scratchRepo(t, {}, '{"version":1,"files":{}}')
  assert.equal(cli(missing, '--update-baseline').code, 2)
})

test('--update-baseline with an active tombstone violation exits 1 and leaves the baseline untouched', t => {
  const text = ratchetJson([{ identifier: 'retiredThing', reason: 'deleted path' }])
  const root = scratchRepo(
    t,
    { 'engine/back.ts': 'export function retiredThing() { return 1 }\n' },
    text,
  )
  const res = cli(root, '--update-baseline')
  assert.equal(res.code, 1, res.out)
  assert.match(res.out, /retiredThing/)
  assert.equal(readFileSync(join(root, BASELINE_REL), 'utf8'), text, 'baseline bytes unchanged')
})

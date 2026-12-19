/**
 * GATE-25S-FIX a: a green gate's promotion refreshes BOTH host tsc seeds (`main.tsbuildinfo` + `strict.tsbuildinfo`)
 * with origin sidecars carrying the exact TypeScript version, replacing a versionless `missing_version` stub; a
 * buildinfo from another TypeScript version or a degenerate one never replaces a usable seed. Real process: the
 * `scripts/lib/tsc-seed.mts promote` CLI (merge-stream.sh refresh_tsc_seed) over a fixture checkout.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'

import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { install, readSeedPair } from '../scripts/lib/tsc-seed.mts'

const CLI = resolve('scripts/lib/tsc-seed.mts')
const TS = '7.1.1-fixture'
const SHA = 'c'.repeat(40)
const root = mkdtempSync(join(resolveKovoTmpDir(), 'tsc-seed-promote-'))
after(() => rmSync(root, { recursive: true, force: true }))

const wt = join(root, 'wt')
const cache = join(root, 'cache')
mkdirSync(join(wt, 'node_modules', 'typescript'), { recursive: true })
mkdirSync(join(wt, '.kovo'), { recursive: true })
mkdirSync(join(wt, 'src'), { recursive: true })
mkdirSync(cache, { recursive: true })
writeFileSync(join(wt, 'node_modules/typescript/package.json'), JSON.stringify({ version: TS }))
const buildinfo = (version: string | null) =>
  JSON.stringify({ ...(version ? { version } : {}), fileNames: ['../src/a.ts'] })
const env = {
  ...process.env,
  KOVO_TSC_CACHE_DIR: cache,
  KOVO_TSC_CACHE_FILE: '',
  KOVO_STRICT_CACHE_FILE: '',
}

function promote(base = 'main') {
  return spawnSync(process.execPath, [CLI, 'promote', '--root', wt, '--sha', SHA, '--base', base], {
    env,
    encoding: 'utf8',
  })
}

test('a green gate refreshes both seeds over a missing_version stub, each with its exact TS version', () => {
  writeFileSync(join(cache, 'main.tsbuildinfo'), '{"fileNames":[]}') // the stale stub every install rejects
  writeFileSync(join(wt, '.kovo/tsc.tsbuildinfo'), buildinfo(TS))
  writeFileSync(join(wt, '.kovo/tsc-strict.tsbuildinfo'), buildinfo(TS))
  const r = promote()
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /main: promoted=true/)
  assert.match(r.stdout, /strict: promoted=true/)
  for (const slot of ['main', 'strict']) {
    const seed = join(cache, `${slot}.tsbuildinfo`)
    assert.equal(readSeedPair(seed).ok, true, slot)
    assert.equal(JSON.parse(readFileSync(`${seed}.origin.json`, 'utf8')).tsVersion, TS)
    const local = join(root, `installed-${slot}.tsbuildinfo`)
    assert.deepEqual(install(seed, local, wt), { installed: true, seed })
  }
  // Only the main seed is stamped exact for the tip; the strict seed stays unstamped.
  assert.equal(readFileSync(join(cache, 'main.tsbuildinfo.sha'), 'utf8').trim(), SHA)
  assert.equal(existsSync(join(cache, 'strict.tsbuildinfo.sha')), false)
})

test('another TS version or a degenerate buildinfo never replaces a usable seed', () => {
  const strict = join(cache, 'strict.tsbuildinfo')
  const before = readFileSync(strict, 'utf8')
  writeFileSync(join(wt, '.kovo/tsc-strict.tsbuildinfo'), buildinfo('6.0.0'))
  const mismatch = promote()
  assert.match(
    mismatch.stderr,
    /strict: promoted=false reason=ts_version_mismatch:6\.0\.0!=7\.1\.1-fixture/,
  )
  writeFileSync(join(wt, '.kovo/tsc-strict.tsbuildinfo'), buildinfo(null))
  assert.match(
    promote().stderr,
    /strict: promoted=false reason=degenerate_buildinfo:missing_version/,
  )
  assert.equal(readFileSync(strict, 'utf8'), before)
})

test('a non-main base promotes nothing (policy, not an error)', () => {
  const r = promote('agents/integration')
  assert.equal(r.status, 1)
  assert.match(r.stdout, /main: promoted=false reason=non_main_base/)
  assert.equal(r.stderr, '')
})

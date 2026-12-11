/**
 * Static guard: the held-out firewall has ONE path in `scripts/**`, so the leak class stays closed.
 *
 *   Seeds (exposure helper `scripts/lib/heldout-seed-exposure.ts`):
 *     - a script that boots a salted held-out world (`heldOutSalt`) records exposure via `recordMatrixSeedExposure`.
 *     - raw HMAC held-out listing (`listHeldoutSeeds*`) stays inside the draw primitive (`bench-ledger.ts`).
 *   Cohorts (predicate `scripts/lib/oss-corpus-manifest.mjs`):
 *     - cohort vocabulary (`held_out_*`) and raw `manifest.repos` reads live only in the predicate module.
 *     - a manifest loader resolves cohorts through `resolveLabelCohort` / `isHeldOutRepo` / `assertOfflineAuditAllowed`.
 *     - every recall-death-map `buildReport({...})` caller passes `corpusManifest`.
 *     - a consumer of the death-map `firewalled` flag re-derives held-out status with `resolveLabelCohort`.
 *
 * (The registry-writer + drawer guard lives in `matrix-noncertifying-heldout-exposure.test.ts`.)
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const EXPOSURE_HELPER = 'scripts/lib/heldout-seed-exposure.ts'
const DRAW_PRIMITIVE = 'scripts/bench-ledger.ts'
const PREDICATE = 'scripts/lib/oss-corpus-manifest.mjs'
const DEATH_MAP = 'scripts/recall-death-map.mjs'
/**
 * Known bypass outside this stream's lease (follow-up): cassette-replay baselines aggregate rejection detail over
 * every target with no corpus manifest. The entry must be deleted once it passes `corpusManifest`.
 */
const KNOWN_DEATH_MAP_BYPASS = ['scripts/warm-farm-cassette-replay.mjs']

interface Source {
  path: string
  text: string
}

function scriptSources(): Source[] {
  const out: Source[] = []
  const walk = (dir: string): void => {
    for (const name of readdirSync(dir)) {
      if (name === 'node_modules') continue
      const abs = join(dir, name)
      if (statSync(abs).isDirectory()) walk(abs)
      else if (/\.(?:ts|mts|mjs|js)$/.test(name))
        out.push({ path: relative(REPO_ROOT, abs), text: readFileSync(abs, 'utf8') })
    }
  }
  walk(join(REPO_ROOT, 'scripts'))
  return out
}

const SOURCES = scriptSources()
const matching = (re: RegExp, except: readonly string[] = []) =>
  SOURCES.filter(s => !except.includes(s.path) && re.test(s.text))

describe('static guard: held-out seed executors record exposure', () => {
  test('every script that boots a salted held-out world records exposure through the helper', () => {
    const executors = matching(/\bheldOutSalt\s*:/)
    assert.ok(
      executors.some(s => s.path === 'scripts/benchmark-realistic.ts'),
      'guard is not vacuous',
    )
    for (const s of executors) {
      assert.match(
        s.text,
        /\brecordMatrixSeedExposure\s*\(/,
        `${s.path} boots held-out worlds unrecorded`,
      )
      assert.match(
        s.text,
        /from '\.\/lib\/heldout-seed-exposure\.ts'/,
        `${s.path} must use ${EXPOSURE_HELPER}`,
      )
    }
  })

  test('raw HMAC held-out listing stays inside the draw primitive', () => {
    assert.deepEqual(
      matching(/\blistHeldoutSeeds(?:WithIndices)?\s*\(/).map(s => s.path),
      [DRAW_PRIMITIVE],
    )
  })
})

describe('static guard: label-to-cohort reads route through the one predicate', () => {
  test('cohort vocabulary and raw manifest.repos reads live only in the predicate module', () => {
    assert.deepEqual(
      matching(/\bheld_out_(?:cve|sealed)\b|['"`]held_out_/).map(s => s.path),
      [PREDICATE],
    )
    assert.deepEqual(
      matching(/\bmanifest\??\.repos\b/, [PREDICATE]).map(s => s.path),
      [],
    )
  })

  test('every manifest loader resolves cohorts through the fail-closed predicate', () => {
    const loaders = matching(/\bloadManifest\b[^;]*from '[./]*(?:lib\/)?oss-corpus-manifest\.mjs'/)
    assert.ok(
      loaders.some(s => s.path === 'scripts/next-council-gate.mjs'),
      'guard is not vacuous',
    )
    for (const s of loaders) {
      assert.match(
        s.text,
        /\b(?:resolveLabelCohort|isHeldOutRepo|assertOfflineAuditAllowed)\s*\(/,
        `${s.path} loads the manifest without the held-out predicate`,
      )
    }
  })

  test('every recall-death-map report is built with a corpus manifest', () => {
    const callers = matching(/recall-death-map\.mjs['"]/, [DEATH_MAP])
    const bypass: string[] = []
    for (const s of callers) {
      const calls = [...s.text.matchAll(/\bbuildReport\s*\(\s*\{([^}]*)\}/g)]
      if (calls.some(c => !/\bcorpusManifest\b/.test(c[1]!))) bypass.push(s.path)
    }
    assert.ok(
      callers.some(s => s.path === 'scripts/next-council-gate.mjs'),
      'guard is not vacuous',
    )
    // Exact match: a new bypass fails, and a fixed known bypass must leave the list.
    assert.deepEqual(bypass.sort(), [...KNOWN_DEATH_MAP_BYPASS].sort())
  })

  test('a consumer of the death-map firewalled flag re-derives held-out status with the predicate', () => {
    for (const s of matching(/\.firewalled\b/, [DEATH_MAP])) {
      assert.match(
        s.text,
        /\bresolveLabelCohort\s*\(/,
        `${s.path} trusts an upstream firewalled flag alone`,
      )
    }
  })
})

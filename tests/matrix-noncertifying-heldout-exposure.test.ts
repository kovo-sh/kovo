/**
 * Every matrix run that draws or executes a held-out (certify-range) seed records exposure, whether
 * or not the run certifies, so a later `--certify` run never reuses an already-observed seed.
 *
 *   - `--held-out --allow-burned-dev` (non-certifying certify-domain draw) advances the certify cursor.
 *   - explicit non-certifying `--seeds <held-out>` marks those seeds exposed (explicit `--certify` refuses them).
 *   - clean twins: certify -> certify stays disjoint; dev seeds and smoke-domain draws leave the registry untouched.
 *   - real CLI: a non-certifying held-out run persists exposure before any cell runs.
 *   - static guard: one exposure helper; no held-out draw path in scripts/** bypasses it.
 *
 * Uses a synthetic salt only.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import { loadExposedSeedState } from '../scripts/bench-ledger.ts'
import { parseMatrixArgs, recordMatrixSeedExposure } from '../scripts/benchmark-agentic-matrix.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const MATRIX_SCRIPT = join(REPO_ROOT, 'scripts', 'benchmark-agentic-matrix.ts')
const TEST_SALT = 'matrix-noncertifying-exposure-test-salt-01'
const ENV = { KOVO_RB_HELDOUT_SALT: TEST_SALT }
const SHA = '0123456789ab'

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function exposedPathIn(t: TestContext): string {
  return join(tmp(t, 'matrix-exposure-'), 'EXPOSED_SEEDS.json')
}

describe('non-certifying held-out runs record exposure', () => {
  test('--held-out --allow-burned-dev draw is skipped by the next --certify draw', t => {
    const exposedPath = exposedPathIn(t)
    const dev = parseMatrixArgs(
      ['--held-out', '--allow-burned-dev', '--no-llm', '--exposed-seeds', exposedPath],
      ENV,
    )
    assert.equal(dev.certifying, false)
    assert.equal(dev.seeds.length, 3)
    recordMatrixSeedExposure(dev, 'dev-run', SHA)

    const state = loadExposedSeedState(exposedPath)
    assert.deepEqual([...state.exposedSeeds].sort(), [...dev.seeds].sort())
    const cert = parseMatrixArgs(['--certify', '--no-llm', '--exposed-seeds', exposedPath], ENV)
    assert.equal(cert.certifying, true)
    assert.deepEqual(
      cert.seeds.filter(seed => dev.seeds.includes(seed)),
      [],
    )
    assert.ok(cert.heldoutDraw!.startIndex > dev.heldoutDraw!.endIndex)
  })

  test('explicit insufficient held-out seeds are refused by a later explicit --certify', t => {
    const exposedPath = exposedPathIn(t)
    const dev = parseMatrixArgs(
      ['--seeds', '1000123,1000456', '--no-llm', '--exposed-seeds', exposedPath],
      ENV,
    )
    assert.equal(dev.certifying, false)
    assert.match(dev.nonCertifyingReason ?? '', /insufficient-heldout-seeds/)
    recordMatrixSeedExposure(dev, 'dev-explicit', SHA)

    assert.throws(
      () =>
        parseMatrixArgs(
          ['--certify', '--seeds', '1000123,1000456,1000789', '--exposed-seeds', exposedPath],
          ENV,
        ),
      /already exposed.*1000123,1000456/,
    )
  })

  test('clean twins: fresh certify still certifies; dev seeds record nothing; smoke draws record as smoke', t => {
    const exposedPath = exposedPathIn(t)
    const first = parseMatrixArgs(['--certify', '--no-llm', '--exposed-seeds', exposedPath], ENV)
    assert.equal(first.certifying, true)
    recordMatrixSeedExposure(first, 'cert-1', SHA)
    const second = parseMatrixArgs(['--certify', '--no-llm', '--exposed-seeds', exposedPath], ENV)
    assert.equal(second.certifying, true)
    assert.deepEqual(
      second.seeds.filter(seed => first.seeds.includes(seed)),
      [],
    )
    const fresh = parseMatrixArgs(
      ['--certify', '--seeds', '1000111,1000222,1000333', '--exposed-seeds', exposedPath],
      ENV,
    )
    assert.equal(fresh.certifying, true)

    const devOnly = parseMatrixArgs(['--seeds', '1,2', '--exposed-seeds', exposedPath], ENV)
    recordMatrixSeedExposure(devOnly, 'dev-only', SHA)
    const smoke = parseMatrixArgs(['--held-out', '--smoke', '--exposed-seeds', exposedPath], ENV)
    recordMatrixSeedExposure(smoke, 'smoke', SHA)
    assert.deepEqual(
      loadExposedSeedState(exposedPath).records.map(r => r.domain),
      ['certify', 'smoke'],
    )

    const untouched = exposedPathIn(t)
    recordMatrixSeedExposure(
      parseMatrixArgs(['--exposed-seeds', untouched], ENV),
      'default-dev',
      SHA,
    )
    assert.equal(existsSync(untouched), false)
  })

  test('CLI: a non-certifying held-out run persists exposure before any cell runs', async t => {
    const dir = tmp(t, 'matrix-exposure-cli-')
    const exposedPath = join(dir, 'EXPOSED_SEEDS.json')
    // A regular file as the out-dir parent fails the run right after exposure is recorded, before any cell spawns.
    const blocker = join(dir, 'blocker')
    writeFileSync(blocker, '')
    const run = async (
      args: readonly string[],
    ): Promise<{ code: number | null; stderr: string }> => {
      const { child } = spawnDisposable(t, process.execPath, [MATRIX_SCRIPT, ...args], {
        cwd: REPO_ROOT,
        env: { ...process.env, ...ENV },
        stdio: ['ignore', 'ignore', 'pipe'],
      })
      let stderr = ''
      child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
      const code = await new Promise<number | null>(done =>
        child.once('close', exitCode => done(exitCode)),
      )
      return { code, stderr }
    }

    const dev = await run([
      '--held-out',
      '--allow-burned-dev',
      '--no-llm',
      '--no-ledger',
      '--exposed-seeds',
      exposedPath,
      '--out-dir',
      join(blocker, 'out'),
    ])
    assert.notEqual(dev.code, 0)
    const state = loadExposedSeedState(exposedPath)
    assert.equal(state.records.length, 1)
    const observed = [...state.exposedSeeds]
    assert.equal(observed.length, 3)

    const reuse = await run([
      '--certify',
      '--no-llm',
      '--seeds',
      observed.join(','),
      '--exposed-seeds',
      exposedPath,
      '--out-dir',
      join(dir, 'out'),
    ])
    assert.equal(reuse.code, 2, reuse.stderr)
    assert.match(reuse.stderr, /already exposed/)
    assert.equal(existsSync(join(dir, 'out')), false)
  })
})

describe('static guard: one held-out exposure path', () => {
  const EXPOSURE_HELPER = 'scripts/lib/heldout-seed-exposure.ts'
  const REGISTRY = 'scripts/bench-ledger.ts'
  const STORE = 'scripts/lib/heldout-exposed-seed-store.ts'

  function scriptSources(): { path: string; text: string }[] {
    const out: { path: string; text: string }[] = []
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

  test('only the exposure helper writes the registry, and every held-out drawer routes through it', () => {
    const sources = scriptSources()
    const writers = sources
      .filter(s => /\brecordExposedHeldoutSeeds\s*\(/.test(s.text))
      .map(s => s.path)
      .sort()
    assert.deepEqual(writers, [REGISTRY, STORE, EXPOSURE_HELPER].sort())
    // Draw-time exposure recording is a second path; scripts must not opt into it.
    assert.deepEqual(
      sources
        .filter(s => s.path !== REGISTRY && /\brecordExposure\s*:/.test(s.text))
        .map(s => s.path),
      [],
    )

    const drawers = sources.filter(
      s => s.path !== REGISTRY && /\bdrawUnburnedHeldoutSeeds(?:WithMeta)?\s*\(/.test(s.text),
    )
    assert.ok(drawers.length > 0)
    for (const drawer of drawers) {
      assert.match(
        drawer.text,
        /\brecordMatrixSeedExposure\s*\(/,
        `${drawer.path} draws held-out seeds without the exposure helper`,
      )
    }
    const helper = sources.find(s => s.path === EXPOSURE_HELPER)!
    assert.doesNotMatch(
      helper.text,
      /\bcertifying\b/,
      'exposure must not be gated on the certify flag',
    )
  })
})

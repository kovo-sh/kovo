/**
 * Bench ledger provenance, effective-config fingerprint, held-out exposure and matrix gate hygiene.
 *
 *   - Reading a ledger never runs git provenance: rows whose commit is not an ancestor of HEAD
 *     (bisect / older checkout) still read and promote around; NEW rows stay git-verified on append.
 *   - Numeric/boolean budget env vars whose names contain a credential-ish substring are fingerprinted.
 *   - Certifying matrix draws are persisted to the exposure registry; explicit reuse is refused,
 *     end to end through the real CLI, and a dirty tree fails before any cell spend.
 *   - ModelGate never grows the AIMD ceiling on a final 429; docker failures never read as 0.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  LEDGER_SCHEMA_VERSION,
  appendLedgerRow,
  computeEffectiveConfig,
  loadExposedSeedState,
  promoteLedgerRows,
  readLedgerRows,
  type LedgerRow,
} from '../scripts/bench-ledger.ts'
import { parseMatrixArgs, recordMatrixSeedExposure } from '../scripts/benchmark-agentic-matrix.ts'
import { CellReaper, ModelGate, countActiveWorkers } from '../scripts/benchmark-parallel.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const MATRIX_SCRIPT = join(REPO_ROOT, 'scripts', 'benchmark-agentic-matrix.ts')
const TEST_SALT = 'bench-ledger-provenance-test-salt-0123'

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function gitIn(dir: string, ...args: string[]): string {
  return execFileSync('git', args, {
    cwd: dir,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Kovo Test',
      GIT_AUTHOR_EMAIL: 'test@kovo.local',
      GIT_COMMITTER_NAME: 'Kovo Test',
      GIT_COMMITTER_EMAIL: 'test@kovo.local',
    },
  }).trim()
}

/** main <- root, plus a `side` commit that is NOT an ancestor of main's HEAD. */
function initRepo(dir: string): { mainSha: string; sideSha: string } {
  gitIn(dir, 'init', '-b', 'main')
  writeFileSync(join(dir, 'README.md'), 'root\n')
  gitIn(dir, 'add', 'README.md')
  gitIn(dir, 'commit', '-m', 'root')
  gitIn(dir, 'checkout', '-b', 'side')
  writeFileSync(join(dir, 'side.txt'), 'side\n')
  gitIn(dir, 'add', 'side.txt')
  gitIn(dir, 'commit', '-m', 'side')
  const sideSha = gitIn(dir, 'rev-parse', '--short=12', 'HEAD')
  gitIn(dir, 'checkout', 'main')
  return { mainSha: gitIn(dir, 'rev-parse', '--short=12', 'HEAD'), sideSha }
}

function row(overrides: Partial<LedgerRow>): LedgerRow {
  return {
    schemaVersion: LEDGER_SCHEMA_VERSION,
    recordedAt: '2026-12-10T00:00:00.000Z',
    suite: 'realistic-bench',
    gitSha: '0'.repeat(12),
    dirty: false,
    benchmarkVersion: 'a'.repeat(64),
    effectiveConfigHash: 'b'.repeat(64),
    app: 'acme-saas',
    split: 'dev',
    mode: 'grey-box',
    llm: 'deterministic-no-llm',
    seed: 1,
    repeat: 1,
    certifying: false,
    reportable: true,
    status: 'VALID',
    targets: 2,
    confirmed: 1,
    recall: 0.5,
    rawPrecision: 1,
    strictPrecision: 1,
    precision: 1,
    decoyFalsePositives: 0,
    unmatchedFalsePositives: 0,
    costUsd: 0,
    ...overrides,
  }
}

async function runMatrixCli(
  t: TestContext,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<{ code: number | null; stderr: string }> {
  const { child } = spawnDisposable(t, process.execPath, [MATRIX_SCRIPT, ...args], {
    cwd: REPO_ROOT,
    env: { ...process.env, KOVO_RB_HELDOUT_SALT: TEST_SALT, ...env },
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  let stderr = ''
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
  const code = await new Promise<number | null>(done =>
    child.once('close', exitCode => done(exitCode)),
  )
  return { code, stderr }
}

describe('ledger reads are schema-only; git provenance is enforced on append', () => {
  test('a non-ancestor historical row reads and does not block promoting a new row', t => {
    const repo = tmp(t, 'ledger-prov-')
    const { mainSha, sideSha } = initRepo(repo)
    const ledger = join(repo, 'ledger.jsonl')
    writeFileSync(ledger, `${JSON.stringify(row({ gitSha: sideSha, seed: 7 }))}\n`)

    const rows = readLedgerRows(ledger, repo)
    assert.equal(rows.length, 1)
    assert.equal(rows[0]!.gitSha, sideSha)

    const fresh = join(repo, 'fresh.jsonl')
    writeFileSync(fresh, `${JSON.stringify(row({ gitSha: mainSha, seed: 8 }))}\n`)
    const promoted = promoteLedgerRows(fresh, { targetLedgerPath: ledger, repoRoot: repo })
    assert.equal(promoted.promoted, 1)
    assert.equal(readLedgerRows(ledger, repo).length, 2)

    // A NEW row with a fake SHA is still refused at append/promote time.
    const fake = join(repo, 'fake.jsonl')
    writeFileSync(fake, `${JSON.stringify(row({ gitSha: 'abc123def456', seed: 9 }))}\n`)
    assert.throws(
      () => promoteLedgerRows(fake, { targetLedgerPath: ledger, repoRoot: repo }),
      /does not resolve to a commit/,
    )
    assert.throws(
      () => appendLedgerRow(row({ gitSha: sideSha, seed: 10 }), ledger, repo),
      /not an ancestor of HEAD/,
    )
  })
})

describe('effectiveConfigHash fingerprints numeric budget knobs', () => {
  test('numeric values of credential-ish names change the hash; credential values stay excluded', () => {
    const hash = (
      env: NodeJS.ProcessEnv,
      extra?: Record<string, string | number | boolean | null>,
    ) => computeEffectiveConfig({ env, ...(extra ? { extra } : {}) })
    const base = hash({ KOVO_ORIGIN_QUARANTINE_MIN_DISTINCT_PATHS: '3' })
    assert.notEqual(
      base.effectiveConfigHash,
      hash({ KOVO_ORIGIN_QUARANTINE_MIN_DISTINCT_PATHS: '5' }).effectiveConfigHash,
    )
    assert.notEqual(
      hash({ KOVO_OOB_MAX_CALLBACKS_PER_TOKEN: '4' }).effectiveConfigHash,
      hash({ KOVO_OOB_MAX_CALLBACKS_PER_TOKEN: '8' }).effectiveConfigHash,
    )
    assert.equal(base.effectiveConfig.kovoEnv.KOVO_ORIGIN_QUARANTINE_MIN_DISTINCT_PATHS, '3')
    assert.notEqual(
      hash({}, { maxTokens: 100 }).effectiveConfigHash,
      hash({}, { maxTokens: 200 }).effectiveConfigHash,
    )

    const secret = hash({
      KOVO_PROVIDER_API_KEY: 'sk-live-abcdef0123456789',
      KOVO_SESSION_TOKEN: '12a9f0e1c',
    })
    assert.equal(secret.effectiveConfigHash, hash({}).effectiveConfigHash)
    assert.deepEqual(secret.effectiveConfig.kovoEnv, {})
  })
})

describe('certifying held-out draws persist exposure', () => {
  test('consecutive certify draws are disjoint and explicit reuse is refused or downgraded', t => {
    const exposedPath = join(tmp(t, 'exposed-'), 'EXPOSED_SEEDS.json')
    const env = { KOVO_RB_HELDOUT_SALT: TEST_SALT }
    const first = parseMatrixArgs(['--certify', '--no-llm', '--exposed-seeds', exposedPath], env)
    assert.equal(first.certifying, true)
    assert.ok(first.heldoutDraw)
    recordMatrixSeedExposure(first, 'cert-first', '0123456789ab')
    const state = loadExposedSeedState(exposedPath)
    assert.equal(state.highestIndex, first.heldoutDraw.endIndex)
    assert.deepEqual([...state.exposedSeeds].sort(), [...first.seeds].sort())

    const second = parseMatrixArgs(['--certify', '--no-llm', '--exposed-seeds', exposedPath], env)
    assert.ok(second.heldoutDraw!.startIndex > first.heldoutDraw.endIndex)
    assert.deepEqual(
      second.seeds.filter(seed => first.seeds.includes(seed)),
      [],
    )

    const reused = first.seeds.join(',')
    assert.throws(
      () => parseMatrixArgs(['--certify', '--seeds', reused, '--exposed-seeds', exposedPath], env),
      /already exposed/,
    )
    const heldOut = parseMatrixArgs(
      ['--held-out', '--seeds', reused, '--exposed-seeds', exposedPath],
      env,
    )
    assert.equal(heldOut.certifying, false)
    assert.match(heldOut.nonCertifyingReason ?? '', /exposed-heldout-seed/)

    // Smoke draws are recorded as smoke exposure: seeds exposed, certify cursor untouched.
    const before = loadExposedSeedState(exposedPath).highestIndex
    const smoke = parseMatrixArgs(['--held-out', '--smoke', '--exposed-seeds', exposedPath], env)
    recordMatrixSeedExposure(smoke, 'smoke', '0123456789ab')
    const after = loadExposedSeedState(exposedPath)
    assert.deepEqual(
      after.records.map(r => r.domain),
      ['certify', 'smoke'],
    )
    assert.equal(after.highestIndex, before)
    for (const seed of smoke.seeds) assert.ok(after.exposedSeeds.has(seed))
  })

  test('CLI: --certify --seeds <exposed> exits 2 before any cell runs', async t => {
    const dir = tmp(t, 'exposed-cli-')
    const exposedPath = join(dir, 'EXPOSED_SEEDS.json')
    const first = parseMatrixArgs(['--certify', '--no-llm', '--exposed-seeds', exposedPath], {
      KOVO_RB_HELDOUT_SALT: TEST_SALT,
    })
    recordMatrixSeedExposure(first, 'cert-cli', '0123456789ab')
    const out = await runMatrixCli(
      t,
      [
        '--certify',
        '--no-llm',
        '--seeds',
        first.seeds.join(','),
        '--exposed-seeds',
        exposedPath,
        '--out-dir',
        join(dir, 'out'),
      ],
      {},
    )
    assert.equal(out.code, 2, out.stderr)
    assert.match(out.stderr, /already exposed/)
    assert.equal(existsSync(join(dir, 'out')), false)
  })

  test('CLI: a certifying run on a dirty tree fails before spend and records no exposure', async t => {
    const repo = tmp(t, 'dirty-cli-')
    initRepo(repo)
    writeFileSync(join(repo, 'README.md'), 'dirty\n')
    const exposedPath = join(repo, 'EXPOSED_SEEDS.json')
    const out = await runMatrixCli(
      t,
      ['--certify', '--no-llm', '--exposed-seeds', exposedPath, '--out-dir', join(repo, 'out')],
      { GIT_DIR: join(repo, '.git'), GIT_WORK_TREE: repo },
    )
    assert.equal(out.code, 2, out.stderr)
    assert.match(out.stderr, /clean git tree/)
    assert.equal(existsSync(exposedPath), false)
    assert.equal(existsSync(join(repo, 'out')), false)
  })
})

describe('parallel primitives fail closed', () => {
  test('a final 429 shrinks the AIMD ceiling and is surfaced, never counted as success', async () => {
    let calls = 0
    const fetchImpl = (async () => {
      calls += 1
      return new Response('rate limited', { status: 429, headers: { 'retry-after': '0' } })
    }) as typeof fetch
    const gate = new ModelGate({
      maxInFlightStreams: 8,
      maxAttempts: 2,
      fetchImpl,
      sleep: async () => {},
    })
    const response = await gate.forward('https://example.invalid/v1/responses', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from('{}'),
    })
    assert.equal(response.status, 429)
    assert.equal(await response.text(), 'rate limited')
    const stats = gate.stats()
    assert.equal(calls, 2)
    assert.equal(stats.increases, 0)
    assert.equal(stats.decreases, 2)
    assert.equal(stats.inFlight, 0)
  })

  test('docker failures surface as unknown, never as zero workers/orphans', async t => {
    const failing = new CellReaper(['cell-a'], {
      dockerRunner: async () => {
        throw new Error('daemon down')
      },
    })
    assert.equal(await failing.orphans(), null)
    assert.equal(await failing.reap('cell-a'), 0)

    const shimDir = tmp(t, 'docker-shim-')
    const shim = join(shimDir, 'docker')
    const originalPath = process.env.PATH
    t.after(() => {
      process.env.PATH = originalPath
    })
    process.env.PATH = `${shimDir}:/usr/bin:/bin`
    writeFileSync(shim, '#!/bin/sh\necho "permission denied" >&2\nexit 1\n')
    chmodSync(shim, 0o755)
    await assert.rejects(countActiveWorkers(), /permission denied/)
    writeFileSync(shim, '#!/bin/sh\nprintf "aaa\\nbbb\\n"\n')
    assert.equal(await countActiveWorkers(), 2)
    rmSync(shim)
    process.env.PATH = shimDir
    assert.equal(await countActiveWorkers(), 0, 'no docker CLI means no cell containers can exist')
  })
})

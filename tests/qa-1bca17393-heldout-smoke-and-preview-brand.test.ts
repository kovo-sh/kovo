/**
 * QA bug-hunt 1bca17393 regressions.
 *
 *   p4 (held-out seed exposure): held-out seeds executed under a verified smoke-domain draw are recorded in the
 *   exposure registry (as `domain: 'smoke'`), so `--certify --seeds <smoke seed>` refuses the reuse and a certify
 *   draw skips the seed value; the certify index cursor never moves for smoke exposure, a matrix child re-recording
 *   its parent's smoke draw adds no duplicate, and dev seeds stay out of the registry (clean twin).
 *
 *   P2 (`ClippedBodyPreview` brand leak): the store's `getExchange` exposes ONLY the sealed body plane — no plain
 *   `body` string is re-exported (type-level and at runtime), and a truncated body reads back as `null` through
 *   `sealedBodyCompleteText`, never as its clipped preview text.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import { listHeldoutSeedsWithIndices } from '../benchmarks/realistic-bench/generator/seeds.ts'
import {
  drawUnburnedHeldoutSeeds,
  loadExposedSeedState,
  recordExposedHeldoutSeeds,
} from '../scripts/bench-ledger.ts'
import { recordMatrixSeedExposure } from '../scripts/lib/heldout-seed-exposure.ts'
import { sealedBodyCompleteText } from '../src/server/core/http/sealed-stored-body.ts'
import { Store } from '../src/server/store.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const REALISTIC = join(REPO_ROOT, 'scripts', 'benchmark-realistic.ts')
const MATRIX = join(REPO_ROOT, 'scripts', 'benchmark-agentic-matrix.ts')
const TEST_SALT = 'qa-1bca17393-heldout-smoke-test-salt-01'

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'qa-1bca17393-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function run(t: TestContext, script: string, argv: string[]) {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_RB_HELDOUT_SALT: TEST_SALT,
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_DATA_DIR
  const { child } = spawnDisposable(t, process.execPath, [script, ...argv], {
    cwd: REPO_ROOT,
    env,
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  let stderr = ''
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
  const code = await new Promise<number | null>(done =>
    child.once('close', exitCode => done(exitCode)),
  )
  return { code, stderr }
}

describe('p4: smoke-domain held-out seeds are recorded as exposure', { concurrency: true }, () => {
  test('real CLI: a smoke-draw run records its seed; matrix --certify --seeds then refuses it', async t => {
    const dir = tmp(t)
    const exposedPath = join(dir, 'EXPOSED_SEEDS.json')
    const [smokeSeed] = listHeldoutSeedsWithIndices(1, TEST_SALT, {
      startIndex: 0,
      domain: 'smoke',
    })
    const seed = smokeSeed!.seed
    // Cells fail fast on the missing resume checkpoint, after exposure is recorded (no app boots).
    const smoke = await run(t, REALISTIC, [
      '--app',
      'acme-saas',
      '--held-out',
      '--seeds',
      String(seed),
      '--heldout-smoke-draw',
      '0:0',
      '--resume-snapshot',
      join(dir, 'no-such-snapshot'),
      '--exposed-seeds',
      exposedPath,
      '--out-dir',
      join(dir, 'out'),
      '--no-ledger',
    ])
    assert.notEqual(smoke.code, 0)
    assert.doesNotMatch(smoke.stderr, /unknown flag|smoke HMAC domain/)
    const state = loadExposedSeedState(exposedPath)
    assert.ok(state.exposedSeeds.has(seed), smoke.stderr)
    assert.deepEqual(
      state.records.map(r => [r.domain, r.startIndex, r.endIndex, r.seeds]),
      [['smoke', 0, 0, [seed]]],
    )
    assert.equal(state.highestIndex, -1, 'smoke exposure never advances the certify cursor')

    const certify = await run(t, MATRIX, [
      '--certify',
      '--no-llm',
      '--seeds',
      `${seed},1000003,1000004`,
      '--exposed-seeds',
      exposedPath,
      '--out-dir',
      join(dir, 'matrix-out'),
    ])
    assert.equal(certify.code, 2, certify.stderr)
    assert.match(certify.stderr, new RegExp(`already exposed by an earlier run: ${seed}`))
    assert.equal(existsSync(join(dir, 'matrix-out')), false, 'refused before any cell')
  })

  test('a smoke re-record (matrix child) is deduped; certify draws skip smoke-exposed seed values', t => {
    const dir = tmp(t)
    const exposedPath = join(dir, 'EXPOSED_SEEDS.json')
    const smokeSeeds = listHeldoutSeedsWithIndices(2, TEST_SALT, { startIndex: 0, domain: 'smoke' })
    const input = {
      seeds: smokeSeeds.map(s => s.seed),
      heldoutDraw: { domain: 'smoke' as const, startIndex: 0, endIndex: smokeSeeds[1]!.index },
      exposedSeedsPath: exposedPath,
    }
    recordMatrixSeedExposure(input, 'parent', 'sha')
    recordMatrixSeedExposure(input, 'child', 'sha')
    assert.equal(loadExposedSeedState(exposedPath).records.length, 1, 'child re-record is a no-op')

    // A smoke record holding a seed value the certify domain would draw first: the draw must skip it.
    const [firstCertify] = listHeldoutSeedsWithIndices(1, TEST_SALT, {
      startIndex: 0,
      domain: 'certify',
    })
    recordExposedHeldoutSeeds(
      {
        certificateId: 'smoke-collision',
        domain: 'smoke',
        startIndex: 0,
        endIndex: 0,
        seeds: [firstCertify!.seed],
      },
      exposedPath,
    )
    const state = loadExposedSeedState(exposedPath)
    assert.equal(state.highestIndex, -1)
    const drawn = drawUnburnedHeldoutSeeds(3, TEST_SALT, undefined, REPO_ROOT, { exposedPath })
    assert.equal(drawn.includes(firstCertify!.seed), false)
  })

  test('clean twin: dev seeds and certify draws keep their existing registry shape', t => {
    const dir = tmp(t)
    const exposedPath = join(dir, 'EXPOSED_SEEDS.json')
    recordMatrixSeedExposure({ seeds: [1, 2, 3], exposedSeedsPath: exposedPath }, 'dev', 'sha')
    assert.equal(existsSync(exposedPath), false, 'dev seeds are never held-out exposure')
    const certify = listHeldoutSeedsWithIndices(3, TEST_SALT, { startIndex: 0, domain: 'certify' })
    recordMatrixSeedExposure(
      {
        seeds: certify.map(s => s.seed),
        heldoutDraw: { domain: 'certify', startIndex: 0, endIndex: certify[2]!.index },
        exposedSeedsPath: exposedPath,
      },
      'cert',
      'sha',
    )
    const state = loadExposedSeedState(exposedPath)
    assert.deepEqual(
      state.records.map(r => r.domain),
      ['certify'],
    )
    assert.equal(state.highestIndex, certify[2]!.index)
  })
})

const ORIGIN = 'https://brand.example'
const sha = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')

function storeWithExchange(t: TestContext, body: string) {
  const dir = mkdtempSync(join(tmpdir(), 'qa-1bca17393-store-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'brand',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Preview brand.',
    sourceMode: 'public',
    capabilityTier: 1,
    budgetUsd: 1,
    budgetRequests: 50,
    maxRpsPerOrigin: 10,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  const run = store.run(runId)
  const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'Brand worker', 'Read.')
  const saved = store.recordExchange({
    runId,
    assignmentId: worker.id,
    scopeRevision: 1,
    origin: ORIGIN,
    finalOrigin: ORIGIN,
    redirectOrigins: [],
    method: 'GET',
    pathAndQuery: '/api/items',
    personaHandle: 'persona_a',
    status: 200,
    mediaType: 'application/json',
    reqHeaders: { accept: 'application/json' },
    respHeaders: { 'content-type': 'application/json' },
    body,
    durationMs: 1,
  })
  return { store, runId, exchangeId: saved.id }
}

describe('P2: getExchange never re-exports a clipped preview as a plain body', () => {
  test('complete body: only the sealed plane is returned; no plain `body` key', t => {
    const body = `{"items":[${Array.from({ length: 900 }, (_, i) => `{"n":${i}}`).join(',')}]}`
    const { store, runId, exchangeId } = storeWithExchange(t, body)
    const row = store.getExchange(runId, exchangeId)
    assert.equal(Object.hasOwn(row, 'body'), false, 'no plain body string beside the sealed plane')
    // @ts-expect-error -- the plain `body` field is gone from the return type (brand cannot be unwrapped silently).
    assert.equal(row.body, undefined)
    assert.equal(sealedBodyCompleteText(row.sealedBody), body)
    assert.ok(row.bodyPreview.length < body.length)
  })

  test('truncated body (sha mismatch): reads back null, never as the clipped preview text', t => {
    const body = `{"items":[${Array.from({ length: 900 }, (_, i) => `{"n":${i}}`).join(',')}]}`
    const { store, runId, exchangeId } = storeWithExchange(t, body)
    store.client
      .prepare('UPDATE broker_exchanges SET body_sha256 = ? WHERE id = ?')
      .run(sha('other'), exchangeId)
    const row = store.getExchange(runId, exchangeId)
    assert.equal(Object.hasOwn(row, 'body'), false)
    assert.equal(row.sealedBody.kind, 'truncated')
    assert.equal(sealedBodyCompleteText(row.sealedBody), null)
    assert.equal(
      row.sealedBody.kind === 'truncated' && row.sealedBody.preview.clippedText,
      row.bodyPreview,
      'the clipped preview is reachable only through the explicit brand read',
    )
  })
})

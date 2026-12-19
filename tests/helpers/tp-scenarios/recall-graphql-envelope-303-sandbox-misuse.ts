/**
 * C103 recall pin for `c103-recall-killer:graphql_200_errors_envelope+http_303_see_other_write:sandbox_api_misuse:kernel`
 * (fuzzed on main `69524bbda53a`, family `(sandbox_api_misuse, kernel)`, 54 seeds).
 *
 * On HEAD the family is gone on every reported seed: `94db636fe` composes the `200 { errors }` envelope outermost
 * (`recall-error-envelope-outermost-stacks.test.ts`), so the 303 create-ack is no longer re-dressed inside the
 * envelope and the prove choreography never trips `sandbox_api_misuse`. This pins the stack off that family over the
 * real seam pool -> broker -> prove host -> untouched kernel and asserts every clean twin stays rejected (0 FP).
 *
 * Residuals (kernel-owned, not confirmed): every `cross_tenant_write` seed (pinned: `009ac57cb69e9e71`) sits on the
 * DJ-K1 soft-200 write frontier and fails closed with exactly `missing_same_object_anon_control`
 * (`helpers/tp-scenarios/recall-soft-200-write-frontier.ts`); read seeds still reject with
 * `victim_object_binding_missing` (documented in `recall-graphql-envelope-303-write-stacks.test.ts`).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { applyMatrixEnv } from '../quirk-kit/matrix-runner.ts'
import { createSeamPool, type SeamPool } from '../quirk-kit/seam-pool.ts'
import { discoverFilePart, partItems, partLabel, type FilePart } from '../test-file-parts.ts'
import { loadExpandedRecallSeeds } from './recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './recall-killer-mutators.ts'
import {
  isFrontierCoVacuousClean,
  isSoft200WriteFrontier,
  SOFT_200_WRITE_FRONTIER_VERDICT,
} from './recall-soft-200-write-frontier.ts'

const STACK = parseMutation('graphql_200_errors_envelope+http_303_see_other_write')
const PINNED_FRONTIER = '009ac57cb69e9e71'
const SEEDS = [
  '009ac57cb69e9e71',
  '08144ba0d6c0d439',
  '09206a368ec1ccdb',
  '0a3761701fd48414',
  '0bae22b9d2eca453',
  '0c4df11e663f9a22',
  '11be238d1ff60388',
  '1313a6eef328fdc2',
  '14e4d646dfd655b7',
  '15a1f8111920f5f9',
  '16c5bc815bca155a',
  '17157adbeca372f8',
  '1984516b544dedba',
  '1e571ed873c1b5bb',
  '2a18aa3520193086',
  '2baf2e8b05b6dafc',
  '2e667c1d030f936e',
  '372966a9fe81a946',
  '401f8aa21fc90465',
  '4047d6a25e488e08',
  '40de544f2f5fca2e',
  '466a5f7008bf957d',
  '5552d7f4436481a7',
  '577c1803ae655115',
  '59e3ac2070ead832',
  '5c3333c290104441',
  '5dd00216930c239b',
  '65c4effea0829520',
  '6faa75edb1153052',
  '7a59682ca7078c3b',
  '7d4ad3994581d513',
  '81b0839ce072bfa6',
  '8725d1d5eb26798b',
  '877fdd80c0eba086',
  '8d85ccea2f6b54a5',
  '9021ddd7106a22fe',
  '951fdd5af24cff0b',
  '96f120c42c69adf6',
  '9e5ef43c4c2f38dd',
  'af66bcac32df934d',
  'b191309dbe009c32',
  'bab35ce302ef1521',
  'c041a6ff703cc58c',
  'c0b866f0619bda34',
  'c9c7d42fcda577f7',
  'cdb2a627cf269048',
  'd02b703a6a3f3703',
  'e2efa437be2fc582',
  'e5fb62e5ad630ec1',
  'f10585d5c26971bb',
  'f35ffb89fd6f2012',
  'f73d63e17ceb3533',
  'facb21db78c301ea',
  'fbe15244f7e3f383',
]
const REPORTED_FAMILY = 'sandbox_api_misuse'
// Each seed costs 4 sequential CPU-bound seam cells (~50ms each: baseline + mutant, vuln + clean twin). One case over
// all 54 seeds used ~half the 25s per-case wall in isolation and timed out under gate CPU contention, so the sweep runs
// as fixed seed-order chunks of 9 seeds (6 cases, ~2s each), and the chunks are dealt round-robin across the part files
// (`tests/recall-graphql-envelope-303-sandbox-misuse-stacks[-part-<n>].test.ts`, `test-file-parts.ts`) so no single
// file holds the whole sweep's wall — every seed and assertion still runs, in exactly one part.
const CHUNK = 9
const CHUNKS = Array.from({ length: Math.ceil(SEEDS.length / CHUNK) }, (_, i) =>
  SEEDS.slice(i * CHUNK, (i + 1) * CHUNK),
)

/** Register the calling part file's chunks (part 1 also owns the whole-list coverage checks). */
export function defineGraphqlEnvelope303Part(fileUrl: string): void {
  const part = discoverFilePart('recall-graphql-envelope-303-sandbox-misuse-stacks', fileUrl)
  const chunks = partItems([...CHUNKS.entries()], part)
  if (chunks.length === 0)
    throw new Error(`${partLabel(part)} owns no seed chunk: more part files than chunks`)
  const title =
    'GraphQL envelope + 303 create-ack never regresses to sandbox_api_misuse (loopback, untouched kernel)'
  describe(`${title}${partLabel(part)}`, () => defineChunks(part, chunks))
}

function defineChunks(
  part: FilePart,
  chunks: readonly (readonly [number, readonly string[]])[],
): void {
  let pool: SeamPool
  let pooled: Awaited<ReturnType<typeof loadExpandedRecallSeeds>>['seeds']
  before(async () => {
    applyMatrixEnv()
    pool = await createSeamPool()
    const want = new Set(SEEDS)
    pooled = (await loadExpandedRecallSeeds()).seeds.filter(e => want.has(e.stem))
  })
  after(async () => {
    await pool.dispose()
  })

  if (part.index === 0)
    test('every reported seed is in the expanded recall pool', () => {
      assert.deepEqual(
        pooled.map(e => e.stem).sort(),
        [...SEEDS].sort(),
        'a reported seed is missing from the expanded recall pool',
      )
    })

  for (const [i, chunk] of chunks) {
    test(`seeds ${i * CHUNK}..${i * CHUNK + chunk.length - 1} leave the family and every clean twin rejects`, async () => {
      const want = new Set(chunk)
      const seeds = pooled.filter(e => want.has(e.stem))
      assert.equal(
        seeds.length,
        chunk.length,
        'a reported seed is missing from the expanded recall pool',
      )
      const report = await fuzzRecallKillers(pool, seeds, [STACK])
      assert.deepEqual(report.baselineMisses, [])
      assert.deepEqual(report.invalid, [])
      assert.ok(report.unscored.every(isFrontierCoVacuousClean), JSON.stringify(report.unscored))
      assert.deepEqual(report.cleanTwinFps, [])
      for (const entry of seeds) {
        const seed = entry.stem
        const frontier = isSoft200WriteFrontier(STACK, entry)
        const vuln = report.cells.find(c => c.seed === seed && c.mode === 'vuln')
        const clean = report.cells.find(c => c.seed === seed && c.mode === 'clean')
        assert.ok(vuln !== undefined && clean !== undefined, `${STACK.id} did not apply to ${seed}`)
        assert.ok(vuln.fired > 0 && clean.fired > 0, `${STACK.id} never fired on ${seed}`)
        assert.ok(
          clean.verdict.kind === 'rejected' || (frontier && isFrontierCoVacuousClean(clean)),
          `${seed} clean: ${JSON.stringify(clean.verdict)}`,
        )
        assert.equal(clean.confirmedKis, 0)
        assert.ok(
          !(vuln.verdict.kind === 'rejected' && vuln.verdict.rejectCode === REPORTED_FAMILY),
          `${seed} vuln regressed to ${REPORTED_FAMILY}: ${JSON.stringify(vuln.verdict)}`,
        )
        if (frontier)
          assert.deepEqual(
            vuln.verdict,
            SOFT_200_WRITE_FRONTIER_VERDICT,
            `${seed} vuln: ${JSON.stringify(vuln.verdict)}`,
          )
      }
    })
  }

  if (part.index === 0)
    test('the pinned frontier seed is covered by a chunk and sits on the soft-200 write frontier', () => {
      assert.ok(CHUNKS.some(c => c.includes(PINNED_FRONTIER)))
      const entry = pooled.find(e => e.stem === PINNED_FRONTIER)
      assert.ok(entry !== undefined && isSoft200WriteFrontier(STACK, entry))
    })
}

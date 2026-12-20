// @kernel
/**
 * DJ-BL4 S3: the proof kernel sits in no import SCC (value or type-only) and can never be baselined into one.
 *
 *  1. The committed `scripts/kernel-cycle-baseline.json` names 0 `src/server/proof-kernel/**` paths, and the live
 *     source graph (every local value + type-only edge) holds no SCC through a proof-kernel file (F1, all edges).
 *  2. F3: the real `scripts/check-layer-boundaries.ts` rejects a baseline naming a proof-kernel path with
 *     `PROOF_KERNEL_CYCLE_FORBIDDEN`; the twin baseline naming only non-proof-kernel paths passes.
 *  3. Live kernel parity through `sealLiveEvidenceView` over `hydratable_entries` (the seal's repointed
 *     `kernel/ir/transcript-entry.ts` leaf) and the `object` binder (`sameImpactTarget`): the same object binds
 *     (`confirmed === true`); the clean twin on another object (`object_not_exact`, a missing binding) stays
 *     `object_unobserved`.
 *
 * Defensive QA framing: pure in-memory differential verification fixtures over stub handlers only.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { collectSourceFiles } from '../scripts/check-layer-boundaries.ts'
import { checkProofKernelDagFence } from '../scripts/lib/proof-kernel-dag-fence.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView } from '../src/server/kernel/evidence-view/types.ts'
import type { HydratableEntry } from '../src/server/kernel/ir/transcript-entry.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const PK_PREFIX = 'src/server/proof-kernel/'

describe('DJ-BL4 S3: zero proof-kernel SCCs on the live tree', () => {
  test('kernel-cycle-baseline.json names no proof-kernel path in fileSccs or exceptions', () => {
    const baseline = JSON.parse(
      readFileSync(join(REPO_ROOT, 'scripts/kernel-cycle-baseline.json'), 'utf8'),
    ) as { fileSccs: string[][]; exceptions: Record<string, Record<string, string[]>> }
    const named = [
      ...baseline.fileSccs.flat(),
      ...Object.values(baseline.exceptions).flatMap(byFile =>
        Object.entries(byFile).flatMap(([file, targets]) => [file, ...targets]),
      ),
    ]
    assert.ok(named.length > 0, 'the baseline is read, not empty')
    assert.deepEqual(
      named.filter(path => path.includes(PK_PREFIX)),
      [],
    )
  })

  test('F1 over every value and type-only edge: no SCC holds a proof-kernel file', () => {
    const config = loadResolverConfig(REPO_ROOT)
    const files = collectSourceFiles(REPO_ROOT, false).filter(f => f.startsWith('src/'))
    assert.ok(
      files.some(f => f.startsWith(PK_PREFIX)),
      'the proof kernel is in scope',
    )
    const edges = files.flatMap(from =>
      extractResolvedImports(from, config, readFileSync(join(REPO_ROOT, from), 'utf8')).flatMap(
        ({ isLocal, resolved, kind, line }) =>
          isLocal && resolved && files.includes(resolved)
            ? [{ from, to: resolved, kind, line }]
            : [],
      ),
    )
    assert.ok(edges.some(e => e.kind === 'typeOnly' && e.from.startsWith(PK_PREFIX)))
    assert.deepEqual(
      checkProofKernelDagFence({ edges }).map(v => [v.code, v.file]),
      [],
    )
  })
})

describe('F3: real scripts/check-layer-boundaries.ts never baselines a proof-kernel cycle', () => {
  const roots: string[] = []
  after(() => {
    for (const r of roots) rmSync(r, { recursive: true, force: true })
  })
  const put = (root: string, rel: string, text: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  function fixtureRepo(baselineScc: readonly string[]): string {
    const root = mkdtempSync(join(tmpdir(), 'kovo-pk-s3-'))
    roots.push(root)
    const { seams } = JSON.parse(
      readFileSync(join(REPO_ROOT, 'scripts/layer-map.json'), 'utf8'),
    ) as {
      seams: unknown
    }
    put(
      root,
      'scripts/layer-map.json',
      JSON.stringify({
        version: 1,
        layers: {
          kernel: {
            rank: 0,
            globs: ['src/server/kernel/**', 'src/server/proof-kernel/**'],
            fileAcyclic: true,
          },
          worker: { globs: ['worker/**'], isolated: true },
        },
        allow: {
          kernel: { value: ['kernel'], typeOnly: [] },
          worker: { value: ['worker'], typeOnly: [] },
        },
        workerProtocol: {
          file: 'worker/protocol.ts',
          typeOnlyImporters: ['src/server/runtime/sandbox/**'],
        },
        legacyAssign: {},
        entrypoints: ['worker/**'],
        seams,
        fileCaps: { default: 2000, data: [] },
        maxFlatServerFiles: 1,
      }),
    )
    put(
      root,
      'scripts/layer-baseline.json',
      JSON.stringify({ version: 1, forbiddenEdges: [], layerCycles: [] }),
    )
    put(
      root,
      'scripts/kernel-cycle-baseline.json',
      JSON.stringify({
        version: 1,
        fileSccs: [baselineScc],
        exceptions: {
          'upward-sublayer-import': {},
          'peer-oracle-import': {},
          'declare-module': {},
        },
      }),
    )
    put(root, 'worker/protocol.ts', 'export interface Msg { id: string }\n')
    put(root, 'src/server/kernel/support/leaf.ts', 'export const y = 2\n')
    put(
      root,
      'src/server/proof-kernel/a.ts',
      "import { y } from '../kernel/support/leaf.ts'\nexport const a = y\n",
    )
    return root
  }
  const runCheck = (root: string) =>
    spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/check-layer-boundaries.ts'), '--root', root],
      {
        encoding: 'utf8',
        timeout: 30_000,
      },
    )

  test('a baseline SCC naming a proof-kernel file fails PROOF_KERNEL_CYCLE_FORBIDDEN', () => {
    const r = runCheck(
      fixtureRepo(['src/server/kernel/support/leaf.ts', 'src/server/proof-kernel/a.ts']),
    )
    assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stderr, /PROOF_KERNEL_CYCLE_FORBIDDEN: .*src\/server\/proof-kernel\/a\.ts/)
  })

  test('the twin baseline naming only non-proof-kernel files parses and passes', () => {
    const r = runCheck(
      fixtureRepo(['src/server/kernel/support/leaf.ts', 'src/server/kernel/support/other.ts']),
    )
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.doesNotMatch(`${r.stdout}${r.stderr}`, /PROOF_KERNEL_CYCLE_FORBIDDEN/)
  })
})

describe('@kernel parity: sealLiveEvidenceView over hydratable entries binds the exact object', () => {
  const ORIGIN = 'http://127.0.0.1:4373'
  const entry = (exchangeId: string, seq: number, pathAndQuery: string): HydratableEntry => ({
    exchangeId,
    seq,
    origin: ORIGIN,
    step: {
      arm: 'probe',
      method: 'GET',
      pathAndQuery,
      status: 200,
      actor: { handle: 'bob' },
      requestHeaders: { authorization: 'Bearer s3-bob' },
      responseHeaders: { 'content-type': 'application/json' },
      body: '{"id":"item-1"}',
    },
  })
  const refOf = (view: EvidenceView, id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no ref ${id}: ${ref.suffix}`)
    return ref
  }
  /** One `object` binding through the sealed view, folded to a confirm / reject verdict. */
  function objectVerdict(citeTarget: string) {
    const view = sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch: { id: 'dj-bl4-s3' },
      custody: 'legacy_host_window',
      entries: [entry('claim', 1, '/api/items/item-1'), entry('cite', 2, citeTarget)],
    })
    const bound = view.bind(refOf(view, 'claim'), refOf(view, 'cite'), ['object'], {
      baseline: null,
    })
    return 'kind' in bound
      ? {
          confirmed: false,
          dimension: bound.dimension,
          fact: bound.fact.kind,
          reasonCode: bound.fact.suffix,
        }
      : { confirmed: true, dimension: 'object', fact: null, reasonCode: null }
  }

  test('TP: the cited read on the same object binds the object dimension', () => {
    const v = objectVerdict('/api/items/item-1')
    assert.equal(v.confirmed, true, `${v.dimension}: ${v.reasonCode}`)
  })

  test('clean twin: a cited read on another object is object_unobserved, never bound', () => {
    const v = objectVerdict('/api/items/item-2')
    assert.equal(v.confirmed, false)
    assert.equal(v.dimension, 'object')
    assert.equal(v.fact, 'unobserved')
    assert.equal(v.reasonCode, 'object_unobserved')
  })
})

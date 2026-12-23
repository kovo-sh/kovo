/**
 * TEST-SUPERPOWERS SP6: pure deterministic replay invariance of `evaluateSnapshot` over recorded KIS v3 capsules.
 *
 * Capsules come from the recorded parity corpus (`tests/parity/corpus/*.json`, read-only), across three kernel families
 * and both outcomes:
 *   - `access_control`  the recorded `rbacSnapshotPins[].snapshot` capsules (verbatim recorded KIS JSON, rejected);
 *   - `tenancy_canary`  inline `tenancyPin` cases captured through the production `captureTenancyCanarySnapshot` tap
 *                       (confirmed TP and rejected FP);
 *   - `causal_authz`    `temporal_revocation` `c23Pins` settled through `kernel.evaluateCausalProof` and captured as
 *                       `schemaVersion: 3` causal capsules (`captureCausalProofSnapshot`; confirmed and rejected).
 * Every capsule is persisted through the production `saveKernelInputSnapshot` (`kis-cas/v3` + `kis_exchanges` blobs)
 * and read back through the single reader `readKernelInputSnapshot`, so replay runs over exactly what a store row holds.
 *
 * The baseline `evaluateSnapshot` result (verdict, reason code, rejecting stage, reason, citations) plus the read-back
 * oracle must stay bit-identical under:
 *   1. a seeded recursive JSON object key-order shuffle of the persisted `kis-cas/v3` row JSON (re-read whole);
 *   2. a seeded permutation of the `facts` exchange pool (each fact keeps its own `seq` / `sentOrder` / `doneOrder`
 *      host-order fields; a causal capsule's `causal.ledger` IS host order and is never permuted, its `facts` only the
 *      Tier 2 view of that ledger);
 *   3. a `+1 year` wall clock (`Date.now` shifted during the evaluation only, restored in `finally`).
 * Corpus capsules are drawn by a seeded sample per (family, outcome) stratum; no `Math.random`, so every run replays
 * the identical case list.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../src/server/store.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureCausalProofSnapshot,
  captureTenancyCanarySnapshot,
  type KernelInputSnapshotV1,
  readKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  KIS_CAS_CODEC,
  kisInsertExchangeResolver,
} from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import {
  type LegacyTemporalPin,
  legacyTemporalCausalRequest,
} from './helpers/temporal-legacy-causal.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ONE_YEAR_MS = 365 * 24 * 60 * 60 * 1000
const SHUFFLE_SEEDS = [0x5eed_0001, 0x5eed_0002, 0x5eed_0003] as const
/** Seeded corpus sample per (family, outcome) stratum: a fixed draw, not a ceiling (every stratum must be non-empty). */
const SAMPLE_PER_STRATUM = 3
const SAMPLE_SEED = 0x6b15_0003

// ------------------------------------------------------------------------------------------------
// Deterministic PRNG (mulberry32) + seeded helpers
// ------------------------------------------------------------------------------------------------

function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/** Fisher-Yates over a copy. */
function shuffled<T>(items: readonly T[], rand: () => number): T[] {
  const out = [...items]
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1))
    ;[out[i], out[j]] = [out[j]!, out[i]!]
  }
  return out
}

/**
 * JSON text of `v` with every object's keys emitted in a seeded order (arrays keep their order). Emitting text and
 * re-parsing keeps `__proto__` an own data key exactly like the recorded row, never a prototype write.
 */
function keyShuffledJson(v: unknown, rand: () => number): string {
  if (Array.isArray(v)) return `[${v.map(x => keyShuffledJson(x, rand)).join(',')}]`
  if (v !== null && typeof v === 'object') {
    const keys = shuffled(Object.keys(v), rand)
    const body = keys.map(
      k => `${JSON.stringify(k)}:${keyShuffledJson((v as Record<string, unknown>)[k], rand)}`,
    )
    return `{${body.join(',')}}`
  }
  return JSON.stringify(v)
}

// ------------------------------------------------------------------------------------------------
// Recorded corpus -> persisted `kis-cas/v3` rows
// ------------------------------------------------------------------------------------------------

interface Capsule {
  readonly id: string
  readonly family: 'access_control' | 'tenancy_canary' | 'causal_authz'
  readonly snapshot: KernelInputSnapshotV1
}
interface StoredCapsule extends Capsule {
  readonly row: KernelInputSnapshotRow & Pick<KernelInputSnapshotInsert, 'exchanges'>
}
/** A corpus capsule not yet captured: its stratum is the corpus-pinned outcome, so only the sample pays a kernel call. */
interface Candidate {
  readonly id: string
  readonly family: Capsule['family']
  readonly pinnedConfirmed: boolean
  readonly capture: () => KernelInputSnapshotV1 | null
}

interface CorpusFile {
  readonly id: string
  readonly expected: { readonly confirmed: boolean }
  readonly rbacSnapshotPins?: readonly { readonly id: string; readonly snapshot: unknown }[]
  readonly tenancyPin?: unknown
  readonly c23Pins?: readonly LegacyTemporalPin[]
}

const kernel = createKernel()
const PIN_KEYS = ['"rbacSnapshotPins"', '"tenancyPin"', '"c23Pins"'] as const

function corpusCandidates(): Candidate[] {
  const out: Candidate[] = []
  for (const f of readdirSync(CORPUS_DIR)
    .filter(n => n.endsWith('.json'))
    .sort()) {
    const text = readFileSync(join(CORPUS_DIR, f), 'utf8')
    // Raw-text prefilter (a superset of the three pin keys, never a verdict): a file carrying none is never parsed.
    if (!PIN_KEYS.some(k => text.includes(k))) continue
    const c = JSON.parse(text) as CorpusFile
    for (const p of c.rbacSnapshotPins ?? []) {
      const id = `${c.id}/${p.id}`
      const capture = (): KernelInputSnapshotV1 => {
        const read = readKernelInputSnapshot(
          JSON.stringify(p.snapshot),
          kisInsertExchangeResolver([]),
        )
        assert.ok(read.ok, `${id}: recorded RBAC capsule must read through the single reader`)
        return read.snapshot
      }
      const pinned = (p.snapshot as { readonly outcome?: unknown }).outcome === 'confirmed'
      out.push({ id, family: 'access_control', pinnedConfirmed: pinned, capture })
    }
    if (c.tenancyPin !== undefined) {
      const capture = (): KernelInputSnapshotV1 => {
        const input = corpusTenancyInput(c as unknown as PinnedCorpusCase)
        const ledger = input.bindingLedger
        const meta = ledger ? { bindingLedger: ledger } : {}
        return captureTenancyCanarySnapshot(input, kernel.evaluateTenancyCanary(input), meta)
      }
      out.push({
        id: c.id,
        family: 'tenancy_canary',
        pinnedConfirmed: c.expected.confirmed,
        capture,
      })
    }
    for (const p of (c.c23Pins ?? []).filter(x => x.request.oracle === 'temporal_revocation')) {
      const capture = (): KernelInputSnapshotV1 | null => {
        const t = legacyTemporalCausalRequest(c.id, p.request.input)
        // A host refusal before the kernel: no capsule is ever captured for it.
        if (t.kind === 'refused') return null
        return captureCausalProofSnapshot(t.request, kernel.evaluateCausalProof(t.request))
      }
      const id = `${c.id}/${p.id}`
      out.push({ id, family: 'causal_authz', pinnedConfirmed: p.expected.confirmed, capture })
    }
  }
  return out
}

/** Seeded draw of `SAMPLE_PER_STRATUM` captured capsules from each (family, pinned outcome) stratum, in stable order. */
function sampleStrata(all: readonly Candidate[]): Capsule[] {
  const strata = new Map<string, Candidate[]>()
  for (const c of all) {
    const key = `${c.family}:${c.pinnedConfirmed}`
    const bucket = strata.get(key) ?? []
    bucket.push(c)
    strata.set(key, bucket)
  }
  const rand = mulberry32(SAMPLE_SEED)
  return [...strata.keys()].sort().flatMap(k => {
    const picked: Capsule[] = []
    for (const c of shuffled(strata.get(k)!, rand)) {
      if (picked.length === SAMPLE_PER_STRATUM) break
      const snapshot = c.capture()
      if (snapshot !== null) picked.push({ id: c.id, family: c.family, snapshot })
    }
    return picked
  })
}

/** Persist through the production `kis-cas/v3` save path into an in-memory store row. */
function persist(c: Capsule): StoredCapsule {
  let row: StoredCapsule['row'] | undefined
  const store = {
    insertKernelInputSnapshot: (insert: KernelInputSnapshotInsert): KernelInputSnapshotRow => {
      row = { ...insert, id: `kis-${c.id}`, attemptIndex: 0, createdAt: '2026-12-22T00:00:00Z' }
      return row
    },
  }
  const saved = saveKernelInputSnapshot(store, c.snapshot, { runId: 'run-sp6-replay' })
  assert.ok(saved.saved && row, `${c.id}: capsule must persist as a kis-cas/v3 row`)
  return { ...c, row }
}

/** The single reader over a row's (possibly re-keyed) `snapshot_json` and its own `kis_exchanges` blobs. */
function readRow(s: StoredCapsule, snapshotJson: string): KernelInputSnapshotV1 {
  const read = readKernelInputSnapshot(snapshotJson, kisInsertExchangeResolver(s.row.exchanges))
  assert.ok(read.ok, `${s.id}: kis-cas/v3 row must read back (${read.ok ? '' : read.reason})`)
  assert.equal(
    read.storage,
    'v3_content_addressed',
    `${s.id}: row must be a ${KIS_CAS_CODEC} capsule`,
  )
  return read.snapshot
}

// ------------------------------------------------------------------------------------------------
// Replay projection
// ------------------------------------------------------------------------------------------------

/** Everything replay decides, plus the read-back oracle; JSON text so key order and `undefined` slots compare exactly. */
function replayOf(id: string, snapshot: KernelInputSnapshotV1): string {
  const r = evaluateSnapshot(snapshot)
  assert.ok(r, `${id}: every sampled family has an offline replay arm`)
  return JSON.stringify(
    {
      oracle: snapshot.oracle,
      confirmed: r.confirmed,
      reasonCode: r.reasonCode,
      rejectedBy: r.rejectedBy,
      reason: r.reason,
      missingFact: r.missingFact ?? null,
      citations: r.citations ?? null,
    },
    (_k, v: unknown) => canonical(v),
  )
}
/** Sorted-key object view (key order of a kernel result never leaks into the comparison). */
function canonical(v: unknown): unknown {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return v
  const out: Record<string, unknown> = {}
  for (const k of Object.keys(v).sort())
    Object.defineProperty(out, k, { value: (v as Record<string, unknown>)[k], enumerable: true })
  return out
}

function withShiftedClock<T>(shiftMs: number, f: () => T): T {
  const realNow = Date.now
  Date.now = () => realNow.call(Date) + shiftMs
  try {
    return f()
  } finally {
    Date.now = realNow
  }
}

// ------------------------------------------------------------------------------------------------
// Suite
// ------------------------------------------------------------------------------------------------

const SAMPLE = sampleStrata(corpusCandidates()).map(persist)
const BASELINE = new Map(SAMPLE.map(s => [s.id, replayOf(s.id, readRow(s, s.row.snapshotJson))]))

describe('KIS v3 replay determinism invariance (`evaluateSnapshot`)', () => {
  it('replays confirmed and rejected capsules across >= 3 oracle families from the recorded corpus', () => {
    // Strata of the stored rows' own baseline replays: invariance is exercised on genuinely confirming replays too.
    const strata = new Set(
      SAMPLE.map(
        s => `${s.family}:${(JSON.parse(BASELINE.get(s.id)!) as { confirmed: boolean }).confirmed}`,
      ),
    )
    for (const want of [
      'access_control:false',
      'tenancy_canary:true',
      'tenancy_canary:false',
      'causal_authz:true',
      'causal_authz:false',
    ])
      assert.ok(
        strata.has(want),
        `stratum ${want} must be replayed (strata: ${[...strata].join(', ')})`,
      )
  })

  it('is invariant under seeded recursive JSON key-order shuffles of the persisted kis-cas/v3 row', () => {
    let reordered = 0
    for (const s of SAMPLE) {
      const tree: unknown = JSON.parse(s.row.snapshotJson)
      for (const seed of SHUFFLE_SEEDS) {
        const json = keyShuffledJson(tree, mulberry32(seed))
        if (json !== s.row.snapshotJson) reordered++
        assert.equal(
          replayOf(s.id, readRow(s, json)),
          BASELINE.get(s.id),
          `${s.id}: key-order shuffle (seed ${seed}) changed the replay`,
        )
      }
    }
    assert.equal(
      reordered,
      SAMPLE.length * SHUFFLE_SEEDS.length,
      'every shuffled row must differ from the recorded bytes',
    )
  })

  it('is invariant under seeded non-causal permutations of the facts exchange pool', () => {
    let permuted = 0
    for (const s of SAMPLE) {
      const snapshot = readRow(s, s.row.snapshotJson)
      // A causal capsule's `facts` are only its Tier 2 view of the ordered `causal.ledger` (the recorded host order the
      // kernel replays): every fact is a ledger arm, and permuting the view never reaches the replay.
      if (s.family === 'causal_authz') {
        const ledger = new Set(snapshot.causal?.ledger.map(e => e.exchangeId))
        assert.ok(
          snapshot.facts.every(f => ledger.has(f.exchangeId)),
          `${s.id}: a causal capsule's facts are its ledger arms`,
        )
      }
      for (const seed of SHUFFLE_SEEDS) {
        const facts = shuffled(snapshot.facts, mulberry32(seed))
        if (facts.some((f, i) => f !== snapshot.facts[i])) permuted++
        assert.equal(
          replayOf(s.id, { ...snapshot, facts }),
          BASELINE.get(s.id),
          `${s.id}: facts permutation (seed ${seed}) changed the replay`,
        )
      }
    }
    assert.ok(
      permuted > 0,
      'at least one sampled capsule must have a non-identity facts permutation',
    )
  })

  it('is invariant under a +1 year shifted wall clock (Date.now)', () => {
    const realNow = Date.now
    for (const s of SAMPLE) {
      const snapshot = readRow(s, s.row.snapshotJson)
      let observedShift = false
      const shifted = withShiftedClock(ONE_YEAR_MS, () => {
        observedShift = Date.now() - realNow.call(Date) >= ONE_YEAR_MS - 1
        return replayOf(s.id, snapshot)
      })
      assert.ok(observedShift, 'the clock stub must be live during evaluation')
      assert.equal(Date.now, realNow, 'Date.now is restored after evaluation')
      assert.equal(shifted, BASELINE.get(s.id), `${s.id}: +1 year wall clock changed the replay`)
    }
  })
})

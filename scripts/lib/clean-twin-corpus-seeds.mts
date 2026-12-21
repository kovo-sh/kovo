/**
 * Clean-twin fast-lane seeds (`$0`, no seam pool): every recorded true-positive `causalSealerPins` request of the
 * parity corpus (`tests/parity/corpus/*.json`, auto-discovered, read-only) that the untouched kernel still confirms
 * and that claims a relational access boundary, wrapped as the `schemaVersion: 3` causal KIS capsule the live
 * settlement persists (`captureCausalProofSnapshot`). Both kernel entrypoints judge every subject:
 * `kernel.evaluateCausalProof` (the sole facade over `kernel/causal/evaluator.ts`) on the capsule's exact request,
 * and `evaluateSnapshot` (`verify/diagnostics/counterfactual-diff.ts`) on the capsule.
 *
 * Relational boundary = the request seals a victim-tenancy relation (`victimTenancy`, or a `victim_tenancy`
 * entitlement) and no browser execution frame (an execution verdict is not an access claim a grant can defeat).
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

import { createKernel, type CausalProofRequest } from '../../src/server/kernel/index.ts'
import { evaluateSnapshot } from '../../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureCausalProofSnapshot,
  type KernelInputSnapshotV1,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import type { FuzzFixture, FuzzVerdict } from './clean-twin-mutator.mts'
import { baselineCellOf, type ModelEvaluator, type ModelSeed } from './clean-twin-model-checker.mts'
import { isRec, type FuzzSubject } from './clean-twin-subject.mts'

/** Literal directory reference: test-impact seeds this walker's suites from an added corpus case. */
export const CORPUS_REL = 'tests/parity/corpus'
const PIN_KEY = '"causalSealerPins"'

const kernel = createKernel()

interface SealerPin {
  readonly id: string
  readonly side: string
  readonly request: CausalProofRequest
}

/** True when the request (ledger aside) seals a victim-tenancy relation and carries no browser execution frame. */
function claimsRelationalBoundary(request: unknown): boolean {
  if (!isRec(request) || 'frame' in request) return false
  let hit = false
  const walk = (v: unknown): void => {
    if (hit) return
    if (Array.isArray(v)) v.forEach(walk)
    else if (isRec(v)) {
      if ('victimTenancy' in v || v.kind === 'victim_tenancy') hit = true
      for (const x of Object.values(v)) walk(x)
    }
  }
  walk({ ...request, ledger: [] })
  return hit
}

/** A recorded causal request: the facade's own `family` discriminant plus the sealed `ledger`. */
const isCausalRequest = (v: unknown): v is CausalProofRequest =>
  isRec(v) && typeof v.family === 'string' && Array.isArray(v.ledger)
const causalOf = (s: FuzzSubject): CausalProofRequest | null =>
  s.kind === 'kis' && isRec(s.snapshot) && isCausalRequest(s.snapshot.causal)
    ? s.snapshot.causal
    : null

/** A kernel throw on a mutant is a fail-closed non-confirmation, surfaced in `rejectedBy`. */
function guarded(run: () => FuzzVerdict): FuzzVerdict {
  try {
    return run()
  } catch (err) {
    return {
      confirmed: false,
      rejectedBy: `kernel_threw:${err instanceof Error ? err.message : String(err)}`,
    }
  }
}

/** `kernel.evaluateCausalProof` on a causal capsule's exact request (any other subject never confirms here). */
export function evaluateCausalCapsule(s: FuzzSubject): FuzzVerdict {
  const request = causalOf(s)
  if (request === null) return { confirmed: false, rejectedBy: 'not_a_causal_capsule' }
  return guarded(() => {
    const r = kernel.evaluateCausalProof(request)
    return r.ok
      ? { confirmed: true, rejectedBy: null }
      : { confirmed: false, rejectedBy: r.rejectCode }
  })
}

/** `evaluateSnapshot` on a KIS subject (an unreplayable snapshot fails closed). */
export function evaluateKisSnapshot(s: FuzzSubject): FuzzVerdict {
  if (s.kind !== 'kis') return { confirmed: false, rejectedBy: 'not_a_kis_snapshot' }
  return guarded(() => {
    const v = evaluateSnapshot(s.snapshot as KernelInputSnapshotV1)
    return v === null
      ? { confirmed: false, rejectedBy: 'kis_unreplayable' }
      : { confirmed: v.confirmed, rejectedBy: v.rejectedBy }
  })
}

export const MODEL_EVALUATORS: readonly ModelEvaluator[] = [
  { name: 'evaluateCausalProof', evaluate: evaluateCausalCapsule },
  { name: 'evaluateSnapshot', evaluate: evaluateKisSnapshot },
]

/** Both kernel entrypoints must confirm; the first rejecting one names the verdict. */
export function evaluateBoth(s: FuzzSubject): FuzzVerdict {
  for (const e of MODEL_EVALUATORS) {
    const v = e.evaluate(s)
    if (!v.confirmed) return { confirmed: false, rejectedBy: `${e.name}:${String(v.rejectedBy)}` }
  }
  return { confirmed: true, rejectedBy: null }
}

/** Every confirming relational TP sealer pin of the corpus under `repo`, sorted by fixture id. */
export function corpusCausalSeeds(repo: string): FuzzFixture[] {
  const dir = join(repo, CORPUS_REL)
  const out: FuzzFixture[] = []
  for (const file of readdirSync(dir)
    .filter(f => f.endsWith('.json'))
    .sort()) {
    const text = readFileSync(join(dir, file), 'utf8')
    if (!text.includes(PIN_KEY)) continue
    const parsed: unknown = JSON.parse(text)
    const pins =
      isRec(parsed) && Array.isArray(parsed.causalSealerPins) ? parsed.causalSealerPins : []
    for (const pin of pins as SealerPin[]) {
      if (pin.side !== 'tp' || !claimsRelationalBoundary(pin.request)) continue
      const r = guarded(() => {
        const v = kernel.evaluateCausalProof(pin.request)
        return { confirmed: v.ok, rejectedBy: v.ok ? null : v.rejectCode }
      })
      if (!r.confirmed) continue // a stale / rejecting recorded TP is a parity-pin concern, not a fuzz seed
      const snapshot = captureCausalProofSnapshot(
        pin.request,
        kernel.evaluateCausalProof(pin.request),
      )
      out.push({ fixture: `${CORPUS_REL}/${file}#${pin.id}`, subject: { kind: 'kis', snapshot } })
    }
  }
  return out
}

const ledgerSize = (f: FuzzFixture): number => causalOf(f.subject)?.ledger.length ?? 0

/**
 * The model checker's seeds: per (causal family, seed tenant coordinate) class, the smallest-ledger fixture (ties by
 * fixture id), so every relational proof shape is covered once without a hand-kept seed list.
 */
export function modelSeedsOf(fixtures: readonly FuzzFixture[]): ModelSeed[] {
  const best = new Map<string, FuzzFixture>()
  for (const f of fixtures) {
    const family = causalOf(f.subject)?.family ?? f.subject.kind
    const key = `${family}/${baselineCellOf(f.subject).tenant}`
    const cur = best.get(key)
    if (
      cur === undefined ||
      ledgerSize(f) < ledgerSize(cur) ||
      (ledgerSize(f) === ledgerSize(cur) && f.fixture < cur.fixture)
    )
      best.set(key, f)
  }
  return [...best.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, f]) => ({ seed: f.fixture, subject: f.subject }))
}

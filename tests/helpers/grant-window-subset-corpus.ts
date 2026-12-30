/**
 * Shared corpus + subset assertion for the split `grant-window-parity-and-poisons-subset[-part-<n>].test.ts` suite.
 * Each part file runs `runCorpusSubsetPart` over its round-robin pin slice (`test-file-parts.ts`), so every sealed
 * corpus ledger and every ordered anchor..probe pair is still checked exactly once across the parts.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  isCleanClientRejection,
  poisons,
} from '../../src/server/kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import { sealLedger } from '../../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  crossTenantGrantWindow,
  NO_ISSUED_EXEMPTIONS,
} from '../../src/server/kernel/causal/adapters/grant-window-hops.ts'
import type { EvidenceView } from '../../src/server/kernel/evidence-view/types.ts'
import type { GrantWindowVerdict } from '../../src/server/kernel/causal/grant-window.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import type { CausalProofRequest } from '../../src/server/kernel/index.ts'
import type {
  CustodyArm,
  FactEvidenceProjection,
} from '../../src/server/kernel/support/typed-outcome.ts'
import type { AttestedExchangeRef } from '../../src/shared/brands.ts'
import { partItems, partLabel, type FilePart } from './test-file-parts.ts'
import { withSinkCustody } from './browser-sink-custody.ts'

export interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean }
}

/** The suite's minimum count of sealed corpus ledgers, summed over all parts. */
export const MIN_SEALED_LEDGERS = 60

const CORPUS_DIR = join(import.meta.dirname, '..', 'parity', 'corpus')
export const PINS: readonly (SealerPin & { readonly caseId: string })[] = readdirSync(CORPUS_DIR)
  .filter(f => f.endsWith('.json'))
  .sort()
  .flatMap(f => {
    const text = readFileSync(join(CORPUS_DIR, f), 'utf8')
    if (!text.includes('"causalSealerPins"')) return []
    const c = JSON.parse(text) as { id: string; causalSealerPins: readonly SealerPin[] }
    return c.causalSealerPins.map(pin => ({
      ...pin,
      request: withSinkCustody(pin.request),
      caseId: c.id,
    }))
  })

/** Every raw exchange a pin's request seals (prior-run custody first, as the sealers seal it). */
function ledgerOf(request: CausalProofRequest): readonly RawFactExchangeInput[] {
  const r = request as {
    readonly ledger?: readonly RawFactExchangeInput[]
    readonly runWide?: { readonly priorRunExchanges: readonly RawFactExchangeInput[] }
    readonly crossTenant?: {
      readonly runWide?: { readonly priorRunExchanges: readonly RawFactExchangeInput[] }
    }
  }
  const prior = r.runWide?.priorRunExchanges ?? r.crossTenant?.runWide?.priorRunExchanges ?? []
  return [...prior, ...(r.ledger ?? [])]
}

export const window = (
  p: FactEvidenceProjection,
  anchor: CustodyArm,
  probe: CustodyArm,
  ledger: readonly CustodyArm[],
): GrantWindowVerdict =>
  crossTenantGrantWindow(
    {
      probe,
      anchor,
      ledger,
      entityPath: null,
      hostMints: [],
      issuedExemptions: NO_ISSUED_EXEMPTIONS,
    },
    p,
  )

/** `read`, asked once per exchange and `rest` (each a string): every later ask gets the first answer. */
function once<A extends readonly string[], R>(
  read: (x: AttestedExchangeRef, ...rest: A) => R,
): (x: AttestedExchangeRef, ...rest: A) => R {
  const known = new Map<AttestedExchangeRef, Map<string, R>>()
  return (x, ...rest) => {
    let answers = known.get(x)
    if (answers === undefined) known.set(x, (answers = new Map()))
    const key = rest.join(' ')
    let answer = answers.get(key)
    if (answer === undefined) answers.set(key, (answer = read(x, ...rest)))
    return answer
  }
}

/**
 * `p` whose view decodes each exchange once. A sealed view never changes, but it decodes the raw wire anew on every
 * read, and the ordered pairs of one ledger read the same few exchanges thousands of times. Every answer is the real
 * view's own; order, placement and citations are never kept.
 */
function decodingOnce(p: FactEvidenceProjection): FactEvidenceProjection {
  const { view } = p
  const emptyWalks = once((x, plane: 'request' | 'response') => view.walkPayload(x, plane, ''))
  const kept: EvidenceView = {
    ...view,
    status: once(view.status),
    envelope: once(view.envelope),
    responseJson: once(view.responseJson),
    decodedOperation: once(view.decodedOperation),
    wireHeaders: once(view.wireHeaders),
    rawBodyText: once(view.rawBodyText),
    // The outcome fold walks for `''` only to learn whether the payload is walkable.
    walkPayload: ((x, plane, needle) =>
      needle === ''
        ? emptyWalks(x, plane)
        : view.walkPayload(x, plane, needle)) as EvidenceView['walkPayload'],
  }
  return { ...p, view: kept }
}

export interface SubsetTally {
  pairs: number
  poisoned: number
  residualCleanRefusals: number
}

/** Asserts the subset over every ordered anchor..probe pair of one sealed ledger. */
export function assertSubset(
  label: string,
  sealed: FactEvidenceProjection,
  arms: readonly CustodyArm[],
  t: SubsetTally,
) {
  const p = decodingOnce(sealed)
  // `poisons()` / `isCleanClientRejection()` depend only on the arm: classify each arm once per ledger, and place
  // only the arms `poisons()` flags (the only ones either tally reads) in each anchor..probe window.
  const flagged = arms.flatMap(h =>
    poisons(p, h) ? [{ h, cleanRefusal: isCleanClientRejection(p, h) }] : [],
  )
  for (const anchor of arms)
    for (const probe of arms) {
      if (anchor === probe || p.view.order(anchor.ref, probe.ref) !== 'before') continue
      t.pairs++
      const inWindow = flagged.filter(({ h }) => {
        if (h === anchor || h === probe) return false
        const at = p.view.placeIn(h.ref, { open: anchor.ref, close: probe.ref })
        return at !== 'before' && at !== 'after'
      })
      const poisoned = inWindow.filter(f => !f.cleanRefusal).map(f => f.h)
      t.residualCleanRefusals += inWindow.filter(f => f.cleanRefusal).length
      for (const h of poisoned) {
        t.poisoned++
        const id = `${label} ${anchor.fact.exchangeId}..${probe.fact.exchangeId} via ${h.fact.exchangeId}`
        assert.equal(window(p, anchor, probe, [h]).kind, 'vetoed', `${id} (alone)`)
      }
      if (poisoned.length > 0)
        assert.equal(window(p, anchor, probe, arms).kind, 'vetoed', `${label} whole ledger`)
    }
}

/** Registers the corpus subset test over `part`'s round-robin pin slice (call inside a `describe`). */
export function runCorpusSubsetPart(part: FilePart): void {
  test(`every sealed corpus ledger, every ordered anchor..probe pair${partLabel(part)}`, t => {
    const tally: SubsetTally = { pairs: 0, poisoned: 0, residualCleanRefusals: 0 }
    let sealed = 0
    for (const pin of partItems(PINS, part)) {
      const s = sealLedger(ledgerOf(pin.request))
      if (s === null) continue
      sealed++
      assertSubset(`${pin.caseId}/${pin.id}`, s.p, [...s.arms.values()], tally)
    }
    const minSealed = Math.ceil(MIN_SEALED_LEDGERS / part.of)
    assert.ok(sealed >= minSealed, `sealed corpus ledgers: ${sealed} (need >= ${minSealed})`)
    assert.ok(tally.poisoned > 0, 'the corpus exercises poisoning in-window arms')
    t.diagnostic(
      `corpus${partLabel(part)}: ledgers=${sealed} pairs=${tally.pairs} poisonedInWindow=${tally.poisoned} ` +
        `residualCleanRefusals=${tally.residualCleanRefusals}`,
    )
  })
}

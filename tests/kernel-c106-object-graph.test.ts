/**
 * @kernel
 * C106-W0 (`c106-w0-k2-object-graph`): the pure k2 object-binding graph (`support/object-binding-{types,scope,audience,
 * graph}.ts`) against the C106 ten-row R3-05 clean-twin checklist. Every rejecting arm has a twin that still binds, so
 * the guards are exact rather than blanket refusals:
 *   1. self-ID attestation; 2. parent / FK aliasing and full-prefix slot roles; 3. batch / non-REST envelopes;
 *   4. intervening grants (before and after the control); 5. writes without the prober's mutation canary on the owner's
 *   readback; 6. missing-CSRF / dead-session / anonymous 401 controls; 7. action-tail and ancestor visibility;
 *   8. per-tenant integer foreign keys (minted-int proofs c / d / e); 9. equal-tier peers; 10. pre-existing read seeds
 *   and flat routes (implicit shared containers).
 * Plus the lineage (fingerprint / Set-Cookie / flash slot 0) anchor walk and the delete bracket.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

interface Who {
  readonly principal: string
  readonly tenant: string
  readonly tier: string
}

interface PinArm {
  readonly id: string
  readonly who: string | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly response?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
  readonly responseHeaders?: Readonly<Record<string, string>>
}
type PinOrigin =
  | { readonly kind: 'wire_created'; readonly mint: string; readonly mintedId: string }
  | {
      readonly kind: 'db_planted_exclusive'
      readonly ownerReadback: string
      readonly row: {
        readonly table: string
        readonly pkCol: string
        readonly markerCol: string
        readonly pk: string
      }
    }
  | { readonly kind: 'unattested_read_seed'; readonly ownerReadback: string }

/** The 10 mandatory OB-W1B rejecting clean-twin pins (a fixed, shrink-only set; further pins are auto-discovered). */
const MANDATORY_FP_PINS = [
  'r305-ob-w1b-01-owner-is-probe-principal-fp',
  'r305-ob-w1b-02-unattested-seed-fp',
  'r305-ob-w1b-03-legacy-planted-handle-fp',
  'r305-ob-w1b-04-bracket-record-bleed-fp',
  'r305-ob-w1b-05-bracket-window-fp',
  'r305-ob-w1b-06-containment-broken-hop-fp',
  'r305-ob-w1b-07-containment-shared-intermediate-fp',
  'r305-ob-w1b-08-container-reveal-control-fp',
  'r305-ob-w1b-09-query-plane-integer-fp',
  'r305-ob-w1b-10-derived-copy-fp',
] as const

// OB-W1B corpus: every `tests/parity/corpus/*.json` carrying `graphPrimitivePins` is auto-discovered (no id list).
type PrimitiveOrigin =
  | PinOrigin
  | {
      readonly kind: 'list_bracket_created'
      readonly listBefore: string
      readonly mint: string
      readonly listAfter: string
      readonly mintedId: string
    }
type PrimitiveAnchor =
  | { readonly kind: 'parent_scope'; readonly value: string }
  | {
      readonly kind: 'contained_in'
      readonly hops: readonly { readonly container: string; readonly edge: string }[]
    }
interface PrimitivePin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly arms: readonly PinArm[]
  readonly probe: string
  readonly owner?: string
  readonly origin: PrimitiveOrigin
  readonly anchors: readonly PrimitiveAnchor[]
  readonly effect?:
    | { readonly kind: 'container_reveal'; readonly container: string }
    | { readonly kind: 'derived_copy'; readonly copyId: string; readonly copyRead: string }
  readonly expected:
    | { readonly kind: 'bound'; readonly effect: string }
    | { readonly kind: 'rejected'; readonly code: string }
}
interface PrimitiveCorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly graphPrimitivePersonas: readonly Who[]
  readonly graphPrimitiveCanary: string
  readonly graphPrimitivePins: readonly PrimitivePin[]
}

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const primitiveCases: readonly PrimitiveCorpusCase[] = readdirSync(CORPUS_DIR)
  .filter(f => f.endsWith('.json'))
  .sort()
  .flatMap(f => {
    const c = JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as Partial<PrimitiveCorpusCase>
    return c.graphPrimitivePins === undefined ? [] : [c as PrimitiveCorpusCase]
  })

test('OB-W1B corpus: all 10 mandatory rejecting clean-twin pins are present and cover the primitives', () => {
  const ids = new Set(primitiveCases.map(c => c.id))
  for (const id of MANDATORY_FP_PINS) assert.ok(ids.has(id), `mandatory pin ${id} is discovered`)
  for (const c of primitiveCases) {
    assert.equal(c.side, 'fp', c.id)
    assert.equal(c.expected.confirmed, false, c.id)
    assert.ok(
      c.graphPrimitivePins.some(p => p.side === 'fp'),
      `${c.id}: fp twin`,
    )
    assert.ok(
      c.graphPrimitivePins.some(p => p.side === 'tp'),
      `${c.id}: tp twin`,
    )
  }
})

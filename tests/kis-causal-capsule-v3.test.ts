/**
 * CC-W1A (<1s): the `causal_authz` KIS capsule's `schemaVersion: 3` gate and its explicit `v2 -> v3` upcaster
 * (`kis-causal-capsule.ts` `upcastKisCausalCapsule`, applied by the single production reader `readKernelInputSnapshot`).
 *  - a v2 capsule reads back byte-identical under v3 (lossless: only the version moves) and replays the same verdict;
 *  - a CC-W1C `rehome` small-domain target reads back whole (a v2 gate refused it), each move arm checked;
 *  - a malformed existence `link` or `rehome` move, and a persisted `attested` fresh-tenant premise, fail closed.
 *
 * The request is the sealed cross-tenant confirming round the `r305-gap2a-h1-h2-fp` corpus case pins.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { createKernel } from '../src/server/kernel/index.ts'
import {
  captureCausalProofSnapshot,
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  causalKisVerdictOf,
  KIS_CAUSAL_SCHEMA_VERSION,
  type KisCausalProofInput,
} from '../src/server/verify/replay/kis-causal-capsule.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'

const CORPUS = new URL('./parity/corpus/r305-gap2a-h1-h2-fp.json', import.meta.url)
interface Pin {
  readonly id: string
  readonly request: KisCausalProofInput
}
const pins = (JSON.parse(readFileSync(CORPUS, 'utf8')) as { causalSealerPins: Pin[] })
  .causalSealerPins
const TP = pins.find(p => p.id === 'gap2a-h1h2-control-first-session-plane-tp')!.request

type Json = Record<string, unknown>
/** The stored capsule record of one request, carrying the TP's recorded verdict (never re-evaluated). */
function capsule(request: KisCausalProofInput): Json {
  const result = createKernel().evaluateCausalProof(TP)
  return inlineKernelInputSnapshot(captureCausalProofSnapshot(request, result)) as Json
}
const read = (record: Json) => readKernelInputSnapshot(JSON.stringify(record), KIS_INLINE_ONLY)
/**
 * The request as a post-W1 capsule records it (systemic-7f3a7c1298): every ledger arm carries an explicit identity, and
 * a live arm that carried none reads `unattested` (`fact_log_unbound`), never legacy.
 */
const recordedAs = (req: KisCausalProofInput): KisCausalProofInput =>
  ({
    ...req,
    ledger: req.ledger.map(e => ({
      ...e,
      armIdentity: e.armIdentity ?? { kind: 'unattested', reason: 'fact_log_unbound' },
    })),
  }) as KisCausalProofInput
/** The TP request with one edit applied to a deep copy of its serialized form. */
function edited(
  edit: (req: Json & { effect: Json; crossTenant: Json }) => void,
): KisCausalProofInput {
  const req = JSON.parse(JSON.stringify(TP)) as Json & { effect: Json; crossTenant: Json }
  edit(req)
  return req as unknown as KisCausalProofInput
}
const withTarget = (target: unknown) => edited(req => void (req.effect.target = target))

const key = (k: string) => ({ kind: 'key', key: k })
const REHOME_MOVES: readonly Json[] = [
  {
    kind: 'rehome_attach',
    proberContainer: 'x1',
    containerHandlePath: [key('id')],
    containerPath: [key('folder_id')],
  },
  {
    kind: 'rehome_seizure',
    proberBefore: 'x1',
    proberAfter: 'x2',
    ownerTwinCreate: 'x3',
    ownerTwinAfter: 'x4',
  },
  {
    kind: 'collection_removal',
    listingBefore: 'x1',
    listingAfter: 'x2',
    proberListing: 'x3',
    membersPath: [key('items')],
    memberHandlePath: [key('id')],
  },
]

describe('causal KIS capsule v3 (CC-W1A)', () => {
  test('the TP capsule is written as v3 and replays its recorded verdict', () => {
    const recorded = causalKisVerdictOf(createKernel().evaluateCausalProof(TP))
    assert.equal(recorded.confirmed, true, recorded.reason)
    const r = read(capsule(TP))
    assert.equal(r.ok, true, r.ok ? '' : r.reason)
    if (!r.ok || r.snapshot.oracle !== 'causal_authz') throw new Error('unreachable')
    assert.equal(r.snapshot.schemaVersion, KIS_CAUSAL_SCHEMA_VERSION)
    assert.deepEqual(r.snapshot.causal, recordedAs(TP))
  })

  test('a v2 capsule upcasts losslessly to v3; any other version is refused', () => {
    const v3 = capsule(TP)
    const v2 = read({ ...v3, schemaVersion: 2 })
    assert.equal(v2.ok, true, v2.ok ? '' : v2.reason)
    assert.deepEqual(v2, read(v3))
    for (const schemaVersion of [1, 4, '3', null])
      assert.deepEqual(read({ ...v3, schemaVersion }), { ok: false, reason: 'invalid_capsule' })
  })

  for (const move of REHOME_MOVES)
    test(`a ${String(move.kind)} rehome target reads back whole`, () => {
      const req = withTarget({ kind: 'rehome', move })
      const r = read(capsule(req))
      assert.equal(r.ok, true, r.ok ? '' : r.reason)
      if (!r.ok || r.snapshot.oracle !== 'causal_authz') throw new Error('unreachable')
      assert.deepEqual(r.snapshot.causal, recordedAs(req))
    })

  const link = {
    childCreate: 'x1',
    childPath: [key('id')],
    linkPath: [key('parent_id')],
    twin: { parentCreate: 'x2', childCreate: 'x3', childAfter: 'x4' },
  }
  test('an existence target with a whole dependent-child link reads back', () => {
    assert.equal(read(capsule(withTarget({ kind: 'existence', link }))).ok, true)
  })

  const MALFORMED: readonly (readonly [string, unknown])[] = [
    ['an unknown rehome move kind', { kind: 'rehome', move: { kind: 'rehome_swap' } }],
    [
      'a rehome move missing an arm',
      { kind: 'rehome', move: { ...REHOME_MOVES[1], proberAfter: undefined } },
    ],
    [
      'a rehome move with a mistyped path',
      { kind: 'rehome', move: { ...REHOME_MOVES[0], containerPath: 'folder_id' } },
    ],
    ['a rehome target with no move', { kind: 'rehome' }],
    [
      'an existence link missing its twin',
      { kind: 'existence', link: { ...link, twin: undefined } },
    ],
    [
      'an existence link with a mistyped child arm',
      { kind: 'existence', link: { ...link, childCreate: 7 } },
    ],
    ['an existence link that is not a record', { kind: 'existence', link: 'x1' }],
  ]
  for (const [name, target] of MALFORMED)
    test(`${name} fails closed as invalid_capsule`, () => {
      assert.deepEqual(read(capsule(withTarget(target))), { ok: false, reason: 'invalid_capsule' })
    })

  test('a persisted attested fresh-tenant premise is refused whole (v2 and v3)', () => {
    const req = edited(r => {
      ;(r.crossTenant.runWide as Json).freshTenant = {
        kind: 'attested',
        freshTenantsAttested: true,
        noPreRunCrossTenantLinks: true,
      }
    })
    const v3 = capsule(req)
    assert.deepEqual(read(v3), { ok: false, reason: 'invalid_capsule' })
    assert.deepEqual(read({ ...v3, schemaVersion: 2 }), { ok: false, reason: 'invalid_capsule' })
  })
})

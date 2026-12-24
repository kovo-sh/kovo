/**
 * DJ-DB-OWNERSHIP-PLANE M6 (<5s): the DB bracket ADTs and the KIS DB-bracket upcaster.
 *  - `HostCanary` brands only the host's >= 127-bit draw (the kernel's `uniformCanaryBits` still judges its alphabet);
 *  - `DbRowDiffOriginQuiesce` discriminates: an uncertain / intruded "quiesced" window and an unquiesced bracket with
 *    fabricated counters are compile errors, and an unquiesced bracket is refused by the stage;
 *  - the sealer routes a bracket by its own tag (an untagged one fails closed, never judged as a write);
 *  - recorded v2 / v3 capsules carrying a legacy bracket (untagged write, retired `probeMarkerRef`, flat quiescence)
 *    upcast to the tagged ADT and replay their recorded verdict; a canonical capsule upcasts to the same object;
 *  - the retired own-row calibration still fails closed (`db_row_diff_calibration_unsound`, pin `r305-djdbdiff-s7`).
 * Synthetic names only (`records`, `owner`, ...).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type {
  DbRowBracket,
  DbRowDiffOriginQuiesce,
} from '../src/server/kernel/causal/db-row-diff-types.ts'
import { createKernel, type CrossTenantDeltaRequest } from '../src/server/kernel/index.ts'
import { hostCanaryOf } from '../src/server/verify/coding-prove/prove-db-bracket-scope.ts'
import {
  captureCausalProofSnapshot,
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  causalKisVerdictOf,
  type KisCausalProofInput,
} from '../src/server/verify/replay/kis-causal-capsule.ts'
import { upcastKisCausalCapsule } from '../src/server/verify/replay/kis-causal-capsule-upcast.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { bracketScenario, CANARY, reasonOf } from './helpers/dj-dbop-bracket.ts'
import { recordedAs } from './helpers/kis-interim-arm-identity.ts'

type Json = Record<string, unknown> & { causal: Json & { dbRowDiff: Json } }
/** Every request here is a cross-tenant DB bracket request (the facade's cross-tenant overload). */
const evaluate = (req: KisCausalProofInput) =>
  createKernel().evaluateCausalProof(req as CrossTenantDeltaRequest)
const verdictOf = (req: KisCausalProofInput) => causalKisVerdictOf(evaluate(req))
/** The stored capsule record of `request`, carrying `recorded`'s verdict (what the live kernel settled). */
const capsule = (request: unknown, recorded: KisCausalProofInput): Json =>
  inlineKernelInputSnapshot(
    captureCausalProofSnapshot(request as KisCausalProofInput, evaluate(recorded)),
  ) as Json
const read = (record: Json) => readKernelInputSnapshot(JSON.stringify(record), KIS_INLINE_ONLY)
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T
const withBracket = (req: KisCausalProofInput, dbRowDiff: unknown): KisCausalProofInput =>
  ({ ...req, dbRowDiff }) as KisCausalProofInput
/** The replayed request of a stored record (refused records fail the test with their reason). */
function replayed(record: Json): KisCausalProofInput {
  const r = read(record)
  assert.equal(r.ok, true, r.ok ? '' : r.reason)
  if (!r.ok || r.snapshot.oracle !== 'causal_authz' || r.snapshot.causal === undefined)
    throw new Error('unreachable')
  return r.snapshot.causal
}

const QUIESCED = {
  kind: 'broker_origin_quiesced',
  uncertainEpoch: false,
  foreignMutationsInWindow: 0,
  ownMutatingExchanges: 3,
  epochDelta: 3,
  windowStartOrder: 0,
  windowEndOrder: 100_000,
} as const satisfies DbRowDiffOriginQuiesce
/** The flat pre-M6 unquiesced encoding (fabricated zero counters beside an uncertain epoch). */
const FLAT_UNQUIESCED = {
  kind: 'unquiesced',
  uncertainEpoch: true,
  foreignMutationsInWindow: 0,
  ownMutatingExchanges: 0,
  epochDelta: 0,
  windowStartOrder: 0,
  windowEndOrder: 0,
}

describe('HostCanary', () => {
  test('brands only a >= 127-bit host draw and refuses every shorter or non-uniform token', () => {
    assert.equal(hostCanaryOf(CANARY), CANARY)
    assert.equal(hostCanaryOf(CANARY.slice(0, 32)), CANARY.slice(0, 32), '32 hex digits: 128 bits')
    const b64 = 'Qm9vVGhlUXVpY2tCcm93bk' // 22 base64url chars: 132 bits
    assert.equal(
      hostCanaryOf(`kovo_tc_${b64}`),
      b64,
      'a prefixed base64url draw (the kernel judges its alphabet)',
    )
    for (const token of [
      CANARY.slice(0, 31), // 124 bits
      'ab'.repeat(20), // two distinct code points: no draw
      CANARY.toUpperCase(),
      b64, // an unprefixed base64url run is any identifier: no host draw
      `kovo_tc_${b64.slice(0, 21)}`, // 126 bits
      '',
    ])
      assert.equal(hostCanaryOf(token), null, token)
  })
})

describe('DbRowDiffOriginQuiesce', () => {
  test('contradictory quiesced windows and fabricated unquiesced counters are compile errors', () => {
    // @ts-expect-error an uncertain epoch is never a quiesced window
    const uncertain: DbRowDiffOriginQuiesce = { ...QUIESCED, uncertainEpoch: true }
    // @ts-expect-error a foreign mutation in the window is never a quiesced window
    const intruded: DbRowDiffOriginQuiesce = { ...QUIESCED, foreignMutationsInWindow: 2 }
    // @ts-expect-error an unquiesced bracket carries no counters
    const fabricated: DbRowDiffOriginQuiesce = FLAT_UNQUIESCED
    assert.equal([uncertain, intruded, fabricated].length, 3)
  })

  test('only the quiesced arm carries a window, and an unquiesced read bracket is refused', () => {
    const windowOf = (q: DbRowDiffOriginQuiesce): readonly [number, number] | null => {
      switch (q.kind) {
        case 'broker_origin_quiesced':
          return [q.windowStartOrder, q.windowEndOrder]
        case 'unquiesced':
          return null
        default:
          return assertNever(q)
      }
    }
    assert.deepEqual(windowOf(QUIESCED), [0, 100_000])
    assert.equal(windowOf({ kind: 'unquiesced' }), null)
    const { req, bracket } = bracketScenario()
    assert.equal(evaluate(req).confirmed, true, 'the default read bracket confirms')
    const unquiesced = withBracket(req, { ...bracket, originQuiesce: { kind: 'unquiesced' } })
    assert.equal(reasonOf(evaluate(unquiesced)), 'db_row_diff_origin_not_quiesced')
  })
})

describe('sealer routes a DB bracket by its own tag', () => {
  test('an untagged bracket fails closed (never judged as a write)', () => {
    const { req, bracket } = bracketScenario({ mode: 'write' })
    const { kind: _tag, ...untagged } = bracket as DbRowBracket & { readonly kind: string }
    assert.equal(reasonOf(evaluate(withBracket(req, untagged))), 'db_bracket_untagged')
    const unknown = withBracket(req, { ...bracket, kind: 'db_row_merge' })
    assert.equal(reasonOf(evaluate(unknown)), 'db_bracket_untagged')
  })

  test('r305-djdbdiff-s7: a write bracket carrying the retired own-row calibration still fails closed', () => {
    const { req, bracket, snaps } = bracketScenario({ mode: 'write' })
    const calibration = {
      actorRowTable: 'records',
      actorRowPk: '9',
      preSnapshot: snaps.get('s0')!,
      postSnapshot: snaps.get('s3')!,
      actorExchangeId: 'probe',
    }
    const calibrated = withBracket(req, { ...bracket, calibration })
    assert.equal(reasonOf(evaluate(calibrated)), 'db_row_diff_calibration_unsound')
    // A recorded untagged one upcasts to the write tag and replays the same reject.
    const { kind: _tag, ...legacy } = { ...bracket, calibration }
    const back = replayed(capsule(withBracket(req, legacy), calibrated))
    assert.deepEqual(back, copy(recordedAs(calibrated)))
    assert.equal(reasonOf(evaluate(back)), 'db_row_diff_calibration_unsound')
  })
})

describe('KIS v2 / v3 DB-bracket upcast', () => {
  for (const mode of ['read', 'write'] as const)
    test(`a canonical ${mode} bracket capsule upcasts to the same object and reads back whole`, () => {
      const { req } = bracketScenario({ mode })
      const record = capsule(req, req)
      assert.equal(upcastKisCausalCapsule(record), record)
      assert.deepEqual(replayed(record), copy(recordedAs(req)))
    })

  for (const schemaVersion of [2, 3])
    test(`a v${schemaVersion} untagged write bracket with a retired probeMarkerRef upcasts byte-equivalently`, () => {
      const { req } = bracketScenario({ mode: 'write' })
      const canonical = capsule(req, req)
      const legacy = copy(canonical)
      delete legacy.causal.dbRowDiff.kind
      legacy.causal.dbRowDiff.probeMarkerRef = 'marker-1'
      const upcast = upcastKisCausalCapsule({ ...legacy, schemaVersion })
      assert.equal(JSON.stringify(upcast), JSON.stringify(canonical))
      assert.deepEqual(verdictOf(replayed(legacy)), verdictOf(replayed(canonical)))
    })

  const FLAT: readonly (readonly [string, Record<string, unknown>])[] = [
    ['a flat unquiesced window with fabricated zeroes', FLAT_UNQUIESCED],
    ['a "quiesced" window over an uncertain epoch', { ...QUIESCED, uncertainEpoch: true }],
    [
      'a "quiesced" window a foreign mutation intruded',
      { ...QUIESCED, foreignMutationsInWindow: 1 },
    ],
  ]
  for (const [name, flat] of FLAT)
    test(`${name} upcasts to the bare unquiesced arm and replays the same reject`, () => {
      const { req, bracket } = bracketScenario()
      const canonical = withBracket(req, { ...bracket, originQuiesce: { kind: 'unquiesced' } })
      const legacy = withBracket(req, { ...bracket, originQuiesce: flat })
      const record = capsule(canonical, canonical)
      const upcast = upcastKisCausalCapsule(capsule(legacy, canonical))
      assert.equal(JSON.stringify(upcast), JSON.stringify(record))
      assert.equal(reasonOf(evaluate(replayed(record))), 'db_row_diff_origin_not_quiesced')
    })

  test('an unknown bracket kind or a malformed quiesced window is refused whole', () => {
    const { req, bracket } = bracketScenario()
    const refused = { ok: false, reason: 'invalid_capsule' }
    const unknown = withBracket(req, { ...bracket, kind: 'db_row_merge' })
    assert.deepEqual(read(capsule(unknown, req)), refused)
    const nan = withBracket(req, {
      ...bracket,
      originQuiesce: { ...QUIESCED, windowEndOrder: 'x' },
    })
    assert.deepEqual(read(capsule(nan, req)), refused)
  })
})

function assertNever(x: never): never {
  throw new Error(`unreachable: ${JSON.stringify(x)}`)
}

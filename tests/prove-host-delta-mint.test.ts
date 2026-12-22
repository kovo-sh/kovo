/**
 * Prove-host typed-state-delta mint ledger (<1s, pure): a bare-hex `slug` `mutationCanary` is a 34-char uniform draw
 * from `0123456789abcdef` (135 honest bits >= the 128-bit `delta-witness.ts` bar) and lands on `state.deltaMints`
 * keyed by its handle; the untouched kernel credits it in one round. Prefixed (`kovo_tc_`) and punctuated
 * (email / UUID / URL) canaries are never recorded, so fixed code points never earn entropy credit.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTypedStateDelta } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecDocument, CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'

const HEX = '0123456789abcdef'
const core = {
  runId: 'run-delta-mint',
  fsSentinels: { kind: 'unavailable', reason: 'unit-test' },
  fsSentinelHolds: new Map(),
  planeCaptures: { kind: 'unavailable', reason: 'unit-test' },
} as unknown as ProveHostCore

function freshRound(): {
  readonly state: RoundState
  readonly mint: (kind: string, opts?: Record<string, unknown>) => unknown
} {
  const state = {
    round: 1,
    explore: false,
    mints: new Map(),
    canaries: [],
    deferred: [],
    session: 'delta-mint-test',
    ...newRoundExecLedgers(),
  } as unknown as RoundState
  const api = roundMintApi(core, state, new Set(), 'write')
  return { state, mint: (kind, opts) => api(kind as never, opts) }
}

const key = (k: string) => ({ kind: 'key', key: k }) as const
const ID_PATH: CodecPath = [key('data'), key('id')]
const FIELD_PATH: CodecPath = [key('data'), key('title')]
const doc = (title: string): CodecDocument => ({ kind: 'json', root: { data: { id: 5, title } } })

describe('mutationCanary slug mint records an honest HostDeltaMint', () => {
  it('a bare 34-hex slug lands on state.deltaMints and clears the 128-bit kernel bar in one round', () => {
    const { state, mint } = freshRound()
    const handle = mint('mutationCanary', { format: 'slug' })
    assert.equal(typeof handle, 'string')
    const rec = state.deltaMints.get(handle as string)
    assert.ok(rec, 'slug mutationCanary recorded')
    assert.equal(rec.kind, 'string')
    if (rec.kind !== 'string') return
    assert.equal(rec.mintId, handle)
    assert.equal(rec.alphabet, HEX)
    assert.equal(rec.value, handle, 'self-substituting: the wire value is the recorded value')
    assert.equal(rec.length, 34)
    assert.equal(rec.value.length, rec.length)
    assert.ok(
      [...rec.value].every(c => HEX.includes(c)),
      'every wire code point is in alphabet',
    )
    const verdict = evaluateTypedStateDelta({
      createResponse: doc('seed'),
      entityPath: ID_PATH,
      fieldPath: FIELD_PATH,
      hostMints: [...state.deltaMints.values()],
      rounds: [{ mintId: rec.mintId, baseline: doc('seed'), readback: doc(rec.value) }],
    })
    assert.deepEqual(verdict, { ok: true, bits: 135, rounds: 1 })
  })

  it('mints are unique per round and each keyed by its own handle', () => {
    const { state, mint } = freshRound()
    const handles = Array.from({ length: 64 }, () => mint('mutationCanary', { format: 'slug' }))
    assert.equal(new Set(handles).size, handles.length)
    assert.equal(state.deltaMints.size, handles.length)
    for (const h of handles) assert.equal(state.deltaMints.get(h as string)?.mintId, h)
  })
})

describe('non-uniform canary shapes fail closed (never recorded)', () => {
  it('formatted mutationCanary (email / url / httpsUrl) records no HostDeltaMint; uuid is refused at mint', () => {
    const { state, mint } = freshRound()
    assert.throws(() => mint('mutationCanary', { format: 'uuid' }), /refuses \{ format: "uuid" \}/)
    for (const format of ['email', 'url', 'httpsUrl']) {
      const handle = mint('mutationCanary', { format })
      assert.equal(state.deltaMints.has(handle as string), false, format)
    }
    assert.equal(state.deltaMints.size, 0)
  })

  it('the default kovo_tc_ mutationCanary and every victimCanary record no HostDeltaMint', () => {
    const { state, mint } = freshRound()
    const dflt = mint('mutationCanary')
    assert.equal(state.mints.get(dflt as string)?.plaintext.startsWith('kovo_tc_'), true)
    for (const format of [undefined, 'slug', 'email', 'uuid']) mint('victimCanary', { format })
    assert.equal(state.deltaMints.size, 0)
    for (const dispose of state.deferred) dispose()
  })

  it('the kernel rejects a prefixed value laundered as a hex-alphabet mint', () => {
    const { state, mint } = freshRound()
    const plaintext = state.mints.get(mint('mutationCanary') as string)!.plaintext
    const verdict = evaluateTypedStateDelta({
      createResponse: doc('seed'),
      entityPath: ID_PATH,
      fieldPath: FIELD_PATH,
      hostMints: [
        { kind: 'string', mintId: 'm', alphabet: HEX, length: plaintext.length, value: plaintext },
      ],
      rounds: [{ mintId: 'm', baseline: doc('seed'), readback: doc(plaintext) }],
    })
    assert.equal(verdict.ok, false)
  })
})

/**
 * Formatted canary custody (<1s, pure, rung 1, `@kernel`): `kernel/support/formatted-canary-custody.ts` is the ONE
 * source of the host mint grammar and draw custody. Pins: the grammar inverts the host shaper on every format; a
 * record's host draw is attested only when the value satisfies it (a slug / UUID baseline needs an explicit `draw`, a
 * reserved-domain email / URL is attested by grammar, a `grant_seed` never); and the kernel entropy mirrors equal the
 * registered `run-safety-budgets.ts` bars (a v4 UUID's 122 bits sit below the 128-bit mutation bar).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  formattedCanaryFormatOf,
  formattedDrawRandomBits,
  isPrefixedSeedCanary,
  MINT_DOMAIN,
  mintRecordDrawOf,
  type HostCanaryDraw,
} from '../src/server/kernel/support/formatted-canary-custody.ts'
import {
  FORMATTED_CANARY_ENTROPY_BAR_BITS,
  UUID_V4_VICTIM_SEED_RANDOM_BITS,
} from '../src/server/run-safety-budgets.ts'
import { shapeCanaryFormat } from '../src/server/verify/coding-prove/prove-mint-formats.ts'

const HEX34 = '5e2b9d7a1c4f80e63b9a2d5c7f1e4a08c3'
const UUID = shapeCanaryFormat('uuid', '7c3e9a1f5b2d8e4a6f0c1b9d3e7a5c2f')
const SLUG_DRAW: HostCanaryDraw = { kind: 'formatted_mint', format: 'slug' }
const UUID_DRAW: HostCanaryDraw = { kind: 'formatted_mint', format: 'uuid' }

describe('formatted canary grammar: one inverse of the host shaper', () => {
  it('reads back every shaped format and refuses near misses', () => {
    for (const format of ['slug', 'email', 'httpsUrl', 'uuid'] as const) {
      const hex = format === 'uuid' ? HEX34.slice(0, 32) : HEX34
      assert.equal(formattedCanaryFormatOf(shapeCanaryFormat(format, hex)), format, format)
    }
    assert.equal(shapeCanaryFormat('email', HEX34), `${HEX34}@${MINT_DOMAIN}`)
    for (const miss of [
      HEX34.toUpperCase(),
      `${HEX34}0`,
      `${HEX34}@kovo-mint.invalid.example`,
      `https://${HEX34}.kovo-mint.invalid/cb/`,
      UUID.replace('-4', '-1'),
    ])
      assert.equal(formattedCanaryFormatOf(miss), null, miss)
    assert.ok(isPrefixedSeedCanary(`kovo_tc_${HEX34.slice(0, 32)}`))
    assert.ok(!isPrefixedSeedCanary(HEX34))
  })
})

describe('mint record draw: attested only when the value satisfies it', () => {
  const baseline = (canary: string, draw?: HostCanaryDraw) =>
    mintRecordDrawOf({ canary, purpose: 'victim_baseline_id', ...(draw ? { draw } : {}) })
  it('a slug / UUID baseline needs the explicit host draw; email / URL are attested by grammar', () => {
    assert.deepEqual(baseline(HEX34), { kind: 'unattested' })
    assert.deepEqual(baseline(HEX34, SLUG_DRAW), SLUG_DRAW)
    assert.deepEqual(baseline(UUID), { kind: 'unattested' })
    assert.deepEqual(baseline(UUID, UUID_DRAW), UUID_DRAW)
    assert.deepEqual(baseline(`${HEX34}@${MINT_DOMAIN}`), {
      kind: 'formatted_mint',
      format: 'email',
    })
  })
  it('a draw the value does not satisfy attests nothing; a grant seed never', () => {
    assert.deepEqual(baseline(UUID, SLUG_DRAW), { kind: 'unattested' })
    assert.deepEqual(baseline('proj_9f2a1c8e7b', SLUG_DRAW), { kind: 'unattested' })
    assert.deepEqual(mintRecordDrawOf({ canary: HEX34, purpose: 'grant_seed', draw: SLUG_DRAW }), {
      kind: 'unattested',
    })
    assert.deepEqual(mintRecordDrawOf({ canary: HEX34, purpose: 'victim_seed', draw: SLUG_DRAW }), {
      kind: 'unattested',
    })
  })
})

describe('entropy bars: kernel mirrors equal the registered run-safety-budgets bars', () => {
  it('slug / email / httpsUrl clear the 128-bit bar; a v4 UUID carries 122', () => {
    for (const f of ['slug', 'email', 'httpsUrl'] as const)
      assert.equal(formattedDrawRandomBits(f), FORMATTED_CANARY_ENTROPY_BAR_BITS, f)
    assert.equal(formattedDrawRandomBits('uuid'), UUID_V4_VICTIM_SEED_RANDOM_BITS)
    assert.ok(UUID_V4_VICTIM_SEED_RANDOM_BITS < FORMATTED_CANARY_ENTROPY_BAR_BITS)
  })
})

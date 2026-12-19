/**
 * Formatted canary custody (<1s, pure, rung 1, `@kernel`): `kernel/support/formatted-canary-custody.ts` is the ONE
 * source of the host mint grammar and draw custody. Pins: the grammar inverts the host shaper on every format; a
 * record's host draw is attested only when the value satisfies it (a slug / UUID baseline needs an explicit `draw`, a
 * reserved-domain email / URL is attested by grammar, a `grant_seed` never); and the kernel entropy mirrors equal the
 * registered `run-safety-budgets.ts` bars (a v4 UUID's 122 bits sit below the 128-bit mutation bar). CFVC W0 wiring:
 * a host-attested >= 128-bit formatted `victim_seed` / `attacker_mutation` draw is admitted beside the prefixed grammar
 * (sign-off R2: a 122-bit UUID draw admits a `victim_seed` only; a UUID mutation, grammar-only, periodic or unminted
 * value stays refused), and pre-birth custody vetoes a formatted secret any
 * response carried before its owner's first send — on the leaf over sealed readings and end to end through
 * `evaluateTenancyCanary`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  admitsSeedCanary,
  formattedCanaryFormatOf,
  formattedDrawRandomBits,
  formattedPreBirthVeto,
  mutationCanaryReject,
  type PreBirthReadings,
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
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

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
  })
  it('a seed purpose is formatted only through an explicit host draw the value satisfies', () => {
    const seed = (
      purpose: 'victim_seed' | 'attacker_mutation',
      canary: string,
      draw?: HostCanaryDraw,
    ) => mintRecordDrawOf({ canary, purpose, ...(draw ? { draw } : {}) })
    assert.deepEqual(seed('victim_seed', HEX34, SLUG_DRAW), SLUG_DRAW)
    assert.deepEqual(seed('attacker_mutation', HEX34, SLUG_DRAW), SLUG_DRAW)
    assert.deepEqual(seed('victim_seed', HEX34), { kind: 'unattested' })
    assert.deepEqual(seed('victim_seed', `${HEX34}@${MINT_DOMAIN}`), { kind: 'unattested' })
    assert.deepEqual(seed('victim_seed', HEX34, UUID_DRAW), { kind: 'unattested' })
    assert.deepEqual(seed('victim_seed', `kovo_tc_${HEX34.slice(0, 32)}`, SLUG_DRAW), {
      kind: 'prefixed_seed',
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

const rec = (
  canary: string,
  purpose: HostCanaryMintRecord['purpose'],
  draw?: HostCanaryDraw,
  ownerTenant = 'tenant-b',
): HostCanaryMintRecord => ({
  canary,
  purpose,
  ownerPersona: 'principal_b',
  ownerTenant,
  ...(draw ? { draw } : {}),
})
const EMAIL = `${HEX34}@${MINT_DOMAIN}`
const URL_MINT = `https://${HEX34}.kovo-mint.invalid/cb`

describe('seed admission: prefixed grammar or a >= 128-bit host-attested formatted draw', () => {
  it('admits slug / email / httpsUrl (and victim-seed UUID) draws; refuses unattested, periodic, foreign records', () => {
    assert.ok(admitsSeedCanary(`kovo_tc_${HEX34.slice(0, 32)}`, undefined))
    for (const [v, format] of [
      [HEX34, 'slug'],
      [EMAIL, 'email'],
      [URL_MINT, 'httpsUrl'],
    ] as const)
      assert.ok(admitsSeedCanary(v, rec(v, 'victim_seed', { kind: 'formatted_mint', format })), v)
    assert.ok(
      admitsSeedCanary(UUID, rec(UUID, 'victim_seed', UUID_DRAW)),
      'victim uuid: 122 bits clear its bar',
    )
    assert.ok(
      !admitsSeedCanary(UUID, rec(UUID, 'attacker_mutation', UUID_DRAW)),
      'mutation uuid: 122 < 128',
    )
    assert.ok(!admitsSeedCanary(UUID, rec(UUID, 'victim_seed')), 'uuid grammar only')
    assert.ok(!admitsSeedCanary(HEX34, rec(HEX34, 'victim_seed')), 'grammar only')
    assert.ok(!admitsSeedCanary(EMAIL, rec(EMAIL, 'victim_seed')), 'reserved domain alone')
    const periodic = 'ab'.repeat(17)
    assert.ok(!admitsSeedCanary(periodic, rec(periodic, 'victim_seed', SLUG_DRAW)), 'periodic')
    assert.ok(!admitsSeedCanary(HEX34, rec(EMAIL, 'victim_seed', SLUG_DRAW)), 'foreign record')
    assert.ok(!admitsSeedCanary(HEX34, rec(HEX34, 'grant_seed', SLUG_DRAW)), 'grant seed')
    assert.ok(!admitsSeedCanary(undefined, undefined))
  })
})

describe('mutation canary custody', () => {
  const base = { victimCanary: `kovo_tc_${'1f3e5d7c9b2a4f6e8d0c1b3a5e7d9f2c'}`, probeExchange: {} }
  const never = () => false
  const reject = (mc: string | undefined, ledger: HostCanaryMintRecord[], pre = never) =>
    mutationCanaryReject({ ...base, mutationCanary: mc, hostMintLedger: ledger }, 'tenant-a', pre)
  it('admits an attacker-tenant formatted draw and refuses UUID / unminted / foreign-tenant ones', () => {
    const slug = rec(HEX34, 'attacker_mutation', SLUG_DRAW, 'tenant-a')
    assert.equal(reject(HEX34, [slug]), null)
    assert.equal(
      reject(UUID, [rec(UUID, 'attacker_mutation', UUID_DRAW, 'tenant-a')])?.[0],
      'mutation_canary_missing_or_weak',
    )
    assert.equal(reject(HEX34, [])?.[0], 'mutation_canary_missing_or_weak')
    assert.equal(
      reject(HEX34, [rec(HEX34, 'attacker_mutation', SLUG_DRAW)])?.[0],
      'mutation_canary_missing_or_weak',
    )
    assert.equal(reject(undefined, [slug])?.[0], 'mutation_canary_missing_or_weak')
    assert.equal(reject(HEX34, [slug], () => true)?.[0], 'formatted_canary_pre_birth')
  })
  it('keeps the prefixed path: distinctness and minting', () => {
    const p = `kovo_tc_${'7a9c1e3b5d2f4a6c8e0b2d4f6a8c1e3b'}`
    assert.equal(reject(base.victimCanary, [])?.[0], 'mutation_canary_not_distinct')
    assert.equal(reject(p, [])?.[0], 'unminted_mutation_canary')
    assert.equal(reject(p, [rec(p, 'attacker_mutation', undefined, 'tenant-a')]), null)
  })
})

describe('pre-birth custody over sealed readings (leaf)', () => {
  interface X {
    readonly id: string
    readonly actorPersona: string | null
    readonly sends?: boolean
    readonly serves?: boolean
    readonly header?: string
    readonly at: number
  }
  const x = (id: string, at: number, o: Partial<X> = {}): X => ({
    id,
    at,
    actorPersona: 'principal_b',
    ...o,
  })
  const readings = (concurrent: readonly string[] = []): PreBirthReadings<X> => ({
    requestPlanes: e => (e.sends ? [`/api/items?email=${encodeURIComponent(EMAIL)}`] : ['/api']),
    mayServe: e => e.serves === true,
    responseHeaderValues: e => (e.header ? [e.header] : []),
    surelyBefore: (a, b) => a.at < b.at && !concurrent.includes(b.id) && !concurrent.includes(a.id),
  })
  const veto = (xs: X[], o: { prior?: X[]; concurrent?: string[]; draw?: boolean } = {}) =>
    formattedPreBirthVeto(
      {
        victimCanary: EMAIL,
        hostMintLedger: [],
        probeExchange: xs[0]!,
        transcript: xs,
        priorRunGrants: o.prior ?? [],
      },
      rec(
        EMAIL,
        'victim_seed',
        o.draw === false ? undefined : { kind: 'formatted_mint', format: 'email' },
      ),
      e => e.id,
      () => readings(o.concurrent),
    )
  const create = x('create', 2, { sends: true, serves: true })
  it('a fresh send whose own and later responses echo the secret passes', () => {
    assert.equal(
      veto([create, x('read', 3, { serves: true }), x('probe', 4, { serves: true })]),
      false,
    )
  })
  it('a response before the first send, a run-wide sighting, or no send vetoes', () => {
    assert.equal(veto([x('list', 1, { serves: true }), create]), true)
    assert.equal(
      veto([x('list', 1, { header: `</r/${encodeURIComponent(EMAIL)}>` }), create]),
      true,
    )
    assert.equal(veto([create], { prior: [x('sib', 9, { serves: true })] }), true)
    assert.equal(veto([x('read', 3, { serves: true })]), true)
    assert.equal(veto([x('send', 1, { sends: true, actorPersona: 'principal_a' })]), true)
  })
  it('a concurrent carrier or concurrent sends never order after birth', () => {
    assert.equal(veto([create, x('read', 3, { serves: true })], { concurrent: ['read'] }), true)
    const twin = x('create2', 3, { sends: true })
    assert.equal(veto([create, twin], { concurrent: ['create2'] }), true)
  })
  it('an unattested draw never engages (the oracle seal is not even read)', () => {
    assert.equal(veto([x('list', 1, { serves: true })], { draw: false }), false)
  })
})

describe('evaluateTenancyCanary: formatted victim seed end to end', () => {
  const CORPUS = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-c60-tenancy-canary-control-races-anchor-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as {
    readonly c21Pins: readonly { readonly side: string; readonly input: TenancyCanaryInput }[]
  }
  const tp = CORPUS.c21Pins.find(p => p.side === 'tp')!.input
  const swap = (secret: string, draw?: HostCanaryDraw): TenancyCanaryInput => {
    const i = JSON.parse(
      JSON.stringify(tp).replaceAll(tp.victimCanary, secret),
    ) as TenancyCanaryInput
    return {
      ...i,
      hostMintLedger: i.hostMintLedger.map(m => ({ ...m, ...(draw ? { draw } : {}) })),
    }
  }
  const SECRET = '9c4e2a7f1b8d3e6a0c5f9b2d7e4a1c8f3b'
  it('the prefixed pin confirms and its slug-draw twin confirms', () => {
    const v0 = evaluateTenancyCanary(tp)
    assert.equal(v0.confirmed, true, `${v0.rejectedBy} ${v0.reason}`)
    const v = evaluateTenancyCanary(swap(SECRET, SLUG_DRAW))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })
  it('without the host draw the seed is refused; a UUID-draw victim seed (122 bits) confirms', () => {
    assert.equal(evaluateTenancyCanary(swap(SECRET)).rejectedBy, 'canary_entropy_insufficient')
    const uuid = shapeCanaryFormat('uuid', SECRET.slice(0, 32))
    assert.equal(evaluateTenancyCanary(swap(uuid)).rejectedBy, 'canary_entropy_insufficient')
    const v = evaluateTenancyCanary(swap(uuid, UUID_DRAW))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })
  it('a laundering owner listing before the create, or a run-wide sighting, vetoes pre-birth', () => {
    const i = swap(SECRET, SLUG_DRAW)
    const setup = i.victimSetupExchange!
    const list: TenancyCanaryExchange = {
      ...setup,
      exchangeId: 'list',
      seq: 0,
      sentOrder: -2,
      doneOrder: -1,
      method: 'GET',
      requestBody: undefined,
      status: 200,
    }
    const pre = evaluateTenancyCanary({ ...i, transcript: [list, ...(i.transcript ?? [])] })
    assert.equal(pre.rejectedBy, 'formatted_canary_pre_birth', pre.reason)
    const wide = evaluateTenancyCanary({ ...i, priorRunGrants: [{ ...list, exchangeId: 'sib' }] })
    assert.equal(wide.rejectedBy, 'formatted_canary_pre_birth', wide.reason)
  })
})

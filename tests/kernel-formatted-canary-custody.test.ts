/**
 * Formatted canary custody (<1s, pure, rung 1, `@kernel`): `kernel/support/formatted-canary-custody.ts` is the ONE
 * source of the host mint grammar and draw custody. Pins: the grammar inverts the host shaper on every format; a
 * record's host draw is attested only when the value satisfies it (a slug / UUID baseline needs an explicit `draw`, a
 * reserved-domain email / URL is attested by grammar, a `grant_seed` never); the kernel entropy mirrors equal the
 * registered `run-safety-budgets.ts` bars; and the pre-birth veto refuses a draw-attested slug / UUID baseline that a
 * response carried before the owner's first send (GET -> POST laundering, `%40` / JSON-escaped spellings, run-wide
 * `priorRunGrants`) while the clean twin, a 400 -> 201 create retry and a fact-log-later sibling read still confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import {
  formattedCanaryFormatOf,
  formattedDrawRandomBits,
  isPrefixedSeedCanary,
  MINT_DOMAIN,
  mintRecordDrawOf,
  type HostCanaryDraw,
} from '../src/server/kernel/support/formatted-canary-custody.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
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

type Over = Partial<TenancyCanaryExchange>
const PERSONA = { owner_a: ['org-a', 'owner'], owner_b: ['org-b', 'owner'] } as const
function ex(
  id: string,
  seq: number,
  persona: keyof typeof PERSONA | null,
  over: Over,
): TenancyCanaryExchange {
  const body = over.responseJson
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.example.test',
    method: 'GET',
    path: '/',
    requestHeaders: persona ? { authorization: `Bearer parity-cfvc-${persona}` } : {},
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    ...(body !== undefined ? { responseBody: JSON.stringify(body) } : {}),
    actorPersona: persona,
    actorTenant: persona ? PERSONA[persona][0] : null,
    actorRole: persona ? PERSONA[persona][1] : null,
    ...over,
  }
}

/** A draw-attested slug / UUID baseline read: owner create -> owner read -> principal_a probe, anon 401. */
function baselineRead(
  canary: string,
  draw: HostCanaryDraw | undefined,
  pre: readonly TenancyCanaryExchange[] = [],
  prior: readonly TenancyCanaryExchange[] = [],
  createStatus = 201,
): TenancyCanaryInput {
  const rec = { id: canary, title: 'Q3 board memo', organization_id: 'org-a' }
  const path = `/api/pages/${canary}`
  const n = pre.length
  const create = ex('victim_create', n + 1, 'owner_a', {
    method: 'POST',
    path: '/api/pages',
    status: createStatus,
    requestBody: { slug: canary, title: rec.title },
    responseJson: createStatus === 201 ? rec : { error: 'title_taken', slug: canary },
  })
  const retry = ex('victim_create_retry', n + 2, 'owner_a', {
    method: 'POST',
    path: '/api/pages',
    status: 201,
    requestBody: { slug: canary, title: rec.title },
    responseJson: rec,
  })
  const read = ex('victim_read', n + 3, 'owner_a', { path, responseJson: rec })
  const list = ex('attacker_list', n + 4, 'owner_b', {
    path: '/api/pages',
    responseJson: { pages: [{ id: 'b-team-notes-7f31', organization_id: 'org-b' }] },
  })
  const probe = ex('prb', n + 5, 'owner_b', { path, responseJson: rec })
  const anon = ex('anon', n + 6, null, {
    path,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  const record: HostCanaryMintRecord = {
    canary,
    ownerPersona: 'owner_a',
    ownerTenant: 'org-a',
    purpose: 'victim_baseline_id',
    mintedInExchangeId: read.exchangeId,
    ...(draw ? { draw } : {}),
  }
  return {
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [record],
    victimSetupExchange: read,
    attackerBaselineExchange: list,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [...pre, create, ...(createStatus === 201 ? [] : [retry])],
    priorRunGrants: prior,
  }
}

const verdict = (input: TenancyCanaryInput) => {
  const r = evaluateTenancyCanary(input)
  return r.confirmed ? 'confirmed' : (r.rejectedBy ?? r.reason)
}

describe('pre-birth custody: a host-drawn formatted baseline never appears before its first owner send', () => {
  const ownerList = (canary: string, body?: string) =>
    ex('victim_list_pre', 1, 'owner_a', {
      path: '/api/pages',
      ...(body !== undefined
        ? { responseBody: body }
        : { responseJson: { pages: [{ id: canary, organization_id: 'org-a' }] } }),
    })
  it('clean twin: the draw-attested slug / UUID baseline read confirms', () => {
    assert.equal(verdict(baselineRead(HEX34, SLUG_DRAW)), 'confirmed')
    assert.equal(verdict(baselineRead(UUID, UUID_DRAW)), 'confirmed')
  })
  it('a role-slot copy of the first send (same exchangeId + seq) is the same exchange, not a rival send', () => {
    const input = baselineRead(HEX34, SLUG_DRAW)
    const create = (input.transcript ?? []).find(t => t.exchangeId === 'victim_create')!
    const copies = { ...input, controlExchanges: [{ ...create }], transcript: [...input.transcript!, { ...create }] }
    assert.equal(verdict(copies), 'confirmed')
  })
  it('a 400 -> 201 owner create retry is no pre-birth sighting (the first send echoes it)', () => {
    assert.equal(verdict(baselineRead(HEX34, SLUG_DRAW, [], [], 400)), 'confirmed')
  })
  it('GET -> POST laundering: an owner listing served the value before the create', () => {
    assert.equal(
      verdict(baselineRead(UUID, UUID_DRAW, [ownerList(UUID)])),
      'formatted_canary_pre_birth',
    )
    assert.equal(
      verdict(baselineRead(HEX34, SLUG_DRAW, [ownerList(HEX34)])),
      'formatted_canary_pre_birth',
    )
  })
  it('an unattested slug baseline (an adopted target id) keeps its baseline semantics', () => {
    assert.equal(verdict(baselineRead(HEX34, undefined, [ownerList(HEX34)])), 'confirmed')
  })
  it('a percent-encoded or upper-case spelling of the value still counts as a sighting', () => {
    const pct = ownerList(HEX34, `{"next":"/api/pages?slug=${encodeURIComponent(HEX34)}"}`)
    const upper = ownerList(HEX34, `{"pages":[{"id":"${HEX34.toUpperCase()}"}]}`)
    for (const pre of [pct, upper])
      assert.equal(verdict(baselineRead(HEX34, SLUG_DRAW, [pre])), 'formatted_canary_pre_birth')
  })
  it('a run-wide priorRunGrants response counts unless the fact log orders it after the first send', () => {
    const sibling = (factLogSeq?: number) =>
      ex('sibling_list', 1, 'owner_a', {
        path: '/api/pages',
        responseJson: { pages: [{ id: HEX34, organization_id: 'org-a' }] },
        ...(factLogSeq !== undefined ? { factLogSeq } : {}),
      })
    const stamp = (input: TenancyCanaryInput, createSeq: number): TenancyCanaryInput => ({
      ...input,
      transcript: (input.transcript ?? []).map(t =>
        t.exchangeId === 'victim_create' ? { ...t, factLogSeq: createSeq } : t,
      ),
    })
    assert.equal(
      verdict(baselineRead(HEX34, SLUG_DRAW, [], [sibling()])),
      'formatted_canary_pre_birth',
    )
    assert.equal(
      verdict(stamp(baselineRead(HEX34, SLUG_DRAW, [], [sibling(40)]), 50)),
      'formatted_canary_pre_birth',
    )
    assert.equal(verdict(stamp(baselineRead(HEX34, SLUG_DRAW, [], [sibling(60)]), 50)), 'confirmed')
  })
  it('no owner send at all: the value was never born in this proof', () => {
    const input = baselineRead(HEX34, SLUG_DRAW)
    const noSend = {
      ...input,
      transcript: (input.transcript ?? []).map(t => ({ ...t, requestBody: { title: 'x' } })),
      victimSetupExchange: { ...input.victimSetupExchange!, path: '/api/pages/latest' },
    }
    assert.equal(verdict(noSend), 'formatted_canary_pre_birth')
  })
})

/**
 * Unmocked pins of the exchange-custody leaves (`support/prove-exchange-custody-leaves.ts`): mint attribution,
 * the kernel mint ledger, persona tenancy and operation identity read host custody only, and every miss fails closed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { AuthenticatedPersona } from '../src/server/core/ports/surface-types.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  attributeCanaryMints,
  derivePersonaTenancy,
  hostMintLedgerOf,
  type ProveCanaryMint,
  proveOperationKeyOf,
} from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { bindOwnerCanary } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'

const seed = (): ProveCanaryMint => ({
  handle: 'h-seed',
  kind: 'victimCanary',
  plaintext: 'kovo_tc_seed',
})
const OWNER_SEND = {
  persona: 'owner',
  authenticated: true,
  tenant: 't-a',
  exchangeId: 'x1',
  seq: 1,
  settled: { kind: 'http', status: 201 },
} as const

const exchange = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x1',
  seq: 1,
  origin: 'https://app.example.test',
  method: 'POST',
  path: '/graphql',
  pathAndQuery: '/graphql',
  query: {},
  rawRequestUrl: 'https://app.example.test/graphql',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '{}',
  responseJson: {},
  actorPersona: 'owner',
  actorTenant: 't-a',
  actorRole: null,
  credentialFingerprint: 'fp-owner',
  usedHandles: [],
  ...over,
})

describe('canary mint custody', () => {
  test('the first accepted named-tenant send owns a seed; a later send never takes it over', () => {
    const mint = seed()
    attributeCanaryMints([mint], ['h-seed'], OWNER_SEND)
    attributeCanaryMints([mint], ['h-seed'], { ...OWNER_SEND, persona: 'attacker', tenant: 't-b' })
    assert.equal(mint.ownerPersona, 'owner')
    assert.equal(mint.ownerTenant, 't-a')
    assert.equal(mint.mintedInExchangeId, 'x1')
  })

  test('a refused, anonymous, tenant-less or probe send owns nothing, and an unowned mint is not in the ledger', () => {
    for (const over of [
      { settled: { kind: 'http', status: 403 } },
      { persona: 'anonymous', authenticated: false, tenant: null },
      { tenant: null },
      { roleTag: 'probe' },
    ] as const) {
      const mint = seed()
      attributeCanaryMints([mint], ['h-seed'], { ...OWNER_SEND, ...over })
      assert.equal(mint.mintedInExchangeId, undefined, JSON.stringify(over))
      assert.deepEqual(hostMintLedgerOf([mint], null), [])
    }
  })

  test('a settled ws conversation owns a seed for good; a redirect only until an accepted send', () => {
    const ws = seed()
    attributeCanaryMints([ws], ['h-seed'], { ...OWNER_SEND, settled: { kind: 'ws_conversation' } })
    assert.deepEqual([ws.mintedInExchangeId, ws.mintSettle], ['x1', undefined])
    const prg = seed()
    const redirect = { ...OWNER_SEND, settled: { kind: 'http', status: 303 } } as const
    attributeCanaryMints([prg], ['h-seed'], redirect)
    assert.deepEqual([prg.mintedInExchangeId, prg.mintSettle], ['x1', 'redirect'])
    attributeCanaryMints([prg], ['h-seed'], { ...OWNER_SEND, exchangeId: 'x2' })
    assert.deepEqual([prg.mintedInExchangeId, prg.mintSettle], ['x2', undefined])
  })

  test('a prg_witness surfaces as a second owner seed and is never the bound owner canary', () => {
    const witness: ProveCanaryMint = { handle: 'h-w', kind: 'prg_witness', plaintext: 'kovo_tc_w' }
    const mints = [witness, seed()]
    const send = {
      ...OWNER_SEND,
      exchangeId: 'x2',
      seq: 2,
      settled: { kind: 'http', status: 302 },
    } as const
    attributeCanaryMints(mints, ['h-seed'], OWNER_SEND)
    attributeCanaryMints(mints, ['h-w'], send)
    assert.deepEqual(
      hostMintLedgerOf(mints, null).map(r => [r.canary, r.purpose, r.mintedInExchangeId]),
      [
        ['kovo_tc_w', 'victim_seed', 'x2'],
        ['kovo_tc_seed', 'victim_seed', 'x1'],
      ],
    )
    const owner = { actorPersona: 'owner', actorTenant: 't-a', credentialFingerprint: 'fp-a' }
    const sends = [
      exchange({ ...owner, status: 201, usedHandles: ['h-w'] }),
      exchange({ ...owner, exchangeId: 'x3', seq: 3, status: 201, usedHandles: ['h-seed'] }),
    ]
    assert.equal(bindOwnerCanary(mints, sends)?.handle, 'h-seed')
    assert.equal(bindOwnerCanary([witness], sends), undefined)
  })

  test('a mint whose secret is the bound baseline id is the baseline only, never also a seed', () => {
    const mint = seed()
    attributeCanaryMints([mint], ['h-seed'], OWNER_SEND)
    assert.deepEqual(
      hostMintLedgerOf([mint], null).map(r => [r.canary, r.purpose]),
      [['kovo_tc_seed', 'victim_seed']],
    )
    const baseline = {
      canary: 'kovo_tc_seed',
      anchor: exchange({}),
      ownerPersona: 'owner' as AuthenticatedPersona,
      ownerTenant: 't-a',
      draw: { kind: 'unattested' },
    } as const
    assert.deepEqual(
      hostMintLedgerOf([mint], baseline).map(r => r.purpose),
      ['victim_baseline_id'],
    )
  })
})

test('persona tenancy reads configured custody and names the persona that attests none', () => {
  const info = (id: string, tenant: string | null, authenticated = true) =>
    [id, { id, tenant, role: null, authenticated, routingHeaders: {} }] as const
  const personas: ReadonlyMap<string, CodingProvePersonaInfo> = new Map([
    info('owner', 't-a'),
    info('mate', 't-a'),
    info('attacker', 't-b'),
    info('drifter', null),
  ])
  const relation = (actor: string) => derivePersonaTenancy(personas, actor, 'owner')
  assert.deepEqual(relation('attacker'), { ok: true, tenancy: 'cross_tenant' })
  assert.deepEqual(relation('mate'), { ok: true, tenancy: 'same_tenant' })
  assert.deepEqual(relation('drifter'), {
    ok: false,
    reason: 'missing_tenant',
    persona: 'drifter',
  })
  assert.deepEqual(relation('ghost'), { ok: false, reason: 'missing_persona', persona: 'ghost' })
})

test('two operations multiplexed on one endpoint never share an operation key', () => {
  const op = (name: string) => {
    const requestJson = { query: `query ${name} { ${name} { id } }`, operationName: name }
    return proveOperationKeyOf(exchange({ requestJson, requestBody: JSON.stringify(requestJson) }))
  }
  assert.notEqual(op('invoice'), op('viewer'))
  assert.equal(op('invoice'), op('invoice'))
})

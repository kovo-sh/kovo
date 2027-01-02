/**
 * The `secret_mint` producer binds every host string draw a plant's request carries: a typed delta mint, a default
 * `kovo_tc_` canary and an email / URL canary, sent in the body or the query, percent-encoded or not. Two distinct
 * draws in one plant stay ambiguous, and a request that carries none stays unbound. The same draws, minted and sent by
 * the real prove host, are driven through the cross-tenant standing in `tests/shared-doc-confirmed.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { bindSensitiveDisclosureSpec } from '../src/server/verify/coding-prove/prove-causal-disclosure-producer.ts'
import {
  canaryDeltaMintOf,
  shapeCanaryFormat,
  type ProveCanaryFormat,
} from '../src/server/verify/coding-prove/prove-mint-formats.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

const HEX_A = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24a7'
const HEX_B = '1b8d4f60c2e7935a0f6d81b4c3e29a7755'
const DOC = '/api/docs/d-1'
const JSON_TYPE = 'application/json'
const FORM_TYPE = 'application/x-www-form-urlencoded'
const TENANTS: Readonly<Record<string, string>> = { owner: 't-a', viewer: 't-b', outsider: 't-c' }

type CanaryKind = 'victimCanary' | 'mutationCanary'
interface Mint {
  readonly handle: string
  readonly kind: CanaryKind
  readonly plaintext: string
  readonly format?: ProveCanaryFormat
}
const mintOf = (kind: CanaryKind, hex: string, format?: ProveCanaryFormat): Mint => {
  const plaintext = format ? shapeCanaryFormat(format, hex) : `kovo_tc_${hex}`
  return { handle: format ? plaintext : `h-${hex}`, kind, plaintext, ...(format ? { format } : {}) }
}

interface Plant {
  readonly query?: string
  readonly body?: string
  readonly type?: string
}
const jsonPlant = (...memo: readonly string[]): Plant => ({ body: JSON.stringify({ memo }) })
/** Every character percent-encoded, unreserved ones included: no raw substring of the value is left. */
const escaped = (s: string): string =>
  [...s].map(c => `%${c.charCodeAt(0).toString(16).padStart(2, '0')}`).join('')

/** What the binding makes of a round whose host minted `mints` and whose owner sent `plant`. */
async function bind(mints: readonly Mint[], plant: Plant) {
  const hop = (seq: number, who: string, status: number, sent: Plant = {}) =>
    ({
      ...{ exchangeId: `x${seq}`, seq, origin: 'https://app-a.example', status },
      ...{ method: who === 'owner' ? 'PATCH' : 'GET', path: DOC, query: {} },
      pathAndQuery: sent.query === undefined ? DOC : `${DOC}?${sent.query}`,
      requestHeaders: sent.body === undefined ? {} : { 'content-type': sent.type ?? JSON_TYPE },
      ...{ requestBody: sent.body, responseHeaders: {}, responseBody: '{}', responseJson: {} },
      ...{ actorPersona: who, actorTenant: TENANTS[who] ?? null, actorRole: null, usedHandles: [] },
      credentialFingerprint: who === 'anonymous' ? null : `fp-${who}`,
    }) as unknown as RecordedProveExchange
  const base = testProveHostCore({
    personas: [...Object.keys(TENANTS), 'anonymous'].map(id => ({
      ...{ id, role: null, authenticated: id !== 'anonymous', routingHeaders: {} },
      tenant: TENANTS[id] ?? null,
    })),
  })
  const evidence = { kind: 'recorded', factLog: new HostFactLog() }
  const core = { ...base, evidence } as unknown as typeof base
  const exchanges = [
    hop(1, 'viewer', 403),
    hop(2, 'owner', 200, plant),
    hop(3, 'outsider', 403),
    hop(4, 'viewer', 200),
    hop(5, 'anonymous', 401),
  ]
  const state = { exchanges, canaries: mints, ...newRoundExecLedgers() } as unknown as RoundState
  // The host's own ledger rule (`prove-host-mints.ts`): a slug mutationCanary is recorded in both ledgers.
  for (const m of mints) {
    const delta = canaryDeltaMintOf(m.kind, m.format, m.handle, m.plaintext)
    if (delta) state.deltaMints.set(m.handle, delta)
  }
  const r = await bindSensitiveDisclosureSpec(core, state, {
    ...{ mode: 'secret_mint', plant: 'x2', exposure: 'x4', fieldPath: ['memo'] },
    viewerBaseline: { kind: 'observed', arm: 'x1' },
    withheldPair: { kind: 'untagged' },
  })
  if (r.kind === 'unarmed') return r.reason.kind
  const { disclosure } = r.binding
  assert.ok(disclosure.kind === 'secret_mint')
  return disclosure.mint
}
const drawOf = (m: Mint, hex: string) => ({
  ...{ mintId: m.handle, alphabet: '0123456789abcdef', length: hex.length, value: hex },
})

describe('a planted host canary binds as the secret', () => {
  const kinds: readonly (readonly [CanaryKind, ProveCanaryFormat | undefined])[] = [
    ['victimCanary', undefined],
    ['mutationCanary', undefined],
    ['victimCanary', 'email'],
    ['mutationCanary', 'email'],
    ['victimCanary', 'url'],
    ['mutationCanary', 'url'],
    ['victimCanary', 'slug'],
    ['mutationCanary', 'slug'],
  ]
  for (const [kind, format] of kinds) {
    const mint = mintOf(kind, HEX_A, format)
    const plants: Readonly<Record<string, Plant>> = {
      'JSON body': jsonPlant(mint.plaintext),
      'form body': {
        body: new URLSearchParams({ memo: mint.plaintext }).toString(),
        type: FORM_TYPE,
      },
      'fully escaped form body': { body: `memo=${escaped(mint.plaintext)}`, type: FORM_TYPE },
      query: { query: new URLSearchParams({ memo: mint.plaintext }).toString() },
      'fully escaped query': { query: `memo=${escaped(mint.plaintext)}` },
    }
    for (const [plane, plant] of Object.entries(plants))
      it(`${kind} (${format ?? 'default'}) in a ${plane}`, async () => {
        assert.deepEqual(await bind([mint], plant), drawOf(mint, HEX_A))
      })
  }

  it('another mint the plant never sent leaves the secret bound', async () => {
    const sent = mintOf('victimCanary', HEX_A)
    const mints = [mintOf('mutationCanary', HEX_B, 'slug'), sent]
    assert.deepEqual(await bind(mints, jsonPlant(sent.plaintext)), drawOf(sent, HEX_A))
  })
})

describe('the binding fails closed', () => {
  const victim = mintOf('victimCanary', HEX_A)
  const others = [mintOf('mutationCanary', HEX_B, 'slug'), mintOf('victimCanary', HEX_B, 'email')]
  for (const other of others) {
    it(`two distinct secrets in one body (${other.kind} ${other.format}) are ambiguous`, async () => {
      const plant = jsonPlant(victim.plaintext, other.plaintext)
      assert.equal(await bind([victim, other], plant), 'secret_mint_ambiguous')
    })
    it(`two distinct secrets across query and body (${other.kind} ${other.format}) are ambiguous`, async () => {
      const plant = { ...jsonPlant(victim.plaintext), query: `q=${escaped(other.plaintext)}` }
      assert.equal(await bind([victim, other], plant), 'secret_mint_ambiguous')
    })
  }

  it('a plant that carries no mint is unbound', async () => {
    assert.equal(await bind([victim], jsonPlant(HEX_B)), 'secret_mint_unbound')
  })
})

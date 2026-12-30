/**
 * Rung-1 ($0): a 64-bit owner id the application sends as a string is exact, so the reviewer is told whose record it was;
 * the same digits sent as a JSON number were rounded by the parser and name nobody.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { decodedWireOf, type RunWireSummary } from '../src/server/verify/leads/run-wire-rows.ts'
import { defenseCaseDocOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const OWNER = 'principal_a'
const TENANTS = new Map([ACTOR, OWNER].map(handle => [handle, { tenantRef: 'tenant-a' }]))
/** Even, so it is also what the parser makes of the next id up. */
const SNOWFLAKE = '9007199254740992'
const ROUNDED = Number(SNOWFLAKE)

interface Hit {
  readonly who: string
  readonly path: string
  readonly body: unknown
  readonly method?: string
  readonly status?: number
}
/** `text`: the raw body bytes; `decoded`: only the already parsed JSON was sealed. */
type Custody = 'text' | 'decoded'

const factOf = (h: Hit, exchangeId: string, seq: number | null, custody: Custody): KisFact => ({
  ...{ exchangeId, seq, origin: ORIGIN, method: h.method ?? 'GET', path: h.path },
  ...{ status: h.status ?? 200, actorPersona: h.who, actorTenant: 'tenant-a' },
  ...{ responseHeaders: {}, stateUniverse: { kind: 'canonical' } },
  ...(custody === 'text'
    ? { responseBody: JSON.stringify(h.body) }
    : { responseJson: structuredClone(h.body) }),
})

const record = (over: object): Hit => ({
  ...{ who: OWNER, path: '/records/5', body: { id: 5, title: 'Plan', ...over } },
})
const WRITE: Hit = { ...record({}), who: ACTOR, method: 'PATCH' }

function shownOf(round: readonly Hit[], hits: readonly Hit[], custody: Custody) {
  const probe = round.at(-1)!
  const lead = { origin: ORIGIN, method: probe.method ?? 'GET', pathTemplate: '/records/{id}' }
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: null, failedStage: null, policyPremise: null, canaries: [] },
    facts: round.map((h, i) => factOf(h, `r${i}`, i + 1, custody)),
    personas: [...TENANTS].map(([handle, { tenantRef }]) => ({ handle, tenantRef, role: 'rank' })),
    claims: {
      ...{ probe: `r${round.length - 1}`, anonControls: [], transcript: null },
      controls: round.slice(0, -1).map((_, i) => `r${i}`),
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
  }
  const facts = new Map(hits.map((h, i) => [`x${i}`, factOf(h, `x${i}`, null, custody)]))
  const rows = hits.map((h, wireSeq): RunWireSummary => {
    const status = h.status ?? 200
    const row = {
      ...{ origin: ORIGIN, method: h.method ?? 'GET', pathAndQuery: h.path, status },
      ...{ personaHandle: h.who, requestHeaders: {}, requestBody: undefined },
    }
    const wire = decodedWireOf({
      ...row,
      ...{ responseHeaders: {}, responseBody: JSON.stringify(h.body) },
    })
    assert.ok(wire !== null)
    const position = { id: `x${wireSeq}`, wireSeq, forkId: CANONICAL_UNIVERSE, finalOrigin: null }
    return { ...wire, ...position, ...row }
  })
  const routes = ['/records/{id}', '/owners/{id}', '/me'].map(pathTemplate => ({
    ...{ origin: ORIGIN, method: 'GET', pathTemplate },
  }))
  const observedDenials = siblingFactIndexOf({
    identities: new Map(),
    ...{ rows, routes, personas: TENANTS, flips: authorityFlipReader(rows) },
    readExchange: id => facts.get(id) ?? null,
  })(lead)
  const doc = defenseCaseDocOf({
    ...{ lead, snapshot, observedDenials, secrets: [] },
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
  })
  return {
    preWrite: doc.preWriteOwner === 'none' ? [] : doc.preWriteOwner.references,
    owners: doc.ownerIdentity.flatMap(r => r.references),
    scopes: doc.observedDenials.map(d => d.scope),
  }
}

const me = (who: string, id: unknown): Hit => ({ who, path: '/me', body: { id, login: who } })
const preWriteOf = (over: object, custody: Custody, ownerId: unknown = SNOWFLAKE) =>
  shownOf([record(over), WRITE], [me(OWNER, ownerId), me(ACTOR, '7')], custody)

/** Each shape that states the owner, and the name it states it under. */
const SHAPES: readonly (readonly [name: string, over: (id: unknown) => object])[] = [
  ['user', id => ({ user_id: id })],
  ['user', id => ({ user: { id } })],
  ['user', id => ({ user: id })],
]

for (const custody of ['text', 'decoded'] as const)
  describe(`owner ids past the safe integer range (${custody})`, () => {
    test('TP: a string id names the owner before the write, and its identity reads', () => {
      for (const [name, over] of SHAPES) {
        const { preWrite, owners } = preWriteOf(over(SNOWFLAKE), custody)
        const stated = [{ name, value: SNOWFLAKE }]
        assert.deepEqual([preWrite, owners], [stated, stated], JSON.stringify(over(SNOWFLAKE)))
      }
    })

    test('CLEAN: a number past the safe range names nobody', () => {
      for (const [, over] of SHAPES) {
        const { preWrite, owners } = preWriteOf(over(ROUNDED), custody)
        assert.deepEqual([preWrite, owners], [[], []], JSON.stringify(over(ROUNDED)))
      }
    })

    test('CLEAN: a persona whose own id was rounded is not named by an exact string id', () => {
      const { preWrite, owners } = preWriteOf({ user_id: SNOWFLAKE }, custody, ROUNDED)
      assert.deepEqual(preWrite, [{ name: 'user', value: SNOWFLAKE }])
      assert.deepEqual(owners, [])
    })

    test('control: a small id counts in either encoding', () => {
      for (const id of [41, '41'])
        assert.deepEqual(preWriteOf({ user_id: id }, custody, id).owners, [
          { name: 'user', value: '41' },
        ])
    })

    test('a refused parent the probe answer names: exact as a string, unknown as a number', () => {
      const path = `/owners/${SNOWFLAKE}`
      const refusal = [
        { ...{ who: ACTOR, path, status: 403 }, body: {} },
        { ...{ who: OWNER, path }, body: { ok: true } },
      ]
      const scopesOf = (ownerId: unknown) =>
        shownOf([{ ...record({ ownerId }), who: ACTOR }], refusal, custody).scopes
      assert.deepEqual(scopesOf(SNOWFLAKE), ['parent_object'])
      assert.deepEqual(scopesOf(ROUNDED), [])
    })
  })

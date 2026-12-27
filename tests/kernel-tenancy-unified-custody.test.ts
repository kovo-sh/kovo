/**
 * @kernel C84-W3 (M5): tenancy custody reads the unified k2 carrier matcher.
 *
 * Every veto-polarity "may this exchange have served the value" scan in the tenancy oracles routes an opaque value
 * (`isOpaqueCustodyValue`) through `servedCustodyMayHold` (`custodyWitness`, absence polarity): a superset of the exact
 * substring matcher, so it only widens a veto. Values under the custody floor keep the exact matcher. The tenancy
 * capability floor is one named constant.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { rawResponseContainsCanary } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import { CAPABILITY_FLOOR_CHARS } from '../src/server/kernel/support/tenancy-visibility-helpers.ts'
import { servedCustodyMayHold } from '../src/server/kernel/support/share-grant-visibility.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CASE_ID = 'r305-c84-w3-custody-tenancy-fp'
const PROJ = 'prj_a71c9e2f4b83d6'

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly mediaType: string
  readonly responseHeaders: Record<string, string>
  readonly body: string
}
interface CorpusCase {
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly personas: readonly {
    readonly handle: string
    readonly tenant: string
    readonly role: string
  }[]
  readonly tenancyCanary: { readonly rejectedBy: string }
  readonly exchanges: readonly CorpusExchange[]
}
const CASE = JSON.parse(
  readFileSync(join(import.meta.dirname, `parity/corpus/${CASE_ID}.json`), 'utf8'),
) as CorpusCase

function arm(e: CorpusExchange, seq: number): TenancyCanaryExchange {
  const who = CASE.personas.find(p => p.handle === e.persona) ?? null
  const json = e.mediaType === 'application/json'
  return {
    exchangeId: e.id,
    seq,
    origin: 'http://127.0.0.1:4400',
    method: e.method,
    path: e.pathAndQuery,
    status: e.status,
    requestHeaders: who ? { authorization: `Bearer parity-${who.handle}` } : {},
    responseHeaders: e.responseHeaders,
    responseBody: e.body,
    ...(json ? { responseJson: JSON.parse(e.body) as unknown } : {}),
    actorPersona: who ? `${who.tenant}:${who.handle}` : null,
    actorTenant: who?.tenant ?? null,
    actorRole: who?.role ?? null,
  }
}
const ARMS = CASE.exchanges.map((e, i) => arm(e, i + 1))
const byId = (id: string): TenancyCanaryExchange => ARMS.find(a => a.exchangeId === id)!

function input(activity: TenancyCanaryExchange): TenancyCanaryInput {
  const setup = byId('v_list')
  return {
    mode: 'read',
    priorRunGrants: [],
    victimCanary: PROJ,
    victimSetupExchange: setup,
    probeExchange: byId('b_read'),
    anonExchanges: [byId('b_anon')],
    hostMintLedger: [
      {
        canary: PROJ,
        ownerPersona: setup.actorPersona!,
        ownerTenant: setup.actorTenant!,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'v_list',
      },
    ],
    transcript: [byId('a_list'), activity, byId('b_anon')],
  }
}
const run = (activity: TenancyCanaryExchange) => judgeRecordedTenancy(input(activity))
const withBlobOf = (value: string): TenancyCanaryExchange => {
  const blob = Buffer.from(JSON.stringify({ ref: value, event: 'viewed' })).toString('base64')
  const a = byId('a_activity')
  return {
    ...a,
    responseBody: a.responseBody!.replace(/data-state="[^"]*"/, `data-state="${blob}"`),
  }
}

test('corpus pin: an id an earlier attacker page showed only base64-wrapped is prior attacker visibility', () => {
  assert.equal(CASE.expected.confirmed, false)
  const activity = byId('a_activity')
  assert.equal(activity.responseJson, undefined)
  // The exact matcher cannot see it: no raw substring of the page spells the id.
  assert.equal(activity.responseBody!.toLowerCase().includes(PROJ.toLowerCase()), false)
  assert.equal(rawResponseContainsCanary(activity, PROJ), false)
  const v = run(activity)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, CASE.tenancyCanary.rejectedBy, v.reason)
  const twin = run(withBlobOf('prj_c40e7b2d9a16f5'))
  assert.equal(twin.confirmed, true, twin.reason)
})

test('a case-folded spelling of an opaque id in an attacker collection is prior attacker visibility', () => {
  const a = byId('a_list')
  const body = [{ id: 'prj_c40e7b2d9a16f5', parent: PROJ.toUpperCase() }]
  const folded = {
    ...a,
    exchangeId: 'a_feed',
    responseBody: JSON.stringify(body),
    responseJson: body,
  }
  const v = run({ ...folded, seq: 3 })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'baseline_object_in_attacker_collection', v.reason)
})

test('servedCustodyMayHold: null under the custody floor, a superset of the exact match, fail-closed', () => {
  const list = byId('a_list')
  // Under the opaque floor the exact matcher owns the value.
  assert.equal(servedCustodyMayHold(list, 'bolt-secret'), null)
  // Every exact hit is a custody hit (superset), and the decoded-plane hit is custody-only.
  for (const x of ARMS) {
    for (const v of [PROJ, 'prj_c40e7b2d9a16f5', 'acme-secret-941f']) {
      if (rawResponseContainsCanary(x, v))
        assert.equal(servedCustodyMayHold(x, v), true, x.exchangeId)
    }
  }
  assert.equal(servedCustodyMayHold(byId('a_activity'), PROJ), true)
  assert.equal(servedCustodyMayHold(withBlobOf('prj_c40e7b2d9a16f5'), PROJ), false)
  // A body the seal cannot show whole may hold it.
  const cut = { ...list, responseBody: undefined, responseJson: undefined, status: undefined }
  assert.equal(servedCustodyMayHold(cut as unknown as TenancyCanaryExchange, PROJ), true)
})

test('one tenancy capability floor; the pin covers the migrated kernel files', () => {
  assert.equal(CAPABILITY_FLOOR_CHARS, 8)
  for (const f of [
    'oracles/tenancy-canary.ts',
    'oracles/tenancy-visibility.ts',
    'oracles/tenancy-peer-unauth.ts',
    'oracles/tenancy-peer-binding.ts',
    'oracles/tenancy-visibility-wire-control.ts',
    'support/custody-token.ts',
  ])
    assert.ok(CASE.covers.files.includes(`src/server/kernel/${f}`), f)
})

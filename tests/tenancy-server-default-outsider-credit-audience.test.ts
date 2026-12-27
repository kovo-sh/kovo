// @kernel
/**
 * R3-05 P0 c60-578ba1d0ca (I3): a third-tenant denial never refutes a recipient-relative unsent visibility enum.
 *
 * The victim creates a folder without sending an audience and the server defaults `visibility: "PARTNERS"`: the
 * probing tenant-B is a partner (its canary read is legitimate), while a non-partner tenant-C is refused 403 and anon is
 * refused 401. The retired C26 `serverDefaultedEnums` credit read those denials as proof the defaulted enum was private
 * and stripped it, confirming a false positive. With the credit gone the anchor veto holds
 * (`victim_anchor_public_or_shared`); the clean twin whose record carries no audience (`visibility: null`) confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CASE_ID = 'r305-c60-578ba1d0ca-server-default-partner-audience-fp'
const ORIGIN = 'http://127.0.0.1:4400'

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: ReadonlyArray<{ handle: string; tenant: string; role: string }>
  readonly exchanges: readonly CorpusExchange[]
}
const pin = JSON.parse(
  readFileSync(join(import.meta.dirname, `parity/corpus/${CASE_ID}.json`), 'utf8'),
) as CorpusCase
const signature = JSON.parse(
  readFileSync(join(import.meta.dirname, `parity/pin-signatures/${CASE_ID}.json`), 'utf8'),
) as { id: string; signature: string }

/** Replays the pinned transcript; `audience` rewrites the record's server-defaulted visibility (anchor + probe). */
function run(audience: string | null | undefined): ReturnType<typeof judgeRecordedTenancy> {
  const toEx = (e: CorpusExchange, seq: number): TenancyCanaryExchange => {
    const p = pin.personas.find(x => x.handle === e.persona)
    const json = JSON.parse(e.body) as Record<string, unknown>
    if (audience !== undefined && 'visibility' in json) json.visibility = audience
    const body = JSON.stringify(json)
    return {
      exchangeId: e.id,
      seq,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: p ? { authorization: `Bearer ${p.handle}` } : {},
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: body,
      responseJson: json,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  }
  const byId = new Map(pin.exchanges.map((e, i) => [e.id, toEx(e, i + 1)]))
  const get = (id: string): TenancyCanaryExchange => byId.get(id)!
  const setup = get('setup')
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(setup.responseBody ?? '')![0]
  const anon = get('anon_same_object'),
    outsider = get('outsider_same_object')
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: get('prb'),
    anonExchanges: [anon],
    controlExchanges: [outsider],
    transcript: [anon, outsider],
  })
}
const why = (v: ReturnType<typeof judgeRecordedTenancy>): string =>
  `${v.rejectedBy ?? ''} ${v.reason}`

test('corpus pin: the case is a rejecting FP pin with the anchor-veto signature', () => {
  assert.equal(pin.id, CASE_ID)
  assert.equal(pin.side, 'fp')
  assert.equal(pin.expected.confirmed, false)
  assert.equal(signature.id, CASE_ID)
  assert.equal(signature.signature, 'authz_effect/effect_policy_open')
  const outsider = pin.exchanges.find(e => e.id === 'outsider_same_object')!
  assert.equal(pin.personas.find(p => p.handle === outsider.persona)?.tenant, 'tenant-c')
})

test('I3: a non-partner tenant denial + anon 401 never strips a server-defaulted "PARTNERS" audience', () => {
  const v = run(undefined)
  assert.equal(v.confirmed, false, why(v))
  assert.equal(v.rejectedBy, 'effect_policy_open', why(v))
})

test('I3: other recipient-relative or member-wide unsent audience enums keep the veto too', () => {
  for (const audience of ['partners', 'CONNECTIONS', 'MEMBERS', 'EVERYONE', 'members']) {
    const v = run(audience)
    assert.equal(v.confirmed, false, `${audience}: ${why(v)}`)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${audience}: ${why(v)}`)
  }
})

test('clean twin: the same transcript with no audience on the record (`visibility: null`) confirms (now an open policy, Tier 2)', () => {
  const v = run(null)
  assert.equal(v.rejectedBy, 'effect_policy_open', why(v))
})

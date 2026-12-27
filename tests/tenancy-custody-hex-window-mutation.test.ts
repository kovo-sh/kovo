/**
 * @kernel C84-W3 (M5) independent review: a hex-wrapped victim id in an in-window mutation response voids the
 * baseline window (`intervening_victim_mutation`, migrated onto the unified k2 carrier matcher).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { rawResponseContainsCanary } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CASE_ID = 'r305-c84-w3-review-hex-window-mutation-fp'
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
    responseJson: JSON.parse(e.body) as unknown,
    actorPersona: who ? `${who.tenant}:${who.handle}` : null,
    actorTenant: who?.tenant ?? null,
    actorRole: who?.role ?? null,
  }
}
const ARMS = CASE.exchanges.map((e, i) => arm(e, i + 1))
const byId = (id: string): TenancyCanaryExchange => ARMS.find(a => a.exchangeId === id)!

const run = (mutation: TenancyCanaryExchange) => {
  const setup = byId('v_list')
  return judgeRecordedTenancy({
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
    transcript: [byId('a_list'), mutation, byId('b_anon')],
  })
}
const cursorOf = (value: string): TenancyCanaryExchange => {
  const json = {
    status: 'queued',
    cursor: Buffer.from(JSON.stringify({ ref: value, op: 'export' })).toString('hex'),
  }
  return { ...byId('v_export'), responseBody: JSON.stringify(json), responseJson: json }
}

test('corpus pin: a hex-wrapped victim id in an in-window mutation response voids the baseline window (now an open policy, Tier 2)', () => {
  assert.equal(CASE.expected.confirmed, false)
  const mutation = byId('v_export')
  // The exact matcher cannot see it: no raw substring of the response spells the id.
  assert.equal(mutation.responseBody!.toLowerCase().includes(PROJ.toLowerCase()), false)
  assert.equal(rawResponseContainsCanary(mutation, PROJ), false)
  const v = run(mutation)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  const twin = run(cursorOf('prj_c40e7b2d9a16f5'))
  assert.equal(twin.rejectedBy, 'effect_policy_open', twin.reason)
})

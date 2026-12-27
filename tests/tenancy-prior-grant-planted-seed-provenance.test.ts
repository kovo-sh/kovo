/**
 * c60-e6da52db78: `causalGrantProvenanceVeto`'s `hostMinted` set is an allow-list of in-run mint purposes. A pre-run
 * planted persona seed marker (`grant_seed`) already volunteered to the prober in `priorRunGrants` is a pre-run link,
 * never a host-minted canary, even when a grant-seed binding also ledgers the same plaintext as `victim_seed`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const MARKER = 'kovo_tc_9f3c1a7e5b2d8046c4e1a9f7b3d5c2e8'
const CANARY = 'kovo_tc_4b8e2d6a1c9f7350e3b5d8a2c6f1e9d4'
const DOC = 'doc_Rk7Vn2Qx9Lt4'

const tx = (
  id: string,
  seq: number,
  path: string,
  persona: 'a' | 'b' | null,
  status: number,
  body: unknown,
): TenancyCanaryExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path,
  requestHeaders: persona ? { authorization: `Bearer planted-seed-${persona}` } : {},
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
  actorPersona: persona ? `persona_${persona}` : null,
  actorTenant: persona ? `tenant-${persona}` : null,
  actorRole: persona ? 'member' : null,
})

type Purpose = 'victim_seed' | 'attacker_mutation' | 'grant_seed'
/** A prior-run prober hop already returned `linked`; the owner anchor carries it; the probe discloses `victim`. */
function verdict(victim: string, linked: string, ledger: readonly (readonly [string, Purpose])[]) {
  const shared = tx('shared', 1, '/api/shared-with-me', 'b', 200, [{ note: linked }])
  const victimRead = tx('victim_read', 2, `/api/docs/${DOC}`, 'a', 200, {
    id: DOC,
    note: victim,
    tag: linked,
  })
  const attackerList = tx('attacker_list', 3, '/api/docs', 'b', 200, [])
  const probe = tx('prb', 4, `/api/docs/${DOC}`, 'b', 200, { id: DOC, note: victim })
  const anon = tx('anon', 5, `/api/docs/${DOC}`, null, 401, { error: 'authentication_required' })
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: victim,
    hostMintLedger: ledger.map(([canary, purpose]) => ({
      canary,
      ownerPersona: 'persona_a',
      ownerTenant: 'tenant-a',
      purpose,
      mintedInExchangeId: 'victim_read',
    })),
    victimSetupExchange: victimRead,
    attackerBaselineExchange: attackerList,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [victimRead, attackerList, probe, anon],
    priorRunGrants: [shared],
  })
}
const assertProvenanceVeto = (v: ReturnType<typeof verdict>): void => {
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant')
  assert.match(v.reason, /causal grant provenance unattested_cross_tenant_link shared#1/)
}

test('in-run victim_seed canary volunteered pre-probe stays host-minted (control: confirms)', () => {
  assert.equal(verdict(MARKER, MARKER, [[MARKER, 'victim_seed']]).confirmed, true)
})

test('grant-seed-bound victim_seed sharing a planted grant_seed plaintext is a pre-run link, not host-minted', () => {
  assertProvenanceVeto(
    verdict(MARKER, MARKER, [
      [MARKER, 'victim_seed'],
      [MARKER, 'grant_seed'],
    ]),
  )
})

test('a planted grant_seed marker linking owner and prober pre-run vetoes an in-run canary read', () => {
  assertProvenanceVeto(
    verdict(CANARY, MARKER, [
      [CANARY, 'victim_seed'],
      [MARKER, 'grant_seed'],
    ]),
  )
  // Control: the same link minted in-run is host-issued and never a pre-run link.
  assert.equal(
    verdict(CANARY, MARKER, [
      [CANARY, 'victim_seed'],
      [MARKER, 'attacker_mutation'],
    ]).confirmed,
    true,
  )
})

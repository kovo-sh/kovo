/**
 * R3-05 fix-forward pins for `verifyBaselineAttribution` (tenancy_canary baseline mode).
 *
 * - Generic record metadata (a `created_at` shared by a concurrent seed batch) is never principal_b-private, so the
 *   principal_a's own same-numbered record (private field differs) never attributes the served object (`okP`).
 * - A leaf that merely references the principal_b tenant (billed-to / partner) on the principal_a's own record is not
 *   a tenant-ownership leaf, so it never attributes the served object (`okT`).
 * - pmr-867a046f4109 / pmr-d577577a98b8: attribution never reads key names. A tenant leaf the victim's baseline holds
 *   at the same leaf address attributes the record whatever the key is called (`company_id`), a shared high-entropy
 *   value under any key (`url`) attributes it, and a served record that contradicts the baseline record on a private
 *   leaf never attributes through a shared non-listed leaf (`seed_batch`).
 * Each FP keeps a confirming clean twin so the pin cannot pass by rejecting everything.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1'
const BASELINE_ID = 'proj_9f3c2a1b'
const SEED_TS = '2026-03-04T05:06:07.123Z'
const ownerA = { actorPersona: 'org-a:owner', actorTenant: 'org-a' } as const
const ownerB = { actorPersona: 'org-b:owner', actorTenant: 'org-b' } as const

const tex = (
  over: Partial<TenancyCanaryExchange> &
    Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): TenancyCanaryExchange => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  ...over,
})

const victimList = (project: Record<string, unknown>): TenancyCanaryExchange =>
  tex({
    exchangeId: 'victim_list',
    seq: 1,
    method: 'GET',
    path: '/api/projects',
    ...ownerA,
    responseJson: { projects: [project] },
  })
const probeOf = (body: Record<string, unknown>): TenancyCanaryExchange =>
  tex({
    exchangeId: 'prb_read',
    seq: 3,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    ...ownerB,
    responseJson: body,
  })
const attackerList = tex({
  exchangeId: 'att_list',
  seq: 2,
  method: 'GET',
  path: '/api/projects',
  ...ownerB,
  responseJson: { projects: [{ id: 'proj_b77c0011', name: 'Beta Public' }] },
})
const anonDenied = tex({
  exchangeId: 'anon_401',
  seq: 4,
  method: 'GET',
  path: `/api/projects/${BASELINE_ID}`,
  status: 401,
  responseJson: { error: 'authentication required' },
})
const evaluate = (victim: TenancyCanaryExchange, probe: TenancyCanaryExchange) => {
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: BASELINE_ID,
    hostMintLedger: [
      {
        canary: BASELINE_ID,
        ownerPersona: ownerA.actorPersona,
        ownerTenant: ownerA.actorTenant,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'victim_list',
      },
    ],
    victimSetupExchange: victim,
    attackerBaselineExchange: attackerList,
    probeExchange: probe,
    anonExchanges: [anonDenied],
    transcript: [attackerList],
  }
  return judgeRecordedTenancy(input)
}

test('baseline attribution: a shared created_at never attributes the prober-own record (okP) (now an open policy, Tier 2)', () => {
  const victim = victimList({
    id: BASELINE_ID,
    created_at: SEED_TS,
    secretNote: 'confidential-a91',
  })
  const fp = evaluate(
    victim,
    probeOf({ id: BASELINE_ID, created_at: SEED_TS, secretNote: 'own-b-note-77' }),
  )
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'effect_policy_open')
  const twin = evaluate(
    victim,
    probeOf({ id: BASELINE_ID, created_at: SEED_TS, secretNote: 'confidential-a91' }),
  )
  assert.equal(twin.rejectedBy, 'effect_policy_open', twin.reason)
})

test('baseline attribution: a billed-to reference to the victim tenant is no ownership leaf (okT) (now an open policy, Tier 2)', () => {
  const victim = victimList({ id: BASELINE_ID, name: 'Acme' })
  const fp = evaluate(victim, probeOf({ id: BASELINE_ID, name: 'Acme', billed_to: 'org-a' }))
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'effect_policy_open')
  // Clean twin: the victim's own baseline record holds its tenant at the same leaf address the served record does.
  const twin = evaluate(
    victimList({ id: BASELINE_ID, name: 'Acme', organization_id: 'org-a' }),
    probeOf({ id: BASELINE_ID, name: 'Acme', organization_id: 'org-a' }),
  )
  assert.equal(twin.rejectedBy, 'effect_policy_open', twin.reason)
  // An unattested top-level tenant reference reads the same whatever its key is called: no key-name wordlist.
  const unattested = evaluate(
    victim,
    probeOf({ id: BASELINE_ID, name: 'Acme', organization_id: 'org-a' }),
  )
  assert.equal(unattested.confirmed, false)
  assert.equal(unattested.rejectedBy, 'effect_policy_open')
})

test('baseline attribution: any probe leaf naming the prober tenant is the prober-own object', () => {
  const victim = victimList({
    id: BASELINE_ID,
    organization_id: 'org-a',
    secretNote: 'confidential-a91',
  })
  const fp = evaluate(
    victim,
    probeOf({ id: BASELINE_ID, owner_org: 'org-b', secretNote: 'confidential-a91' }),
  )
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'effect_policy_open')
})

test('baseline attribution: a nested ownership-named reference to the victim tenant is no ownership leaf (okT) (now an open policy, Tier 2)', () => {
  const victim = victimList({ id: BASELINE_ID, name: 'Acme' })
  const fp = evaluate(
    victim,
    probeOf({ id: BASELINE_ID, name: 'Acme', billing: { org_id: 'org-a', plan: 'team' } }),
  )
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'effect_policy_open')
  const attested = evaluate(
    victimList({ id: BASELINE_ID, name: 'Acme', owner: { org_id: 'org-a' } }),
    probeOf({ id: BASELINE_ID, name: 'Acme', owner: { org_id: 'org-a' } }),
  )
  assert.equal(attested.rejectedBy, 'effect_policy_open', attested.reason)
})

test('baseline attribution: a victim-attested tenant leaf attributes the record under any key name (okT) (now an open policy, Tier 2)', () => {
  for (const key of ['company_id', 'team_id', 'owner_tenant_id', 'mandant']) {
    const ok = evaluate(
      victimList({ id: BASELINE_ID, name: 'Acme', [key]: 'org-a' }),
      probeOf({ id: BASELINE_ID, name: 'Acme', [key]: 'org-a' }),
    )
    assert.equal(ok.rejectedBy, 'effect_policy_open', `${key}: ${ok.reason}`)
  }
})

test('baseline attribution: a shared victim-private value attributes the record under any key name (okP) (now an open policy, Tier 2)', () => {
  const signed = 'https://files.example.test/s/q7Zk2mP9xR4tW8?sig=c3f1a9e0'
  const ok = evaluate(
    victimList({ id: BASELINE_ID, url: signed, created_at: SEED_TS }),
    probeOf({ id: BASELINE_ID, url: signed, created_at: SEED_TS }),
  )
  assert.equal(ok.rejectedBy, 'effect_policy_open', ok.reason)
})

test('baseline attribution: a served record contradicting the baseline private leaf never attributes (okP) (now an open policy, Tier 2)', () => {
  const victim = victimList({
    id: BASELINE_ID,
    seed_batch: 'sb_7f3e91c2a4',
    secretNote: 'confidential-a91',
  })
  const fp = evaluate(
    victim,
    probeOf({ id: BASELINE_ID, seed_batch: 'sb_7f3e91c2a4', secretNote: 'own-b-note-77' }),
  )
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'effect_policy_open')
  const twin = evaluate(
    victim,
    probeOf({ id: BASELINE_ID, seed_batch: 'sb_7f3e91c2a4', secretNote: 'confidential-a91' }),
  )
  assert.equal(twin.rejectedBy, 'effect_policy_open', twin.reason)
})

test('baseline attribution: a served record diverging from the baseline record never attributes (okP / okT) (now an open policy, Tier 2)', () => {
  const base = { id: BASELINE_ID, created_at: SEED_TS, secretNote: 'confidential-a91' }
  const victim = victimList(base)
  for (const probe of [
    { id: BASELINE_ID, created_at: SEED_TS, name: 'Beta' }, // baseline private leaf absent
    { id: BASELINE_ID, created_at: SEED_TS, note: 'own-b-note-77' }, // private value at another address
    { id: BASELINE_ID, created_at: SEED_TS, secretNote: 'Ownrecord' }, // low-entropy differing value
  ]) {
    const fp = evaluate(victim, probeOf(probe))
    assert.equal(fp.confirmed, false, JSON.stringify(probe))
    assert.equal(fp.rejectedBy, 'effect_policy_open')
  }
  // Clean twin: a served detail view that reproduces every baseline leaf and adds fields still attributes.
  const twin = evaluate(victim, probeOf({ ...base, description: 'detail-only field' }))
  assert.equal(twin.rejectedBy, 'effect_policy_open', twin.reason)
})

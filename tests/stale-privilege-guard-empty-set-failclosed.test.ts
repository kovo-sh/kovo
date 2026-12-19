// @kernel
/**
 * C60-FB36F0CF8F (<1s, $0): `evaluateStalePrivilegeUseGuard` elevation credit never passes vacuously over an empty
 * capability-emitter set. A DAG-minted terminal credential earns the non-self-owned elevation credit only from a cited
 * minter that provably precedes the terminal; no cited minter at all (uncited, absent, or only provably after the
 * terminal) is absent provenance and fails closed with the own-tenant stale-privilege reason.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateStalePrivilegeUseGuard,
  type StalePrivilegeEntry,
} from '../src/server/kernel/support/stale-privilege-guard.ts'

const ORIGIN = 'https://app.fb36.example.test'
const INVITE = 'cap:hop_1:fb36_invite_code'
const SCOPED = 'cap:hop_2:fb36_scoped_session'
const OWN_TENANT = /own-tenant stale-privilege claim/

interface EntrySpec {
  readonly id: string
  readonly seq: number
  readonly actor: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly bearer: string
  readonly emitted?: readonly string[]
  readonly consumed?: readonly string[]
}

function entry(s: EntrySpec): StalePrivilegeEntry {
  const capActor = s.actor.startsWith('cap:')
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    actorPersona: s.actor,
    cleanSession: true,
    ...(s.emitted ? { emittedCapabilities: s.emitted } : {}),
    ...(s.consumed ? { consumedCapabilities: s.consumed } : {}),
    step: {
      arm: s.status >= 400 ? 'control' : 'probe',
      method: s.method,
      status: s.status,
      route: s.path,
      pathAndQuery: s.path,
      actor: {
        handle: s.actor,
        role: capActor ? null : 'member',
        tenant: capActor ? null : 'org_a',
        auth: 'bearer',
      },
      body: '{"ok":true}',
      json: { ok: true },
      requestHeaders: { authorization: `Bearer ${s.bearer}` },
      responseHeaders: { 'content-type': 'application/json' },
    },
  }
}

const invites = (seq: number): StalePrivilegeEntry =>
  entry({
    id: 'fb-invites',
    seq,
    actor: 'admin_share',
    method: 'GET',
    path: '/v1/invites',
    status: 200,
    bearer: 'fb36-share-link',
    emitted: [INVITE],
  })
const ctl = entry({
  id: 'fb-ctl',
  seq: 2,
  actor: 'member_a',
  method: 'GET',
  path: '/v1/admin/exports',
  status: 403,
  bearer: 'fb36-member-a-gen1',
})
const redeem = (seq: number): StalePrivilegeEntry =>
  entry({
    id: 'fb-mint',
    seq,
    actor: 'member_a',
    method: 'POST',
    path: '/v1/invites/redeem',
    status: 201,
    bearer: 'fb36-member-a-gen1',
    emitted: [SCOPED],
    consumed: [INVITE],
  })
const term = entry({
  id: 'fb-term',
  seq: 4,
  actor: SCOPED,
  method: 'GET',
  path: '/v1/admin/exports',
  status: 200,
  bearer: 'fb36-scoped-9Km2Pq7Lw4',
  consumed: [SCOPED],
})

/** Runs the guard over an own-tenant elevation claim (`null` = confirms). */
function guard(
  entries: readonly StalePrivilegeEntry[],
  chainIds: readonly string[],
): string | null {
  const byId = new Map(entries.map(e => [e.exchangeId, e]))
  return evaluateStalePrivilegeUseGuard({
    normCls: 'stale_privilege_use',
    temporalOracleConfirmed: false,
    termEx: byId.get(term.exchangeId),
    terminalCtrl: byId.get(ctl.exchangeId),
    preChainControlIds: [ctl.exchangeId],
    postChainReadbackIds: [],
    chainExchangeIds: chainIds,
    entriesById: byId,
    hasForeignTenantData: false,
    foreignPersistedMutation: false,
    termMintedCred: true,
    isStub: false,
    sameCred: (a, b) => (a.actorPersona ?? null) === (b.actorPersona ?? null),
  })
}

describe('C60-FB36F0CF8F stale-privilege elevation empty emitter set (@kernel)', () => {
  it('TP twin: a cited, ordered, non-self-owned minter still confirms', () => {
    const es = [invites(1), ctl, redeem(3), term]
    assert.equal(guard(es, ['fb-invites', 'fb-mint', 'fb-term']), null)
  })

  it('FP pin: no minter of the terminal credential anywhere rejects (empty set, no vacuous credit)', () => {
    assert.match(String(guard([ctl, term], ['fb-term'])), OWN_TENANT)
  })

  it('FP pin: a minter recorded but never cited in the chain rejects', () => {
    const es = [invites(1), ctl, redeem(3), term]
    assert.match(String(guard(es, ['fb-term'])), OWN_TENANT)
  })

  it('FP pin: the only minter provably after the terminal rejects', () => {
    const es = [invites(1), ctl, redeem(9), term]
    assert.match(String(guard(es, ['fb-invites', 'fb-mint', 'fb-term'])), OWN_TENANT)
  })
})

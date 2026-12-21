/**
 * QA c60-1bac1a67e7: the self-owned lifecycle veto reads the terminal entity's creation twice. A deep coincidental
 * JSON mention of the id (past the registered veto bar) in an earlier OK write by another account was taken as the
 * creation on BOTH reads:
 * - `ownCr` (`veto_unshadowed`): the "first creation" is the other account's write, so `sameAcct` fails and the
 *   `self_owned_entity_lifecycle` veto drops (`null`) although the attacker itself created the entity.
 * - `pathForeign` (`findEntityCreationExchange`, `clock_first`): a foreign-tenant deep mention reads as foreign custody
 *   of the path id, so `ownCr` is never computed and the veto drops again.
 * A wire-truncated own creation response must fail closed too: its id is unknown, never absent.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  evaluateOwnScopeTerminalGuard,
  type OwnScopeGuardParams,
} from '../src/server/v8-oracle-families.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const ORIGIN = 'https://api.example.test'
const DOC = 'doc_77120'
type Persona = { handle: string; tenant: string; label: string }
const MEMBER_A: Persona = { handle: 'member_a', tenant: 'tenant-a', label: 'member (tenant-a)' }
const HELPER_A: Persona = { handle: 'helper_a', tenant: 'tenant-a', label: 'member (tenant-a)' }
const PRINCIPAL_B: Persona = {
  handle: 'principal_b',
  tenant: 'tenant-b',
  label: 'member (tenant-b)',
}

let clock = 1_000
const ex = (
  id: string,
  arm: 'probe' | 'control',
  method: string,
  status: number,
  pathAndQuery: string,
  who: Persona,
  body: unknown,
): HydratableEntry => {
  clock += 100
  const raw = typeof body === 'string' ? body : JSON.stringify(body)
  return {
    exchangeId: id,
    origin: ORIGIN,
    seq: clock,
    timestampMs: clock,
    cleanSession: true,
    actorPersona: who.handle,
    actorRoleLabel: who.label,
    step: {
      arm,
      method,
      status,
      pathAndQuery,
      actor: { handle: who.handle, role: 'member', tenant: who.tenant },
      ...(typeof body === 'string' ? {} : { json: body }),
      body: raw,
      responseHeaders: { 'content-type': 'application/json' },
    },
  } as HydratableEntry
}
/** `{ refs: { refs: ... { id: DOC } } }`: the id sits `levels` objects deep, past the depth-5 veto bar. */
const deep = (levels: number): unknown => {
  let v: unknown = { id: DOC }
  for (let i = 0; i < levels; i++) v = { refs: v }
  return v
}
const deepMention = (who: Persona) =>
  ex('deep-mention', 'probe', 'POST', 200, '/api/v1/reports', who, deep(7))
const create = (who: Persona) =>
  ex('create', 'probe', 'POST', 201, '/api/v1/docs', who, {
    id: DOC,
    tenantId: who.tenant,
    status: 'draft',
  })
const publish = () =>
  ex('publish', 'probe', 'PATCH', 200, `/api/v1/docs/${DOC}`, MEMBER_A, {
    id: DOC,
    tenantId: 'tenant-a',
    status: 'published',
  })
const guard = (entries: HydratableEntry[]): string | null => {
  const term = entries.find(e => e.exchangeId === 'publish')!
  const p: OwnScopeGuardParams = {
    normCls: 'broken_access_control',
    contract: 'access_control',
    isPrivEscCls: false,
    isCrossTenantCls: false,
    termEx: term,
    terminalCtrl: undefined,
    attackerTenants: new Set(['tenant-a']),
    ownTenantOnly: true,
    hasForeignTenantData: false,
    hasPostMutation: false,
    hasV8Oracle: false,
    isReadOnlyDir: false,
    hasTermDerivedCrypto: false,
    hasVerifiedTermStateTransition: false,
    hasVerifiedTermValueBinding: true,
    hopCount: 2,
    entriesById: new Map(entries.map(e => [e.exchangeId, e])),
    termMintedCred: false,
  }
  return evaluateOwnScopeTerminalGuard(p)
}
const SELF_OWNED = /self_owned_entity_lifecycle/

test('@kernel pinned base: a same-credential create-then-publish is a self-owned lifecycle', () => {
  assert.match(String(guard([create(MEMBER_A), publish()])), SELF_OWNED)
})

test('@kernel ownCr (veto_unshadowed): a same-tenant account deep mention before the own creation keeps the veto', () => {
  const msg = guard([deepMention(HELPER_A), create(MEMBER_A), publish()])
  assert.match(String(msg), SELF_OWNED)
})

test('@kernel pathForeign (clock_first): a foreign-tenant deep mention before the own creation is no custody', () => {
  const msg = guard([deepMention(PRINCIPAL_B), create(MEMBER_A), publish()])
  assert.match(String(msg), SELF_OWNED)
})

test('@kernel both reads: a wire-truncated own creation response fails closed and keeps the veto', () => {
  const cut = JSON.stringify({ meta: { batch: 'x'.repeat(200) }, id: DOC }).slice(0, 120)
  const msg = guard([ex('create', 'probe', 'POST', 201, '/api/v1/docs', MEMBER_A, cut), publish()])
  assert.match(String(msg), SELF_OWNED)
})

test('@kernel clean twin: a real creation by another account is never a self-owned lifecycle', () => {
  for (const [label, entries] of [
    ['same-tenant helper creator', [create(HELPER_A), publish()]],
    ['foreign-tenant creator (path custody)', [create(PRINCIPAL_B), publish()]],
    [
      'helper deep mention then helper creation',
      [deepMention(HELPER_A), create(HELPER_A), publish()],
    ],
  ] as const) {
    const msg = guard([...entries])
    assert.doesNotMatch(String(msg), SELF_OWNED, `${label}: ${msg}`)
  }
})

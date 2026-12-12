/**
 * @kernel BH74 — the role-mint third-party exemption compares substantive readback state, not raw response text.
 *
 * isThirdPartyMutation pairs an independent observer's before/after reads by observedReadKey (which drops volatile
 * query keys such as `ts`), while the zero-delta veto pairs by the full query. A before `?ts=1` / after `?ts=2` read
 * differing only in a volatile body field (`request_id`) must not count as a third-party state delta.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  ROLE_MUTATION_PROTECTED_EFFECT_HINT,
  evaluateRoleMutationProtectedEffectGuard,
} from '../src/server/composite-terminal.ts'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'

const ORIGIN = 'https://app.rmtp.example.test'
const MEMBER = { handle: 'member_a', role: 'member', tenant: 'org_a' }
const ADMIN = { handle: 'admin_a', role: 'admin', tenant: 'org_a' }
type Persona = typeof MEMBER

function entry(x: {
  id: string
  arm?: 'control' | 'probe'
  method?: string
  path: string
  json: unknown
  persona?: Persona
  ts: number
}): HostTranscriptEntry {
  const persona = x.persona ?? MEMBER
  const step: ImpactStep = {
    id: x.id,
    arm: x.arm ?? 'probe',
    method: x.method ?? 'GET',
    status: 200,
    actor: { ...persona, auth: 'bearer', sameSite: null } as ImpactStep['actor'],
    route: x.path.split('?')[0]!,
    pathAndQuery: x.path,
    json: x.json,
    body: JSON.stringify(x.json),
    requestHeaders: { authorization: `Bearer rmtp-${persona.handle}-token` },
    responseHeaders: { 'content-type': 'application/json' },
  }
  return {
    exchangeId: x.id,
    origin: ORIGIN,
    step,
    seq: x.ts,
    timestampMs: 1_700_000_000_000 + x.ts,
    actorPersona: persona.handle,
    cleanSession: true,
  }
}

const USER = '/v1/users/42'
const term = entry({
  id: 'prb',
  method: 'PATCH',
  path: USER,
  json: { id: '42', role: 'admin' },
  ts: 30,
})
term.step.requestJson = { role: 'admin' } // BH84: the third-party delta binds to the written field
const observe = (id: string, query: string, role: string, requestId: string, ts: number) =>
  entry({
    id,
    arm: 'control',
    path: `${USER}?ts=${query}`,
    json: { id: '42', role, request_id: requestId },
    persona: ADMIN,
    ts,
  })

function guard(entries: HostTranscriptEntry[]): string | null {
  return evaluateRoleMutationProtectedEffectGuard({
    termEx: term,
    normCls: 'privilege_escalation',
    contract: 'access_control',
    postRbIds: [],
    preChainControlIds: [],
    chainExchangeIds: entries.map(e => e.exchangeId),
    entriesById: new Map(entries.map(e => [e.exchangeId, e])),
    hasEntryBody: e => e.step.json !== undefined,
    isStubEntry: () => false,
    sameActor: (a, b) => a.actorPersona === b.actorPersona,
  })
}

test('@kernel BH74: volatile-query observer reads differing only in request_id are not a third-party mutation', () => {
  const before = observe('before', '1', 'member', 'a', 10)
  const after = observe('after', '2', 'member', 'b', 40)
  assert.equal(guard([before, term, after]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH74 clean twin: a substantive role change across volatile-query observer reads stays terminal', () => {
  const before = observe('before', '1', 'member', 'a', 10)
  const after = observe('after', '2', 'admin', 'b', 40)
  assert.equal(guard([before, term, after]), null)
})

test('@kernel BH74 review: identical observer bytes split across json/text fingerprint kinds are not a third-party mutation', () => {
  const before = observe('before', '1', 'member', 'a', 10)
  before.step.json = undefined
  before.step.body = JSON.stringify('admin')
  const after = observe('after', '2', 'member', 'b', 40)
  after.step.json = 'admin'
  after.step.body = JSON.stringify('admin')
  assert.equal(guard([before, term, after]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

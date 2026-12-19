/**
 * @kernel BH84 — the role-mint third-party exemption binds the delta to the fields the mutation wrote.
 *
 * isThirdPartyMutation accepted any non-volatile delta between an independent observer's before/after reads of the
 * target record. A no-op role write plus an uncited write of another field (or by another actor) in the bl..rb window
 * must not count: the observed delta must be on the written field and equal its requested value, and no other write
 * may sit between the observer reads.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  ROLE_MUTATION_PROTECTED_EFFECT_HINT,
  evaluateRoleMutationProtectedEffectGuard,
} from '../src/server/composite-terminal.ts'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'

const ORIGIN = 'https://app.rmfd.example.test'
const MEMBER = { handle: 'member_a', role: 'member', tenant: 'org_a' }
const VICTIM = { handle: 'user_b', role: 'member', tenant: 'org_a' }
type Persona = typeof MEMBER

function entry(x: {
  id: string
  arm?: 'control' | 'probe'
  method?: string
  path?: string
  status?: number
  json: unknown
  requestJson?: unknown
  persona?: Persona
  ts: number
}): HostTranscriptEntry {
  const persona = x.persona ?? MEMBER
  const path = x.path ?? USER
  const step: ImpactStep = {
    id: x.id,
    arm: x.arm ?? 'probe',
    method: x.method ?? 'GET',
    status: x.status ?? 200,
    actor: { ...persona, auth: 'bearer', sameSite: null } as ImpactStep['actor'],
    route: path.split('?')[0]!,
    pathAndQuery: path,
    json: x.json,
    body: JSON.stringify(x.json),
    ...(x.requestJson === undefined ? {} : { requestJson: x.requestJson }),
    requestHeaders: {
      authorization: `Bearer rmfd-${persona.handle}-token`,
      'content-type': 'application/json',
    },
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
const term = (requestJson: unknown = { role: 'admin' }) =>
  entry({ id: 'prb', method: 'PATCH', json: { id: '42', role: 'admin' }, requestJson, ts: 30 })
const read = (id: string, role: string, bio: string, ts: number) =>
  entry({ id, arm: 'control', json: { id: '42', role, bio }, persona: VICTIM, ts })

function guard(t: HostTranscriptEntry, entries: HostTranscriptEntry[]): string | null {
  const all = [t, ...entries]
  return evaluateRoleMutationProtectedEffectGuard({
    termEx: t,
    normCls: 'privilege_escalation',
    contract: 'access_control',
    postRbIds: [],
    preChainControlIds: [],
    chainExchangeIds: all.filter(e => e.exchangeId !== 'w').map(e => e.exchangeId),
    entriesById: new Map(all.map(e => [e.exchangeId, e])),
    hasEntryBody: e => e.step.json !== undefined,
    isStubEntry: () => false,
    sameActor: (a, b) => a.actorPersona === b.actorPersona,
  })
}

test('@kernel BH84: a no-op role write plus an uncited write of another field is not a third-party mutation', () => {
  const bl = read('bl', 'member', 'a', 10)
  const w = entry({
    id: 'w',
    method: 'PATCH',
    json: { id: '42', role: 'member', bio: 'b' },
    requestJson: { bio: 'b' },
    persona: VICTIM,
    ts: 40,
  })
  const rb = read('rb', 'member', 'b', 50)
  assert.equal(guard(term(), [bl, w, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84: an off-field delta without an observed intervening write is not a role mint', () => {
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'member', 'b', 50)
  assert.equal(guard(term(), [bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84: the role delta must equal the requested value', () => {
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'owner', 'a', 50)
  assert.equal(guard(term(), [bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84: every written field must be reflected, not just one that changed', () => {
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'member', 'b', 50)
  assert.equal(
    guard(term({ role: 'admin', bio: 'b' }), [bl, rb]),
    ROLE_MUTATION_PROTECTED_EFFECT_HINT,
  )
})

test('@kernel BH84: an intervening write by another actor vetoes even an on-field delta', () => {
  const bl = read('bl', 'member', 'a', 10)
  const w = entry({
    id: 'w',
    method: 'PATCH',
    json: { id: '42', role: 'admin' },
    requestJson: { role: 'admin' },
    persona: VICTIM,
    ts: 40,
  })
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [bl, w, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review: a co-written field cannot carry the delta when the role did not change', () => {
  const bl = read('bl', 'admin', 'a', 10)
  const rb = read('rb', 'admin', 'b', 50)
  assert.equal(
    guard(term({ role: 'admin', bio: 'b' }), [bl, rb]),
    ROLE_MUTATION_PROTECTED_EFFECT_HINT,
  )
})

test('@kernel BH84 review: a role carried in the query string is not a bound written field', () => {
  const t = term({ bio: 'b' })
  t.step.pathAndQuery = `${USER}?role=admin`
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'b', 50)
  assert.equal(guard(t, [bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review: a side-effecting read by another actor in the window vetoes', () => {
  const bl = read('bl', 'member', 'a', 10)
  const w = entry({
    id: 'w',
    path: '/v1/invites/inv_9/accept',
    json: { ok: true },
    persona: VICTIM,
    ts: 40,
  })
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [bl, w, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review: a cited hop of the same actor on the target record vetoes', () => {
  const bl = read('bl', 'member', 'a', 10)
  const w = entry({
    id: 'hop',
    method: 'POST',
    path: '/v1/teams/7/members/42/promote',
    json: { ok: true },
    requestJson: { level: 'admin' },
    ts: 40,
  })
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [bl, w, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review2: a pre-probe observer re-read already showing the requested role vetoes', () => {
  const bl = read('bl', 'member', 'a', 10)
  const early = read('early', 'admin', 'a', 20)
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [bl, early, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review2: a post-probe observer re-read still showing the old role vetoes', () => {
  const bl = read('bl', 'member', 'a', 10)
  const late = read('late', 'member', 'a', 40)
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [bl, late, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review2: a cited same-actor hop addressing the record by alias vetoes', () => {
  const bl = read('bl', 'member', 'a', 10)
  const w = entry({
    id: 'hop',
    method: 'POST',
    path: '/v1/approvals/apr_55/approve',
    json: { ok: true, approval: 'apr_55' },
    requestJson: { decision: 'approve' },
    ts: 40,
  })
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [bl, w, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review2: a denied write whose body shows the record vetoes', () => {
  const bl = read('bl', 'member', 'a', 10)
  const w = entry({
    id: 'w',
    method: 'PATCH',
    status: 403,
    json: { id: '42', role: 'admin', bio: 'a' },
    requestJson: { role: 'admin' },
    persona: VICTIM,
    ts: 40,
  })
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [bl, w, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review2: sub-resource observer reads are not the record', () => {
  const sub = (id: string, role: string, ts: number) =>
    entry({ id, arm: 'control', path: `${USER}/roles`, json: { role }, persona: VICTIM, ts })
  assert.equal(
    guard(term(), [sub('bl', 'member', 10), sub('rb', 'admin', 50)]),
    ROLE_MUTATION_PROTECTED_EFFECT_HINT,
  )
})

test('@kernel BH84 review2: a non-2xx mutation never takes the third-party pass', () => {
  const t = term()
  t.step.status = 500
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(t, [bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review2 clean twin: post-probe observer re-reads showing the requested role stay terminal', () => {
  const bl = read('bl', 'member', 'a', 10)
  const late = read('late', 'admin', 'a', 40)
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [bl, late, rb]), null)
})

test('@kernel BH84 review3: an observer read carrying a request body is not a plain re-read', () => {
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'a', 50)
  rb.step.requestJson = { role: 'admin' }
  assert.equal(guard(term(), [bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review3: an observer read with an extra query key name does not pair with a plain read', () => {
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'a', 50)
  rb.step.pathAndQuery = `${USER}?token=inv_9`
  assert.equal(guard(term(), [bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review3: an uncited bare denial by another actor vetoes', () => {
  const bl = read('bl', 'member', 'a', 10)
  const w = entry({
    id: 'w',
    method: 'PATCH',
    status: 403,
    json: { error: 'forbidden' },
    requestJson: { role: 'admin' },
    persona: VICTIM,
    ts: 40,
  })
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [bl, w, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review4: observer reads of different views of the record do not pair', () => {
  const views: Array<(e: HostTranscriptEntry) => void> = [
    e => (e.step.requestHeaders = { ...e.step.requestHeaders, 'x-org-id': 'org_b' }),
    e => (e.step.requestHeaders = { ...e.step.requestHeaders, cookie: 'org=org_b' }),
    e => (e.step.pathAndQuery = `${USER}?access_token=org_b`),
    e => (e.step.pathAndQuery = `${USER};org=org_b`),
    e => (e.step.pathAndQuery = '/v1/USERS/42'),
    e => (e.step.pathAndQuery = `${USER}?version=2`),
    e => (e.step.pathAndQuery = `${USER}?sid=s_b`),
    e => (e.step.pathAndQuery = `${USER}?ts=1?view=history`),
  ]
  for (const view of views) {
    const bl = read('bl', 'member', 'a', 10)
    const rb = read('rb', 'admin', 'a', 50)
    view(rb)
    assert.equal(guard(term(), [bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
  }
})

test('@kernel BH84 review5: repeated query keys in another order are another view', () => {
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'a', 50)
  bl.step.pathAndQuery = `${USER}?view=history&view=current`
  rb.step.pathAndQuery = `${USER}?view=current&view=history`
  assert.equal(guard(term(), [bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review4 clean twin: a volatile query value and a volatile transport header still pair', () => {
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'a', 50)
  bl.step.pathAndQuery = `${USER}?ts=1`
  rb.step.pathAndQuery = `${USER}?ts=2`
  bl.step.requestHeaders = { ...bl.step.requestHeaders, 'x-request-id': 'r1' }
  rb.step.requestHeaders = { ...rb.step.requestHeaders, 'x-request-id': 'r2' }
  assert.equal(guard(term(), [bl, rb]), null)
})

test('@kernel BH84 review6: a queued write before the baseline read may land late and vetoes', () => {
  const queued = entry({
    id: 'queued',
    method: 'PATCH',
    status: 202,
    json: { status: 'queued', job_id: 'job_77' },
    requestJson: { role: 'admin' },
    persona: VICTIM,
    ts: 5,
  })
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [queued, bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review6: a pre-baseline request carrying the written value on another path vetoes', () => {
  const req = entry({
    id: 'req',
    method: 'POST',
    path: '/v1/role-requests',
    json: { ok: true },
    requestJson: { user_id: '42', grant: { role: 'admin' } },
    persona: VICTIM,
    ts: 5,
  })
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [req, bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review6: a probe echo contradicting the requested value never takes the pass', () => {
  const t = term()
  t.step.json = { id: '42', role: 'member' }
  t.step.body = JSON.stringify(t.step.json)
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(t, [bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review6: a case-only difference from the baseline value is no delta', () => {
  const bl = read('bl', 'admin', 'a', 10)
  const rb = read('rb', 'Admin', 'a', 50)
  assert.equal(guard(term({ role: 'Admin' }), [bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review7: pre-baseline writes on the record vetoes whatever the value form or reply body', () => {
  const writes = [
    { path: USER, status: 202, json: '', requestJson: { role_id: 3 } },
    { path: `${USER}/promote`, status: 202, json: '', requestJson: undefined },
    { path: USER, status: 200, json: { ok: true }, requestJson: { role_id: 3 } },
    { path: '/v1/promotions', status: 200, json: { queued: true }, requestJson: { user: '42' } },
    { path: '/v1/approvals/apr_55/approve', status: 200, json: { approval: 'apr_55', done: true } },
  ]
  for (const w of writes) {
    const pre = entry({ id: 'pre', method: 'POST', persona: VICTIM, ts: 5, ...w })
    if (w.json === '') pre.step.body = ''
    const bl = read('bl', 'member', 'a', 10)
    const rb = read('rb', 'admin', 'a', 50)
    assert.equal(guard(term(), [pre, bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
  }
})

test('@kernel BH84 review8: a pre-baseline read carrying the written value in its path vetoes', () => {
  const pre = entry({ id: 'pre', path: `${USER}/grant/admin`, json: '', persona: VICTIM, ts: 5 })
  pre.step.body = ''
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [pre, bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review8: a write starting while the after-read is in flight vetoes', () => {
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'a', 50)
  rb.step.startedAt = 1_700_000_000_050
  rb.step.endedAt = 1_700_000_000_450
  const w = entry({
    id: 'w',
    method: 'PATCH',
    json: { id: '42', role: 'admin' },
    requestJson: { role: 'admin' },
    persona: VICTIM,
    ts: 60,
  })
  w.step.startedAt = 1_700_000_000_060
  // QA-A1A78DA5D n6: the mutation records its host span too (a span against an unstamped arm never orders).
  const t = term()
  t.step.startedAt = 1_700_000_000_030
  t.step.endedAt = 1_700_000_000_040
  assert.equal(guard(t, [bl, rb, w]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
  w.step.startedAt = 1_700_000_000_450
  assert.equal(guard(t, [bl, rb, w]), null)
})

test('@kernel BH84 review9: observer reads carrying the written value are not plain re-reads', () => {
  const carriers: Array<(e: HostTranscriptEntry) => void> = [
    e => (e.step.pathAndQuery = `${USER}?role=admin`),
    e => (e.step.requestHeaders = { ...e.step.requestHeaders, 'x-requested-role': 'ADMIN' }),
    e => (e.step.requestHeaders = { ...e.step.requestHeaders, cookie: 'sid=s1; role=admin' }),
  ]
  for (const carry of carriers) {
    const bl = read('bl', 'member', 'a', 10)
    const rb = read('rb', 'admin', 'a', 50)
    carry(bl)
    carry(rb)
    assert.equal(guard(term(), [bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
  }
})

test('@kernel BH84 review9: a pre-baseline read carrying the value in a header vetoes', () => {
  const pre = entry({ id: 'pre', path: '/v1/sync', json: { ok: true }, persona: VICTIM, ts: 5 })
  pre.step.requestHeaders = { ...pre.step.requestHeaders, 'x-role': 'admin' }
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [pre, bl, rb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel BH84 review9 clean twin: a role word inside an opaque credential token is not a carried value', () => {
  const bl = read('bl', 'member', 'a', 10)
  const rb = read('rb', 'admin', 'a', 50)
  for (const e of [bl, rb])
    e.step.requestHeaders = {
      ...e.step.requestHeaders,
      authorization: 'Bearer rmfd-admin-observer-token',
    }
  assert.equal(guard(term(), [bl, rb]), null)
})

test('@kernel BH84 clean twin: the requested role observed on the record stays terminal', () => {
  const bl = read('bl', 'member', 'a', 10)
  const ctl = entry({
    id: 'ctl',
    arm: 'control',
    method: 'PATCH',
    status: 403,
    json: { error: 'forbidden' },
    requestJson: { role: 'admin' },
    ts: 20,
  })
  const rb = read('rb', 'admin', 'a', 50)
  assert.equal(guard(term(), [bl, ctl, rb]), null)
})

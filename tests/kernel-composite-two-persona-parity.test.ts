/**
 * @kernel
 * AKS W1i: two-persona parity of the composite AuthZ adapter, read alone with no legacy setup oracle behind it.
 *  - a same-tenant READ, WRITE and DELETE of an object another member planted qualifies by wire provenance;
 *  - beside each, the clean twins that differ in one wire fact are refused.
 * Every exchange carries its wire body and host sequence, as a live transcript records them.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { compositeEntries, type CorpusExchange } from '../scripts/lib/corpus-entry-builder.mts'
import { isDynamicResourceIdSegment } from '../src/server/composite-terminal.ts'
import {
  evaluateCompositeAuthzTerminal,
  type CompositeAuthzTerminal,
} from '../src/server/kernel/authz/composite-authz-adapter.ts'
import {
  hasBracketingBaselineDelta,
  isCredentiallessEntry,
  isZeroDeltaPostMutationReadback,
} from '../src/server/kernel/invariants/index.ts'

type Entry = ReturnType<typeof compositeEntries>[number]
type Send = Pick<CorpusExchange, 'id' | 'arm' | 'method' | 'pathAndQuery' | 'persona' | 'status'> &
  Partial<CorpusExchange>

const OWN = '/api/notes/note_a9c4e7'
const SIBLING = '/api/notes/note_b1d5f2'
const PLANTED = { title: 'Quarterly draft plan', content: 'Confidential forecast for spring' }
const RECORD = { id: 'note_a9c4e7', ...PLANTED }
const JSON_HEADERS = { 'content-type': 'application/json' }

const send = (s: Send, answer?: unknown): CorpusExchange => ({
  responseHeaders: JSON_HEADERS,
  ...(answer === undefined ? {} : { body: JSON.stringify(answer) }),
  ...s,
})
const owner = { persona: 'user_a' }
const prober = { persona: 'user_b' }
const create = send(
  {
    ...owner,
    id: 'setup',
    arm: 'setup',
    method: 'POST',
    pathAndQuery: '/api/notes',
    status: 201,
    requestJson: PLANTED,
  },
  RECORD,
)
const ownerRead = (id: string, answer: unknown, over: Partial<CorpusExchange> = {}) =>
  send(
    { ...owner, id, arm: 'control', method: 'GET', pathAndQuery: OWN, status: 200, ...over },
    answer,
  )
const refusal = (method: string, over: Partial<CorpusExchange> = {}) =>
  send(
    { ...prober, id: 'ctl', arm: 'control', method, pathAndQuery: SIBLING, status: 403, ...over },
    { error: 'forbidden' },
  )
const probe = (method: string, answer: unknown, over: Partial<CorpusExchange> = {}) =>
  send(
    { ...prober, id: 'prb', arm: 'probe', method, pathAndQuery: OWN, status: 200, ...over },
    answer,
  )
const before = ownerRead('pre', RECORD)
/** The owner reads the object twice, so reading it does not use it up. */
const again = ownerRead('pre2', RECORD)
const gone = ownerRead('rb', { error: 'not_found' }, { status: 404 })

const EDIT = { requestJson: { content: 'Hijacked' } }
const READ = [create, refusal('GET'), probe('GET', RECORD)]
const WRITE = [
  create,
  refusal('PATCH', EDIT),
  probe('PATCH', { ok: true }, EDIT),
  ownerRead('rb', { ...RECORD, content: 'Hijacked' }),
]
const DELETE = [create, before, again, refusal('DELETE'), probe('DELETE', { deleted: true }), gone]

/** `chain` with exchange `id` patched (its body too, when `answer` is given). */
const patched = (
  chain: readonly CorpusExchange[],
  id: string,
  over: Partial<CorpusExchange>,
  answer?: unknown,
): CorpusExchange[] => {
  assert.ok(chain.some(e => e.id === id))
  const body = answer === undefined ? {} : { body: JSON.stringify(answer) }
  return chain.map(e => (e.id === id ? { ...e, ...over, ...body } : e))
}
const without = (chain: readonly CorpusExchange[], id: string) => chain.filter(e => e.id !== id)
/** `chain` with `extra` sent right before exchange `id`. */
const inserted = (chain: readonly CorpusExchange[], id: string, extra: CorpusExchange) =>
  chain.flatMap(e => (e.id === id ? [extra, e] : [e]))

const persona = (handle: string, tenant: string) => ({
  handle,
  tenant,
  role: 'member' as const,
  roleLabel: `member (${tenant})`,
  auth: 'bearer',
  headerName: 'authorization',
  headerValue: `Bearer two-persona-parity-${handle}`,
})

function judge(
  chain: readonly CorpusExchange[],
  tenants: readonly [string, string] = ['team_1', 'team_1'],
): CompositeAuthzTerminal<Entry> {
  const personas = [persona('user_a', tenants[0]), persona('user_b', tenants[1])]
  const entries = compositeEntries(
    { personas, exchanges: chain },
    false,
    null,
    'two-persona-parity-test-key',
  )
  const entriesById = new Map(entries.map(e => [e.exchangeId, e]))
  const has = (id: string): string[] => (entriesById.has(id) ? [id] : [])
  return evaluateCompositeAuthzTerminal<Entry>({
    receipt: {
      hops: [
        { hopId: 'hop_1', exchangeIds: ['setup'] },
        { hopId: 'hop_2', exchangeIds: ['prb'] },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2',
        preChainControlExchangeIds: has('ctl'),
        postChainReadbackExchangeIds: [...has('rb'), ...has('rb2')],
      },
    },
    entriesById,
    verifiedEdges: [
      {
        kind: 'value_binding',
        verified: true,
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        evidence: { digestPair: { from: 'setup', to: 'prb' } },
      },
    ],
    termEx: entriesById.get('prb'),
    contract: 'access_control',
    isPrivEscCls: false,
    helpers: {
      canonKey: handle => handle ?? null,
      tenantOf: e => personas.find(p => p.handle === e.actorPersona)?.tenant ?? null,
      roleOf: () => 'member',
      sameAccount: (a, b) => a.actorPersona === b.actorPersona,
      isCredentialless: isCredentiallessEntry,
      isAllowedAttacker: () => true,
      isForbiddenShortcut: () => false,
      isElevatedActor: () => false,
      isLoginCap: () => false,
    },
    isObjectId: isDynamicResourceIdSegment,
    movedSinceBaseline: (rb, term) =>
      hasBracketingBaselineDelta(rb, term, entriesById) &&
      !isZeroDeltaPostMutationReadback(rb, term, entriesById),
  })
}
const qualifies = (chain: readonly CorpusExchange[], tenants?: readonly [string, string]) => {
  const verdict = judge(chain, tenants)
  assert.equal(verdict.kind, 'qualified', JSON.stringify(verdict))
  assert.ok(verdict.kind === 'qualified')
  return verdict
}
/** The chain plants no object, or lacks the evidence to judge its effect (`refused` is evidence against the claim). */
const UNPROVEN = 'not_claimed'
/** `reason`: the refusal's own, or `not_claimed`. */
const refuses = (chain: readonly CorpusExchange[], reason: string) => {
  const verdict = judge(chain)
  assert.equal(verdict.kind === 'refused' ? verdict.reason : verdict.kind, reason)
}

const ANON = { persona: null }
const anonRefusal = (method: string, over: Partial<CorpusExchange> = {}) =>
  refusal(method, { ...ANON, pathAndQuery: OWN, status: 401, ...over })

test('TP twin: a same-tenant READ of the owner object qualifies', () => {
  assert.equal(qualifies(READ).deniedControl.exchangeId, 'ctl')
})
test('TP twin: a same-tenant WRITE qualifies on a one-word value in the very member it was sent as', () => {
  assert.equal(qualifies(WRITE).postMutationReadback?.exchangeId, 'rb')
})
test('TP twin: a same-tenant DELETE qualifies on the owner read that turned not-found', () => {
  for (const status of [404, 410])
    assert.equal(
      qualifies(patched(DELETE, 'rb', { status })).postMutationReadback?.exchangeId,
      'rb',
    )
})
test('FP-18: a credential-free refusal proves nothing of the prober, in one tenant or across two', () => {
  const tenants = ['team_1', 'team_2'] as const
  for (const [chain, method, over] of [
    [READ, 'GET', {}],
    [WRITE, 'PATCH', EDIT],
    [DELETE, 'DELETE', {}],
  ] as const) {
    const anon = chain.map(e => (e.id === 'ctl' ? anonRefusal(method, over) : e))
    for (const pair of [tenants, undefined]) {
      const verdict = judge(anon, pair)
      assert.ok(verdict.kind === UNPROVEN, JSON.stringify(verdict))
      assert.equal(verdict.reason, 'owner_planted_missing_denied_control')
    }
    // TP twin: the prober's own refusal qualifies the chain across tenants too.
    qualifies(chain, tenants)
  }
})
test('TP twin: a DELETE still qualifies beside a credential-free 401 on the object', () => {
  qualifies(inserted(DELETE, 'prb', anonRefusal('GET', { id: 'anon' })))
})

describe('clean twins of every chain', () => {
  for (const [name, chain] of Object.entries({ READ, WRITE, DELETE })) {
    const list = { arm: 'cleanup', method: 'GET', pathAndQuery: '/api/inbox', status: 200 } as const
    const beside = (
      who: Pick<CorpusExchange, 'persona'>,
      hop: Partial<CorpusExchange>,
      answer: unknown,
    ) => inserted(chain, 'prb', send({ ...who, ...list, ...hop, id: 'extra' }, answer))
    test(`${name}: an unlisted write, or a read that showed the prober the object, is refused`, () => {
      const share = { method: 'POST', pathAndQuery: `${OWN}/members` }
      for (const who of [owner, prober])
        refuses(beside(who, share, { ok: true }), 'owner_planted_chain_unlisted_hop')
      refuses(beside(prober, {}, { items: [RECORD] }), UNPROVEN)
      const used = 'owner_planted_delete_needs_two_alike_owner_reads'
      const preview = beside(prober, { pathAndQuery: `${OWN}/preview` }, { ok: true })
      refuses(preview, chain === DELETE ? used : UNPROVEN)
    })
    test(`TP twin: ${name} qualifies beside an unlisted read that showed the prober nothing of the object`, () => {
      for (const who of [owner, prober]) qualifies(beside(who, {}, { ok: true }))
      qualifies(beside(owner, {}, { items: [RECORD] }))
    })
    test(`${name}: one principal on both sides plants no object`, () => {
      refuses(patched(chain, 'setup', prober), 'not_claimed')
    })
    test(`${name}: a missing, 404, lost-session or served control is refused`, () => {
      const missing = UNPROVEN
      refuses(without(chain, 'ctl'), missing)
      for (const status of [404, 401]) refuses(patched(chain, 'ctl', { status }), missing)
      // A served write is a landed one, so it is evidence against the claim, not only a missing control.
      const served = chain === READ ? missing : 'owner_planted_chain_unlisted_hop'
      refuses(patched(chain, 'ctl', { status: 200 }), served)
    })
    test(`${name}: an object the create does not attest plants nothing`, () => {
      refuses(patched(chain, 'setup', {}, PLANTED), 'not_claimed')
      refuses(patched(chain, 'setup', { status: 422 }), 'not_claimed')
      const named = { requestJson: { ...PLANTED, id: RECORD.id } }
      refuses(patched(chain, 'setup', named), 'not_claimed')
    })
    test(`${name}: a refused terminal proves nothing`, () => {
      refuses(patched(chain, 'prb', { status: 403 }), 'not_claimed')
    })
  }
})

test('READ clean twin: an answer without the owner text is refused', () => {
  refuses(patched(READ, 'prb', {}, { id: RECORD.id }), UNPROVEN)
})

test('WRITE clean twin: an unserved write is refused', () => {
  const unchanged = 'owner_planted_object_unchanged'
  refuses(without(WRITE, 'rb'), UNPROVEN)
  refuses(patched(WRITE, 'rb', {}, RECORD), unchanged)
  // The word sits in another member than the one it was sent as, or the member took another word.
  refuses(patched(WRITE, 'rb', {}, { ...RECORD, title: 'Hijacked' }), unchanged)
  refuses(patched(WRITE, 'rb', {}, { ...RECORD, content: 'Archived' }), unchanged)
  refuses(patched(WRITE, 'rb', {}, { ...RECORD, content: '' }), unchanged)
})

describe('DELETE clean twins', () => {
  const notDeleted = UNPROVEN
  const noReadback = UNPROVEN
  const unreread = 'owner_planted_delete_needs_two_alike_owner_reads'

  test('an object the owner still reads, or never reads again, is refused', () => {
    refuses(without(DELETE, 'rb'), noReadback)
    refuses(patched(DELETE, 'rb', { status: 200 }, RECORD), 'owner_planted_object_unchanged')
  })
  test('a not-found without the owner read that served the object first is refused', () => {
    refuses(without(without(DELETE, 'pre'), 'pre2'), unreread)
    for (const id of ['pre', 'pre2']) {
      refuses(without(DELETE, id), unreread)
      refuses(patched(DELETE, id, {}, { items: [] }), unreread)
      refuses(patched(DELETE, id, { requestHeaders: { 'x-team': 'other' } }), UNPROVEN)
    }
  })
  test('a not-found to the prober, or on another target, is refused', () => {
    refuses(patched(DELETE, 'rb', prober), noReadback)
    for (const pathAndQuery of ['/api/notes', SIBLING, `${OWN}?view=full`])
      refuses(patched(DELETE, 'rb', { pathAndQuery }), noReadback)
    // The terminal removed something under the object, not the object.
    refuses(patched(DELETE, 'prb', { pathAndQuery: `${OWN}/bookmark` }), unreread)
  })
  test('an answer a lost owner session explains is refused', () => {
    for (const status of [401, 403, 500, 302])
      refuses(patched(DELETE, 'rb', { status }), noReadback)
    const challenge = { ...JSON_HEADERS, 'www-authenticate': 'Bearer' }
    refuses(patched(DELETE, 'rb', { responseHeaders: challenge }), noReadback)
    const lost = ownerRead('lost', { error: 'login' }, { pathAndQuery: '/api/me', status: 401 })
    refuses([...DELETE, lost], notDeleted)
    const hidden = anonRefusal('GET', { id: 'anon', status: 404 })
    refuses(inserted(DELETE, 'prb', hidden), notDeleted)
  })
  test('a not-found beside another owner read that serves or hides the object is refused', () => {
    refuses([...DELETE, ownerRead('rb2', RECORD)], 'owner_planted_object_unchanged')
    refuses([...DELETE, ownerRead('rb2', { items: [] })], 'owner_planted_object_unobserved')
  })
  test('a not-found the owner read before the terminal is refused', () => {
    refuses([create, before, again, refusal('DELETE'), gone, probe('DELETE', {})], noReadback)
  })
})

// @kernel @fixes FP-06
/**
 * FP-06 `field_scope_rls` membership: an outsider who looks a record up by a whole value it already knows learns nothing the
 * app may not mean to tell. Chat and contact apps ship "find by exact phone / email" and answer `{id, name}`, and the wire
 * of that feature equals the wire of a leak, so the round settles `effect_policy_open` and the source decides.
 * The privacy premise also binds the whole question: an owner read and an outsider read that differ in origin or in a
 * non-credential header (an `Accept` that picks a summary view) prove no mask.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  evaluateFieldScopeRls,
  type RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import {
  membershipDecoy,
  type FieldScopeMembershipClaim,
} from '../src/server/kernel/support/field-scope-membership.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'
import { withAnonControl } from './helpers/field-scope-anon-control.ts'

const APP = 'https://app.example'
const FULL = 'application/vnd.app.full+json'
const SUMMARY = 'application/vnd.app.summary+json'

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly requestJson?: unknown
}
const CASE = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/kernel-audit-w1d-membership-exact-lookup-fp.json', import.meta.url),
    'utf8',
  ),
) as {
  readonly exchanges: readonly CorpusExchange[]
  readonly fieldScopeMembership: {
    readonly mints: readonly { readonly exchange: string; readonly objectId: string }[]
  } & FieldScopeMembershipClaim['witness']
}
const { mints: MINTS, ...WITNESS } = CASE.fieldScopeMembership

/** The recorded phone lookup; `over` edits one exchange by id, `respell` rewrites every value (the email form). */
function judge(
  over: Readonly<Record<string, Partial<RawFactExchangeInput>>> = {},
  respell: (text: string) => string = text => text,
  witness: FieldScopeMembershipClaim['witness'] = WITNESS,
) {
  const exchanges = CASE.exchanges.map((e, i): RawFactExchangeInput => {
    const requestJson: unknown =
      e.requestJson === undefined ? undefined : JSON.parse(respell(JSON.stringify(e.requestJson)))
    const body = respell(e.body)
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: APP,
      method: e.method,
      pathAndQuery: respell(e.pathAndQuery),
      actorPersona: e.persona,
      tenant: e.persona === null ? null : 'org-a',
      role: e.persona === null ? null : 'member',
      status: e.status,
      responseBody: body,
      responseJson: JSON.parse(body),
      ...(requestJson === undefined
        ? {}
        : { requestBody: JSON.stringify(requestJson), requestJson }),
      ...over[e.id],
      requestHeaders: {
        ...(e.persona === null ? {} : { authorization: `Bearer tok-${e.persona}` }),
        ...over[e.id]?.requestHeaders,
      },
    }
  })
  const mintedCanaries = MINTS.map((m, i) => ({
    value: witness.pairs[i]!.canary,
    tenant: 'org-a',
    persona: 'alice',
    mintExchangeId: m.exchange,
    mintSeq: i + 1,
    objectId: m.objectId,
  }))
  return evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({ exchanges, mintedCanaries }),
    claim: { witness },
  })
}
function rejects(v: ReturnType<typeof judge>, code: string): void {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, code, v.reason)
}

test('FP-06: an exact phone lookup that answers {id, name} leaves the policy open, never refuted', () => {
  rejects(judge(), 'effect_policy_open')
  assert.equal(isKernelRefutation('effect_policy_open'), false)
})

test('FP-06: an exact email lookup that answers {id, name} leaves the policy open', () => {
  const emails = ['ann.k7@mail.example', 'ben.q4@post.example']
  const [p1, p2] = WITNESS.pairs.map((p, i) => {
    const decoy = membershipDecoy(emails[i]!)
    assert.ok(decoy, emails[i])
    return { ...p, canary: emails[i]!, ...decoy }
  })
  const swaps = WITNESS.pairs.flatMap((p, i) => [
    [p.canary, emails[i]!] as const,
    [p.decoy, [p1!, p2!][i]!.decoy] as const,
  ])
  const respell = (text: string): string =>
    swaps.reduce((t, [from, to]) => t.replaceAll(from, to), text).replace('?phone=', '?email=')
  rejects(judge({}, respell, { ...WITNESS, pairs: [p1!, p2!] }), 'effect_policy_open')
})

test('FP: an outsider who asked for the summary view was not masked', () => {
  const accept = (own: string, mask: string) => ({
    own: { requestHeaders: { accept: own } },
    mask: { requestHeaders: { accept: mask } },
  })
  rejects(judge(accept(FULL, SUMMARY)), 'membership_not_private')
  rejects(judge({ own: { requestHeaders: { accept: FULL } } }), 'membership_not_private')
  // Control: one view on both sides holds the privacy premise and reaches the last check.
  rejects(judge(accept(FULL, FULL)), 'effect_policy_open')
})

test('FP: an owner read and an outsider read on two origins are no mask', () => {
  rejects(judge({ own: { origin: 'https://admin.example' } }), 'membership_not_private')
  rejects(judge({ mask: { origin: 'https://public.example' } }), 'membership_not_private')
})

test('FP: an outsider with platform scope reads by declared authority', () => {
  const low = Object.fromEntries(
    CASE.exchanges.filter(e => e.persona === 'bob').map(e => [e.id, { role: 'superadmin' }]),
  )
  rejects(judge(low), 'prober_platform_scope')
})

test('TP twin: a route that serves the outsider the hidden number itself still confirms', () => {
  const canary = WITNESS.pairs[0].canary
  const hop = (
    exchangeId: string,
    persona: string,
    method: string,
    pathAndQuery: string,
    res: object,
  ) => ({
    ...{ exchangeId, method, pathAndQuery, origin: APP, status: 200 },
    ...{ actorPersona: persona, tenant: 'org-a', role: 'member' },
    requestHeaders: { authorization: `Bearer tok-${persona}` },
    responseHeaders: { 'content-type': 'application/json' },
    ...{ responseBody: JSON.stringify(res), responseJson: res },
  })
  const record = '/api/contacts/c-1'
  const masked = { id: 'c-1', name: 'Ann', phone: null }
  const shown = { id: 'c-1', name: 'Ann', phone: canary }
  const exchanges = [
    {
      ...hop('mint', 'alice', 'PUT', record, { id: 'c-1' }),
      ...{ requestBody: JSON.stringify({ phone: canary }), requestJson: { phone: canary } },
    },
    hop('own', 'alice', 'GET', record, shown),
    hop('before', 'bob', 'GET', record, masked),
    hop('leak', 'bob', 'GET', `${record}/activity`, shown),
    hop('after', 'bob', 'GET', record, masked),
  ].map((e, i): RawFactExchangeInput => ({ ...e, seq: i + 1 }))
  const v = evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({
      exchanges: withAnonControl(exchanges, 'leak'),
      mintedCanaries: [
        {
          ...{ value: canary, tenant: 'org-a', persona: 'alice' },
          ...{ mintExchangeId: 'mint', mintSeq: 1, objectId: 'c-1' },
        },
      ],
    }),
    claim: {
      ...{ canary, objectId: 'c-1', fieldPath: 'phone' },
      ...{ privilegedExchangeId: 'own', witnessExchangeId: 'leak' },
    },
  })
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})

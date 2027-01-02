// @kernel
/**
 * C84-W2 outcome sweep C (`C84-W2-OUTCOME-SWEEP-C`): resource-scoped RBAC, field-scope RLS, identity binding and
 * temporal revocation read their control / premise outcomes through the sealed `TypedOutcome` primitives
 * (`assessBoundDenialControl`, `foldSealedOutcome`, `outcomeAdmits`) instead of raw wire status reads. Every pin below
 * either fails against the raw-status reading (a rejecting FP) or is the clean twin that still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  buildEvidenceFactGraph,
  evaluateFieldScopeRls,
  evaluateIdentityBindingOracle,
  evaluateResourceScopedRbac,
} from '../src/server/kernel/index.ts'
import type {
  FieldScopeRlsClaim,
  IdentityBindingClaim,
  MintedCanaryInput,
  RawFactExchangeInput,
  ResourceScopedRbacInput,
} from '../src/server/kernel/index.ts'
import { isHttpAuthDenied } from '../src/server/kernel/fact-graph/predicates.ts'
import {
  settleLegacyTemporalPin,
  type LegacyTemporalArm as WitnessedWireExchange,
  type LegacyTemporalInput as TemporalRevocationInput,
} from './helpers/temporal-legacy-causal.ts'
import { withAnonControl } from './helpers/field-scope-anon-control.ts'

type Ex = RawFactExchangeInput
const corpus = <T>(id: string): T =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as T

describe('resource_scoped_rbac: the anon control is a sealed bound denial (corpus c84Pins)', () => {
  const doc = corpus<{
    id: string
    side: string
    expected: { confirmed: boolean }
    c84Pins: {
      id: string
      side: 'tp' | 'fp'
      expectedRejectedBy: string | null
      input: ResourceScopedRbacInput
    }[]
  }>('r305-c84-w2-outcome-c-fp')
  test('the corpus case is a rejecting FP pin with clean twins', () => {
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.c84Pins.some(p => p.side === 'fp') && doc.c84Pins.some(p => p.side === 'tp'))
  })
  for (const pin of doc.c84Pins)
    test(pin.id, () => {
      const v = evaluateResourceScopedRbac(pin.input)
      assert.equal(v.confirmed, pin.side === 'tp', v.reason)
      assert.equal(v.rejectedBy, pin.expectedRejectedBy)
    })
  test('the edge-challenge anon arm passes the raw-status read the oracle used before (discriminating pin)', () => {
    const edge = doc.c84Pins.find(p => p.id === 'edge-html-403-anon-control')!
    const anon = edge.input.transcript.find(t => t.exchangeId === edge.input.anonDeniedId)!
    assert.equal(isHttpAuthDenied(anon.status), true)
  })
  test('a request-drifted anon 403 (another body) or a 5xx anon arm never controls', () => {
    const tp = doc.c84Pins.find(p => p.id === 'json-403-anon-control-clean-twin')!
    const mutate = (m: (t: Ex) => Ex): ResourceScopedRbacInput => ({
      ...tp.input,
      transcript: tp.input.transcript.map(t => (t.exchangeId === 'anon' ? m({ ...t }) : t)),
    })
    const drift = mutate(t => ({
      ...t,
      requestBody: '{"title":"other"}',
      requestJson: { title: 'other' },
    }))
    assert.equal(evaluateResourceScopedRbac(drift).rejectedBy, 'anon_denial_unbound')
    const err = mutate(t => ({ ...t, status: 503 }))
    assert.equal(evaluateResourceScopedRbac(err).rejectedBy, 'anon_denial_unbound')
  })
  test('R3-05 review2: a comma-folded Content-Type on a 403 anon control never matches the JSON probe', () => {
    const tp = doc.c84Pins.find(p => p.id === 'json-403-anon-control-clean-twin')!
    const withCt = (ct: string): ResourceScopedRbacInput => ({
      ...tp.input,
      transcript: tp.input.transcript.map(t =>
        t.exchangeId === 'anon'
          ? {
              ...t,
              responseHeaders: { 'content-type': ct },
              responseBody: '<html><body>Access check</body></html>',
              responseJson: undefined,
            }
          : t.exchangeId === 'probe'
            ? { ...t, responseHeaders: { 'content-type': 'application/json; charset=utf-8' } }
            : t,
      ),
    })
    assert.equal(
      evaluateResourceScopedRbac(withCt('application/json; charset=utf-8, text/html')).rejectedBy,
      'anon_denial_unbound',
    )
    assert.equal(
      evaluateResourceScopedRbac(withCt('application/json; charset=utf-8')).confirmed,
      true,
    )
  })
})

describe('field_scope_rls: a wire-denied mask answers in the privileged read media type', () => {
  const C = 'kovo_c84w2_9f3c1e7b5a2d4c86e0'
  const OBJ = 'emp-42'
  const Q = 'query Emp { employee(id: "emp-42") { id __typename name salary } }'
  const NESTED = 'query Team { team(id: "t-1") { id members { id __typename pay: salary } } }'
  const node = (salary: unknown) => ({ id: OBJ, __typename: 'Employee', name: 'Alice', salary })
  const JSON_CT = { 'content-type': 'application/json' }
  const gql = (
    id: string,
    seq: number,
    persona: string,
    query: string,
    status: number,
    res: unknown,
    extra: Partial<Ex> = {},
  ): Ex => ({
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method: 'POST',
    pathAndQuery: '/graphql',
    actorPersona: persona,
    // A whole-record 403 masks a field only for a cross-tenant reader.
    tenant: persona === 'bob' ? 'org-b' : 'org-a',
    role: 'member',
    status,
    requestHeaders: { authorization: `Bearer tok-${persona}`, 'content-type': 'application/json' },
    requestBody: JSON.stringify({ query }),
    requestJson: { query },
    responseHeaders: JSON_CT,
    responseBody: JSON.stringify(res),
    responseJson: res,
    ...extra,
  })
  const mask403 = (id: string, seq: number, html: boolean): Ex =>
    html
      ? gql(id, seq, 'bob', Q, 403, null, {
          responseHeaders: { 'content-type': 'text/html' },
          responseBody: '<html><body>Access check</body></html>',
          responseJson: undefined,
        })
      : gql(id, seq, 'bob', Q, 403, { error: 'forbidden' })
  const run = (html: boolean, sameTenant = false) => {
    const exchanges = [
      gql('mint', 1, 'alice', `mutation { setSalary(id: "emp-42", salary: "${C}") { id } }`, 200, {
        data: { setSalary: { id: OBJ } },
      }),
      gql('priv', 2, 'hr-admin', Q, 200, { data: { employee: node(C) } }),
      mask403('m1', 3, html),
      gql('bypass', 4, 'bob', NESTED, 200, {
        data: { team: { id: 't-1', members: [{ id: OBJ, __typename: 'Employee', pay: C }] } },
      }),
      mask403('m2', 5, html),
    ].map(x => (sameTenant ? { ...x, tenant: 'org-a' } : x))
    const mint: MintedCanaryInput = {
      value: C,
      tenant: 'org-a',
      persona: 'alice',
      mintExchangeId: 'mint',
      mintSeq: 1,
      objectId: OBJ,
    }
    const claim: FieldScopeRlsClaim = {
      canary: C,
      objectId: OBJ,
      fieldPath: 'salary',
      privilegedExchangeId: 'priv',
      witnessExchangeId: 'bypass',
    }
    return evaluateFieldScopeRls({
      graph: buildEvidenceFactGraph({
        exchanges: withAnonControl(exchanges, 'bypass'),
        mintedCanaries: [mint],
      }),
      claim,
    })
  }
  test('clean twin: cross-tenant JSON 403 masks deny the record, so the policy stays open', () => {
    const v = run(false)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  test('clean twin: the same JSON 403 masks inside one tenant deny the record, not the field', () => {
    const v = run(false, true)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'mask_record_denied_ambiguous')
  })
  test('FP: HTML edge-challenge 403 masks are no field policy (mask_not_policy)', () => {
    const v = run(true)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'mask_not_policy')
  })
  test('R3-05 review2: a comma-folded Content-Type on a 403 mask never matches the privileged media type', () => {
    const runCt = (maskCt: string) => {
      const exchanges = [
        gql(
          'mint',
          1,
          'alice',
          `mutation { setSalary(id: "emp-42", salary: "${C}") { id } }`,
          200,
          {
            data: { setSalary: { id: OBJ } },
          },
        ),
        gql(
          'priv',
          2,
          'hr-admin',
          Q,
          200,
          { data: { employee: node(C) } },
          {
            responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
          },
        ),
        gql('m1', 3, 'bob', Q, 403, null, {
          responseHeaders: { 'content-type': maskCt },
          responseBody: '<html><body>Access check</body></html>',
          responseJson: undefined,
        }),
        gql('bypass', 4, 'bob', NESTED, 200, {
          data: { team: { id: 't-1', members: [{ id: OBJ, __typename: 'Employee', pay: C }] } },
        }),
        gql('m2', 5, 'bob', Q, 403, null, {
          responseHeaders: { 'content-type': maskCt },
          responseBody: '<html><body>Access check</body></html>',
          responseJson: undefined,
        }),
      ]
      return evaluateFieldScopeRls({
        graph: buildEvidenceFactGraph({
          exchanges: withAnonControl(exchanges, 'bypass'),
          mintedCanaries: [
            {
              value: C,
              tenant: 'org-a',
              persona: 'alice',
              mintExchangeId: 'mint',
              mintSeq: 1,
              objectId: OBJ,
            },
          ],
        }),
        claim: {
          canary: C,
          objectId: OBJ,
          fieldPath: 'salary',
          privilegedExchangeId: 'priv',
          witnessExchangeId: 'bypass',
        },
      })
    }
    const folded = runCt('application/json; charset=utf-8, text/html')
    assert.equal(folded.confirmed, false)
    assert.equal(folded.rejectedBy, 'mask_not_policy')
    // The unfolded media type is the record's own refusal, which reaches the last check.
    assert.equal(runCt('application/json; charset=utf-8').rejectedBy, 'effect_policy_open')
  })
})

describe('identity_binding: binding and control arms read through the sealed outcome', () => {
  const doc = corpus<{
    identityBinding: {
      cases: {
        id: string
        expected: { confirmed: boolean }
        claim: IdentityBindingClaim
        mintedCanaries: MintedCanaryInput[]
        exchanges: Ex[]
      }[]
    }
  }>('r305-c55k2-rolling-session-follow-fp')
  const tp = doc.identityBinding.cases.find(
    c => c.id === 'tp-rotated-session-displaces-attacker-self-root',
  )!
  const run = (m: (e: Ex) => Ex = e => e) => {
    const graph = buildEvidenceFactGraph({
      exchanges: tp.exchanges.map(e => m({ ...e })),
      mintedCanaries: tp.mintedCanaries,
    })
    return evaluateIdentityBindingOracle({ graph, claim: tp.claim })
  }
  test('clean twin: the REST binding answered 200 confirms', () => {
    const v = run()
    assert.equal(v.confirmed, true, v.reason)
  })
  test('FP: a 200 binding whose envelope is a typed denial never answered the binding', () => {
    const denied = { error: { code: 'FORBIDDEN' } }
    const v = run(e =>
      e.exchangeId === 'bind'
        ? { ...e, responseBody: JSON.stringify(denied), responseJson: denied }
        : e,
    )
    assert.equal(isHttpAuthDenied(200), false)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'binding_not_successful')
  })
  test('FP: a 200 binding whose envelope is an untyped error never answered the binding', () => {
    const v = run(e =>
      e.exchangeId === 'bind'
        ? { ...e, responseBody: '{"error":"internal"}', responseJson: { error: 'internal' } }
        : e,
    )
    assert.equal(v.confirmed, false)
  })
  test('R3-05 review pin: an unbanded-status victim read is never inert (consent veto holds)', () => {
    const pin = corpus<{ side: string; expected: { confirmed: boolean } } & typeof doc>(
      'r305-c84-w2-review-unbanded-redirect-consent-fp',
    )
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    for (const c of pin.identityBinding.cases as ((typeof doc.identityBinding.cases)[number] & {
      expected: { rejectedBy?: string }
    })[]) {
      const graph = buildEvidenceFactGraph({
        exchanges: c.exchanges,
        mintedCanaries: c.mintedCanaries,
      })
      const v = evaluateIdentityBindingOracle({ graph, claim: c.claim })
      assert.equal(v.confirmed, c.expected.confirmed, `${c.id}: ${v.rejectedBy} ${v.reason}`)
      if (c.expected.rejectedBy) assert.equal(v.rejectedBy, c.expected.rejectedBy, c.id)
    }
  })
  test('R3-05 review2 pin: a host-minted write with an unbanded or 3xx status never skips the untraced-consent scan', () => {
    const pin = corpus<{ side: string; expected: { confirmed: boolean } } & typeof doc>(
      'r305-c84-w2-review2-mint-consent-folded-ct-fp',
    )
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    for (const c of pin.identityBinding.cases as ((typeof doc.identityBinding.cases)[number] & {
      expected: { rejectedBy?: string }
    })[]) {
      const graph = buildEvidenceFactGraph({
        exchanges: c.exchanges,
        mintedCanaries: c.mintedCanaries,
      })
      const v = evaluateIdentityBindingOracle({ graph, claim: c.claim })
      assert.equal(v.confirmed, c.expected.confirmed, `${c.id}: ${v.rejectedBy} ${v.reason}`)
      if (c.expected.rejectedBy) assert.equal(v.rejectedBy, c.expected.rejectedBy, c.id)
    }
  })
})

describe('temporal_revocation: the pre-grant refusal is typed and differs in kind from the anon control', () => {
  const T = 'https://app.target.test'
  const xch = (
    id: string,
    seq: number,
    path: string,
    status: number,
    o: Partial<WitnessedWireExchange> = {},
  ): WitnessedWireExchange => ({
    witness: id,
    seq,
    origin: T,
    method: 'GET',
    path,
    status,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })
  /** 2B-4: the causal kernel settles the pin (the legacy oracle is deleted). */
  const evaluateTemporalRevocation = (i: TemporalRevocationInput) =>
    settleLegacyTemporalPin('rbac-rls-typed', i)
  const member = {
    principal: 'member',
    credentialFingerprint: 'fp-member',
    requestHeaders: { cookie: 'sid=member-session' },
  }
  const owner = {
    principal: 'owner',
    credentialFingerprint: 'fp-owner',
    requestHeaders: { cookie: 'sid=owner-session' },
  }
  const DENIED = '{"error":"denied"}'
  const LINKS =
    '{"links":[{"url":"https://owner-only.example/roadmap-q3","name":"Owner roadmap draft"}]}'
  const COLLECTION =
    '{"collection":{"id":7,"name":"Owner research","links":["https://owner-only.example/roadmap-q3"]}}'
  const L = '/api/links?collection=7'
  const C = '/api/collections/7'
  const input = (preStatus: number, anonStatus: number): TemporalRevocationInput => ({
    mode: 'same_surface_reuse',
    revocationKind: 'grant_revoke',
    revokedCredentialFingerprint: 'fp-member',
    preGrantControl: xch('pre', 1, L, preStatus, { ...member, responseBody: DENIED }),
    anonControl: xch('anon', 2, L, anonStatus, { responseBody: DENIED }),
    grantEvent: xch('grant', 3, `${C}/members`, 201, {
      ...owner,
      method: 'POST',
      requestBody: '{"user":"member"}',
      responseBody: '{"member":"member"}',
    }),
    baselineAuthRead: xch('base', 4, L, 200, { ...member, responseBody: LINKS }),
    revocationEffect: {
      before: xch('eb', 5, C, 200, { ...member, responseBody: COLLECTION }),
      after: xch('ea', 7, C, 404, { ...member, responseBody: DENIED }),
    },
    revocationEvent: xch('rev', 6, `${C}/members/member`, 204, { ...owner, method: 'DELETE' }),
    postRevokeReplay: xch('replay', 8, L, 200, { ...member, responseBody: LINKS }),
  })
  // 2B-4 recall gap: a grant whose controls all pass is still refused by the causal evaluator, which never credits a
  // read replay standing on a revoked access grant (`read_replay_unrevoked`).
  test('clean twin: an authenticated 403 before the grant, anon 401, passes every grant control', () => {
    assert.equal(evaluateTemporalRevocation(input(403, 401)).rejectedBy, 'read_replay_unrevoked')
  })
  test('FP: a pre-grant 403 beside an anon 403 is the anonymous refusal, not an ungranted one', () => {
    const v = evaluateTemporalRevocation(input(403, 403))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'pre_grant_control_not_refused')
  })
  test('a not-found anon control stays inconclusive beside a not-found pre-grant refusal', () => {
    assert.equal(
      evaluateTemporalRevocation(input(404, 410)).rejectedBy,
      'anon_control_inconclusive',
    )
    assert.equal(evaluateTemporalRevocation(input(404, 401)).rejectedBy, 'read_replay_unrevoked')
  })
  test('a 410 or 401 pre-grant refusal never controls', () => {
    for (const pre of [410, 401])
      assert.equal(
        evaluateTemporalRevocation(input(pre, 403)).rejectedBy,
        'pre_grant_control_not_refused',
      )
  })
})

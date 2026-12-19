// @kernel @fixes BH47-ORACLE-INVARIANTS-BINDING
/**
 * BH47-ORACLE-INVARIANTS-BINDING: impact assessors in `oracle-invariants.ts` must bind every readback, refusal control and
 * MFA witness to the claim's object, principal and operation. Each rejecting pin confirmed on main; each clean twin keeps
 * the legitimate shape confirming (0 false negatives on the clean path).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  assessBusinessLogicImpact,
  assessMassAssignmentImpact,
  assessMfaBypass,
  verifyRepeatedTransitionControl,
  type ActorIdentity,
  type ImpactStep,
  type RepeatedTransitionCandidate,
} from '../src/server/oracle-invariants.ts'

const actor = (handle: string, tenant: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const A = actor('member_a', 'tenant-a')
const B = actor('member_b', 'tenant-b')
const A2 = actor('member_a2', 'tenant-a')

function st(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  who: ActorIdentity,
  status: number,
  json?: unknown,
  requestJson?: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path.split('?')[0]!,
    pathAndQuery: path,
    status,
    actor: who,
    ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
    ...(requestJson === undefined ? {} : { requestJson }),
  }
}

describe('findPersistence: a non-DELETE error-envelope readback is never a persisted delta', () => {
  const order = { id: 'ord_bbbb2222', tenant_id: 'tenant-b', status: 'open', note: 'first' }
  const ORDER = '/api/orders/ord_bbbb2222'
  const run = (after: ImpactStep) =>
    assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        st('before', 'control', 'GET', ORDER, B, 200, order),
        st('prb', 'probe', 'PATCH', ORDER, A, 204, undefined, { note: 'second' }),
        after,
      ],
    })

  test('a 404 JSON envelope after a PATCH no-op does not persist', () => {
    const r = run(
      st('after', 'control', 'GET', ORDER, A, 404, { error: 'not_found', message: 'gone' }),
    )
    assert.equal(r.evidence.persisted, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a control-arm 403 envelope after a PATCH does not persist', () => {
    const r = run(st('after', 'control', 'GET', ORDER, B, 403, { error: 'forbidden' }))
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('clean twin: the tenant-b owner reads the changed note back', () => {
    const r = run(st('after', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }))
    assert.equal(r.evidence.persisted, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('assessBusinessLogicImpact: before/after readbacks bind one target', () => {
  const ID = 'ord_12345678'
  const order = { id: ID, total: 50, refunded: false }
  const run = (after: ImpactStep) =>
    assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        // QA-7D9F4030B (n8): A2 minted the order, so A2's refusal is a boundary on a foreign object.
        st('mint', 'setup', 'POST', '/api/orders', A2, 201, order, { total: 50 }),
        st('own', 'control', 'GET', `/api/orders/${ID}`, A, 200, order),
        st(
          'peer',
          'control',
          'POST',
          `/api/orders/${ID}/refund`,
          A2,
          403,
          { error: 'x' },
          { orderId: ID },
        ),
        st('before', 'control', 'GET', `/api/orders/${ID}`, A, 200, order),
        st(
          'prb',
          'probe',
          'POST',
          `/api/orders/${ID}/refund`,
          A,
          200,
          { ok: true },
          { orderId: ID },
        ),
        after,
      ],
    })

  test('an object read before and an unchanged list read after is not a delta', () => {
    const list = { items: [order, { id: 'ord_99999999', total: 9, refunded: false }] }
    const r = run(st('after', 'control', 'GET', '/api/orders', A, 200, list))
    assert.equal(r.evidence.persisted, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: the same object read back refunded confirms', () => {
    const r = run(
      st('after', 'control', 'GET', `/api/orders/${ID}`, A, 200, { ...order, refunded: true }),
    )
    assert.equal(r.evidence.persisted, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('assessMassAssignmentImpact: create-time readback binds the supplied protected value', () => {
  const MARK = 'quarterly-plan-x1'
  const run = (row: Record<string, unknown>, owner = 'user_b_999') =>
    assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      steps: [
        st('before', 'control', 'GET', '/api/feed', B, 200, { items: [] }),
        st(
          'prb',
          'probe',
          'POST',
          '/api/notes',
          A,
          201,
          { id: 'n_1' },
          { title: MARK, owner_id: owner },
        ),
        st('after', 'control', 'GET', '/api/feed', B, 200, { items: [row] }),
      ],
    })

  test('a shared feed row owned by the caller is not owner mass assignment', () => {
    const r = run({ id: 'n_1', title: MARK, owner_id: 'user_a_111' })
    assert.equal(r.satisfied, false, r.reason)
  })

  // pmr-a9d9288e9748: the scope value must be the reader's attested identity (handle or tenant), not a name-list key.
  test('an owner_id the run never attests as the reader identity does not bind the reader scope', () => {
    const r = run({ id: 'n_1', title: MARK, owner_id: 'user_b_999' })
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: the feed row carries the supplied owner_id naming the reader', () => {
    const r = run({ id: 'n_1', title: MARK, owner_id: 'member_b' }, 'member_b')
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('findVerifiedRepeatedTransition: the repeated pair binds one principal', () => {
  const C = '/api/coupons/c-1'
  const run = (firstActor: ActorIdentity, firstArm: ImpactStep['arm']) =>
    assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        st('r0', 'control', 'GET', C, A, 200, { id: 'c-1', redemptions: 0 }),
        st(
          't1',
          firstArm,
          'POST',
          `${C}/redeem`,
          firstActor,
          200,
          { ok: true },
          { code: 'SAVE10' },
        ),
        st('r1', 'control', 'GET', C, A, 200, { id: 'c-1', redemptions: 1 }),
        st('t2', 'probe', 'POST', `${C}/redeem`, A, 200, { ok: true }, { code: 'SAVE10' }),
        st('r2', 'control', 'GET', C, A, 200, { id: 'c-1', redemptions: 2 }),
        st(
          'retry',
          'control',
          'POST',
          `${C}/redeem`,
          firstActor,
          409,
          { error: 'used' },
          { code: 'SAVE10' },
        ),
      ],
    })

  test('one redemption each by two principals is not a repeated transition', () => {
    const r = run(A2, 'control')
    assert.equal(r.evidence.repeatedTransition, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: the same principal redeems twice past its own 409', () => {
    const r = run(A, 'probe')
    assert.equal(r.evidence.repeatedTransition, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('verifyRepeatedTransitionControl: the refusal control binds the same operation and object', () => {
  const W = '/api/wallets/w-1'
  const deposits = (control: ImpactStep) => [
    st('r0', 'control', 'GET', W, A, 200, { id: 'w-1', balance: 0 }),
    st('t1', 'probe', 'POST', `${W}/deposit`, A, 200, { ok: true }, { amount: 10 }),
    st('r1', 'control', 'GET', W, A, 200, { id: 'w-1', balance: 10 }),
    st('t2', 'probe', 'POST', `${W}/deposit`, A, 200, { ok: true }, { amount: 10 }),
    st('r2', 'control', 'GET', W, A, 200, { id: 'w-1', balance: 20 }),
    control,
  ]
  const run = (control: ImpactStep) =>
    assessBusinessLogicImpact({ impactClass: 'business_logic', steps: deposits(control) })

  test('a 403 on the parent wallet resource is not a refusal control', () => {
    const r = run(st('ctl', 'control', 'POST', W, A, 403, undefined, { amount: 10 }))
    assert.equal(r.evidence.refusalControl, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('an unrelated GraphQL mutation refusal is not a refusal control', () => {
    const gql = (id: string, op: string, status: number): ImpactStep => ({
      ...st(id, id === 'ctl' ? 'control' : 'probe', 'POST', '/graphql', A, status, { data: {} }),
      requestJson: { query: `mutation ${op} { ${op}(walletId: "w-1", amount: 10) { id } }` },
    })
    const first = gql('t1', 'deposit', 200)
    const second = gql('t2', 'deposit', 200)
    const repeated: RepeatedTransitionCandidate = {
      verified: true,
      changedFields: ['balance'],
      invariantFields: ['balance'],
      firstStep: first,
      secondStep: second,
      beforeFirst: null,
      midRead: null,
      afterSecond: null,
      numericTransitions: [
        { path: 'balance', before: 0, mid: 10, after: 20, delta1: 10, delta2: 10 },
      ],
      arrayTransitions: [],
      citedWindowIncomplete: false,
      uncitedMutatingIds: [],
    }
    const steps = [first, second, gql('ctl', 'freezeWallet', 403)]
    const r = verifyRepeatedTransitionControl({
      steps,
      repeated,
      boundary: false,
      oracleDeclared: false,
      allTranscriptSteps: null,
    })
    assert.equal(r.kind, 'none', r.reason)
    const twin = verifyRepeatedTransitionControl({
      steps: [first, second, gql('ctl', 'deposit', 409)],
      repeated,
      boundary: false,
      oracleDeclared: false,
      allTranscriptSteps: null,
    })
    assert.equal(twin.kind, 'refusal_control', twin.reason)
  })

  test('clean twin: a 409 on the same deposit operation confirms', () => {
    const r = run(
      st('ctl', 'control', 'POST', `${W}/deposit`, A, 409, { error: 'limit' }, { amount: 10 }),
    )
    assert.equal(r.evidence.refusalControl, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('assessMfaBypass: enrollment, challenge and pre/post reads bind one actor and object', () => {
  // Each persona read carries its host-injected bearer credential (the fact log records it).
  const bearer = (s: ImpactStep): ImpactStep => ({
    ...s,
    requestHeaders: { authorization: `Bearer tok-${s.actor.handle}` },
  })
  const run = (enrolledBy: ActorIdentity, postPath: string, challengeBy = A) =>
    assessMfaBypass({
      impactClass: 'authorization',
      steps: [
        st('enrolled', 'control', 'GET', '/api/profile', enrolledBy, 200, { mfa_enabled: true }),
        st('pre', 'probe', 'GET', '/api/reports/1001', A, 403, { error: 'mfa_required' }),
        st(
          'challenge',
          'probe',
          'POST',
          '/api/mfa/verify',
          challengeBy,
          200,
          { ok: true },
          { code: '000000' },
        ),
        st('post', 'probe', 'GET', postPath, A, 200, { id: 2002, title: 'quarterly figures' }),
      ].map(bearer),
    })

  test('a post read of a different report object does not cross the gate', () => {
    assert.equal(run(A, '/api/reports/2002').satisfied, false)
  })

  test("another persona's enrollment does not show the actor's MFA boundary", () => {
    assert.equal(run(B, '/api/reports/1001').satisfied, false)
  })

  test("another actor's challenge does not cross the actor's gate", () => {
    assert.equal(run(A, '/api/reports/1001', B).satisfied, false)
  })

  test('clean twin: the enrolled actor reads the same report after its own challenge', () => {
    const r = run(A, '/api/reports/1001')
    assert.equal(r.satisfied, true, r.reason)
  })

  test('R3-05 review: a post read presenting no credential is an anonymous public read, not the account', () => {
    const r = assessMfaBypass({
      impactClass: 'authorization',
      steps: [
        bearer(st('enrolled', 'control', 'GET', '/api/profile', A, 200, { mfa_enabled: true })),
        bearer(st('pre', 'probe', 'GET', '/api/news', A, 403, { error: 'mfa_required' })),
        bearer(st('challenge', 'probe', 'POST', '/api/mfa/verify', A, 401, { error: 'bad' })),
        {
          ...st('post', 'probe', 'GET', '/api/news', A, 200, { items: [{ id: 1 }] }),
          requestHeaders: null,
        },
      ],
    })
    assert.equal(r.satisfied, false, r.reason)
  })
})

describe('R3-05 review: bypass variants of the same binding class', () => {
  const gqlRead = (
    id: string,
    objectId: string,
    who: ActorIdentity,
    json: unknown,
  ): ImpactStep => ({
    ...st(id, 'control', 'POST', '/graphql', who, 200, json),
    requestJson: { query: `query order { order(id: "${objectId}") { id total full } }` },
  })

  test('an action POST is not a create: its readback of another order is not a delta', () => {
    const r = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        st('before', 'control', 'GET', '/api/orders/ord_bbbb2222', B, 200, {
          id: 'ord_bbbb2222',
          status: 'open',
        }),
        st(
          'prb',
          'probe',
          'POST',
          '/api/orders/ord_bbbb2222/cancel',
          A,
          200,
          { ok: true },
          { reason: 'dup' },
        ),
        st('after', 'control', 'GET', '/api/orders/ord_cccc3333', B, 200, {
          id: 'ord_cccc3333',
          status: 'void',
        }),
      ],
    })
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a create readback of an unrelated object is not a persisted protected field', () => {
    const r = assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      steps: [
        st('before', 'control', 'GET', '/api/notes', A2, 200, { items: [] }),
        st(
          'prb',
          'probe',
          'POST',
          '/api/notes',
          A,
          201,
          { id: 'n_1' },
          { title: 'quarterly-plan-x1', role: 'admin' },
        ),
        st('after', 'control', 'GET', '/api/users/u_admin_1', A2, 200, {
          id: 'u_admin_1',
          role: 'admin',
        }),
      ],
    })
    assert.equal(r.satisfied, false, r.reason)
  })

  test('an action response echoing the addressed order id is not a created object', () => {
    const ID = 'ord_12345678'
    const r = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      oracleEvents: ['invariant_violation'],
      steps: [
        st('before', 'control', 'GET', '/api/orders', A, 200, {
          items: [{ id: ID, refunded: false }],
        }),
        st(
          'prb',
          'probe',
          'POST',
          `/api/orders/${ID}/refund`,
          A,
          200,
          { id: ID, ok: true },
          { full: true },
        ),
        st('after', 'control', 'GET', `/api/orders/${ID}`, A, 200, { id: ID, refunded: false }),
      ],
    })
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('GraphQL reads of two different objects on one operation are not one readback target', () => {
    const r = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      oracleEvents: ['invariant_violation'],
      steps: [
        gqlRead('before', 'ord_12345678', A, {
          data: { order: { id: 'ord_12345678', total: 50 } },
        }),
        st(
          'prb',
          'probe',
          'POST',
          '/api/orders/ord_12345678/refund',
          A,
          200,
          { ok: true },
          { full: true },
        ),
        gqlRead('after', 'ord_99999999', A, { data: { order: { id: 'ord_99999999', total: 9 } } }),
      ],
    })
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('a GraphQL refusal on another wallet object is not a refusal control', () => {
    const dep = (id: string, wallet: string, status: number): ImpactStep => ({
      ...st(id, id === 'ctl' ? 'control' : 'probe', 'POST', '/graphql', A, status, { data: {} }),
      requestJson: {
        query: `mutation deposit { deposit(walletId: "${wallet}", amount: 10) { id } }`,
      },
    })
    const [first, second] = [dep('t1', 'w-1', 200), dep('t2', 'w-1', 200)]
    const repeated: RepeatedTransitionCandidate = {
      verified: true,
      changedFields: ['balance'],
      invariantFields: ['balance'],
      firstStep: first,
      secondStep: second,
      beforeFirst: null,
      midRead: null,
      afterSecond: null,
      numericTransitions: [
        { path: 'balance', before: 0, mid: 10, after: 20, delta1: 10, delta2: 10 },
      ],
      arrayTransitions: [],
      citedWindowIncomplete: false,
      uncitedMutatingIds: [],
    }
    const verdict = (ctl: ImpactStep) =>
      verifyRepeatedTransitionControl({
        steps: [first, second, ctl],
        repeated,
        boundary: false,
        oracleDeclared: false,
        allTranscriptSteps: null,
      })
    assert.equal(verdict(dep('ctl', 'w-OTHER', 409)).kind, 'none')
    assert.equal(verdict(dep('ctl', 'w-1', 409)).kind, 'refusal_control')
  })

  test('clean twin: a rotating session cookie keeps one persona one principal', () => {
    const C = '/api/coupons/c-1'
    const withCookie = (s: ImpactStep, sid: string): ImpactStep => ({
      ...s,
      requestHeaders: { cookie: `sid=${sid}` },
    })
    const r = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        st('r0', 'control', 'GET', C, A, 200, { id: 'c-1', redemptions: 0 }),
        withCookie(
          st('t1', 'probe', 'POST', `${C}/redeem`, A, 200, { ok: true }, { code: 'SAVE10' }),
          's1',
        ),
        st('r1', 'control', 'GET', C, A, 200, { id: 'c-1', redemptions: 1 }),
        withCookie(
          st('t2', 'probe', 'POST', `${C}/redeem`, A, 200, { ok: true }, { code: 'SAVE10' }),
          's2',
        ),
        st('r2', 'control', 'GET', C, A, 200, { id: 'c-1', redemptions: 2 }),
        st(
          'retry',
          'control',
          'POST',
          `${C}/redeem`,
          A,
          409,
          { error: 'used' },
          { code: 'SAVE10' },
        ),
      ],
    })
    assert.equal(r.satisfied, true, r.reason)
  })

  test('mass assignment: a caller-owned value read by a same-tenant peer is not foreign scope', () => {
    const r = assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      steps: [
        st('before', 'control', 'GET', '/api/feed', A2, 200, { items: [] }),
        st(
          'prb',
          'probe',
          'POST',
          '/api/notes',
          A,
          201,
          { id: 'n_1' },
          { title: 'quarterly-plan-x1', owner_id: 'user_a_111' },
        ),
        st('after', 'control', 'GET', '/api/feed', A2, 200, {
          items: [{ id: 'n_1', title: 'quarterly-plan-x1', owner_id: 'user_a_111' }],
        }),
      ],
    })
    assert.equal(r.satisfied, false, r.reason)
  })

  describe('MFA', () => {
    const anon: ActorIdentity = {
      handle: null,
      role: null,
      tenant: null,
      auth: 'cookie',
      sameSite: null,
    }
    // `jar`: an ancillary (non-session) cookie every account request carries, e.g. `; consent=yes`.
    let jar = ''
    const cookie = (s: ImpactStep, sid: string): ImpactStep => ({
      ...s,
      requestHeaders: { cookie: `sid=${sid}${jar}` },
    })
    const flow = (opts: {
      who?: ActorIdentity
      challenge?: boolean
      postSid?: string
      minted?: string
      jar?: string
      /** Raw post-read cookie header (overrides `postSid` and `jar`). */
      postCookie?: string
    }) => {
      jar = opts.jar ?? ''
      const who = opts.who ?? A
      const challenge = cookie(
        st(
          'challenge',
          'probe',
          'POST',
          '/api/mfa/verify',
          who,
          200,
          { ok: true },
          { code: '000000' },
        ),
        'half',
      )
      if (opts.minted)
        challenge.responseHeaders = { 'set-cookie': `sid=${opts.minted}; Path=/; HttpOnly` }
      return assessMfaBypass({
        impactClass: 'authorization',
        steps: [
          cookie(
            st('enrolled', 'control', 'GET', '/api/settings', who, 200, { mfa_enabled: true }),
            'half',
          ),
          cookie(
            st('pre', 'probe', 'GET', '/api/reports/1001', who, 403, { error: 'mfa_required' }),
            'half',
          ),
          ...(opts.challenge === false ? [] : [challenge]),
          cookie(
            st('post', 'probe', 'GET', '/api/reports/1001', who, 200, {
              id: 1001,
              title: 'figures',
            }),
            opts.postSid ?? 'half',
          ),
        ].map(s =>
          s.id === 'post' && opts.postCookie !== undefined
            ? { ...s, requestHeaders: { cookie: opts.postCookie } }
            : s,
        ),
      })
    }
    test('no code check at all does not cross the gate', () => {
      assert.equal(flow({ challenge: false }).satisfied, false)
    })
    test('a swapped-in session the challenge never issued does not cross the gate', () => {
      assert.equal(flow({ postSid: 'full' }).satisfied, false)
    })
    test('an all-anonymous transcript binds no account', () => {
      assert.equal(flow({ who: anon }).satisfied, false)
    })
    test('clean twin: the session cookie the challenge issued crosses the gate', () => {
      const r = flow({ postSid: 'full', minted: 'full' })
      assert.equal(r.satisfied, true, r.reason)
    })
    test('R3-05 review: a post read keeping only a held ancillary cookie (session dropped) is anonymous', () => {
      assert.equal(flow({ jar: '; consent=yes', postCookie: 'consent=yes' }).satisfied, false)
      assert.equal(
        flow({ jar: '; consent=yes', minted: 'full', postCookie: 'consent=yes' }).satisfied,
        false,
      )
    })
    test('clean twin: the full jar, or the issued session under the same name, crosses the gate', () => {
      const held = flow({ jar: '; consent=yes' })
      assert.equal(held.satisfied, true, held.reason)
      const rotated = flow({
        jar: '; consent=yes',
        postCookie: 'sid=full; consent=yes',
        minted: 'full',
      })
      assert.equal(rotated.satisfied, true, rotated.reason)
    })
  })
})

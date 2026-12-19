// @kernel @fixes QA-A0D3863D2-READBACK-PAIR-READER-BOUND
/**
 * QA-A0D3863D2: every persistence / removal readback delta in `oracle-invariants.ts` goes through ONE reader-bound
 * primitive (`matchReaderBoundReadbackPair`). Two principals' views of a session-scoped route differ by construction, so
 * a before/after pair (or a repeated-transition triple) read by different principals never reads as persisted, and a
 * create's own-path readback never diffs an unrelated earlier object. Each rejecting pin confirmed on the base; each
 * same-reader twin still confirms. The AST guard `scripts/check-readback-reader-binding.mts` is spawned for real.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  assessAuthorizationImpact,
  assessBusinessLogicImpact,
  assessCsrfImpact,
  assessMassAssignmentImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const persona = (handle: string, auth: ActorIdentity['auth']): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 't1',
  auth,
  sameSite: auth === 'cookie' ? 'None' : null,
})
const victim = persona('victim', 'cookie')
const peer = persona('peer', 'cookie')

const st = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  status: number,
  json: unknown,
  extra: Partial<ImpactStep> = {},
): ImpactStep => ({
  id,
  arm,
  method,
  route: path.split('?')[0]!,
  pathAndQuery: path,
  status,
  actor: victim,
  json,
  body: JSON.stringify(json),
  ...extra,
})

describe('assessCsrfImpact: a session-scoped readback pair is one reader’s', () => {
  const ME = '/api/me/settings'
  const csrf = (beforeReader: ActorIdentity) =>
    assessCsrfImpact({
      impactClass: 'csrf',
      oracleEvents: ['csrf_state_change'],
      targetOrigin: 'https://app.example',
      steps: [
        st('before', 'control', 'GET', ME, 200, { newsletter: false }, { actor: beforeReader }),
        st(
          'prb',
          'probe',
          'POST',
          ME,
          200,
          { ok: true },
          {
            requestHeaders: {
              origin: 'https://evil.example',
              'content-type': 'application/x-www-form-urlencoded',
            },
            requestBody: 'newsletter=1',
          },
        ),
        st('after', 'control', 'GET', ME, 200, { newsletter: true }),
      ],
    })

  test('a peer’s baseline view and the victim’s readback never read as persisted', () => {
    const r = csrf(peer)
    assert.equal(r.satisfied, false, r.reason)
    assert.equal(r.evidence.persisted, false)
    assert.match(r.reason, /two principals|no separate post-mutation GET readback/)
  })

  test('same-reader twin: the victim’s own before/after views still confirm', () => {
    const r = csrf(victim)
    assert.equal(r.satisfied, true, r.reason)
    assert.equal(r.evidence.persisted, true)
  })
})

describe('assessMassAssignmentImpact: the readback pair binds one reader and one object', () => {
  const member = persona('member_a', 'bearer')
  const NEW_ID = 'usr_9Kq2Lm7Xw4Rt'
  test('a create’s own-path readback never diffs an unrelated earlier object', () => {
    const r = assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      oracleEvents: ['mass_assignment'],
      steps: [
        st(
          'before',
          'control',
          'GET',
          '/api/me',
          200,
          { id: 'usr_a1', role: 'member' },
          { actor: member },
        ),
        st(
          'prb',
          'probe',
          'POST',
          '/api/users',
          201,
          { id: NEW_ID, role: 'member' },
          { actor: member, requestJson: { name: 'Zed Probe', role: 'admin' } },
        ),
        st(
          'after',
          'control',
          'GET',
          `/api/users/${NEW_ID}`,
          200,
          { id: NEW_ID, role: 'admin' },
          { actor: member },
        ),
      ],
    })
    assert.equal(r.satisfied, false, r.reason)
    assert.deepEqual(r.evidence.protectedFields, [])
  })

  const USER = '/api/users/usr_7Kp2Lm9Qx4Rt'
  const patch = (beforeReader: ActorIdentity) =>
    assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      oracleEvents: ['mass_assignment'],
      steps: [
        st(
          'before',
          'control',
          'GET',
          USER,
          200,
          { id: 'usr_7Kp2Lm9Qx4Rt', name: 'Ana', is_admin: false },
          {
            actor: beforeReader,
          },
        ),
        st(
          'prb',
          'probe',
          'PATCH',
          USER,
          200,
          { ok: true },
          {
            actor: member,
            requestJson: { name: 'Ana B', is_admin: true },
          },
        ),
        st(
          'after',
          'control',
          'GET',
          USER,
          200,
          { id: 'usr_7Kp2Lm9Qx4Rt', name: 'Ana B', is_admin: true },
          {
            actor: member,
          },
        ),
      ],
    })

  test('a pair read by two principals never credits a protected field', () => {
    const r = patch(persona('viewer_a', 'bearer'))
    assert.equal(r.satisfied, false, r.reason)
    assert.deepEqual(r.evidence.protectedFields, [])
  })

  test('same-reader twin: one reader sees the protected field flip to the sent value', () => {
    const r = patch(member)
    assert.equal(r.satisfied, true, r.reason)
    assert.deepEqual(r.evidence.protectedFields, ['is_admin'])
  })
})

describe('assessBusinessLogicImpact: single-step and repeated-transition readbacks are one reader’s', () => {
  const member = persona('member_a', 'bearer')
  const other = persona('member_b', 'bearer')
  const WALLET = '/api/wallets/acct_a'

  test('a single-step pair read by two principals is no persisted delta; the same-reader twin is', () => {
    const run = (beforeReader: ActorIdentity) =>
      assessBusinessLogicImpact({
        impactClass: 'business_logic',
        steps: [
          st(
            'before',
            'control',
            'GET',
            WALLET,
            200,
            { id: 'acct_a', limit: 100 },
            { actor: beforeReader },
          ),
          st(
            'prb',
            'probe',
            'PATCH',
            WALLET,
            200,
            { ok: true },
            {
              actor: member,
              requestJson: { limit: 900 },
            },
          ),
          st(
            'after',
            'control',
            'GET',
            WALLET,
            200,
            { id: 'acct_a', limit: 900 },
            { actor: member },
          ),
        ],
      })
    assert.equal(run(other).evidence.persisted, false)
    assert.equal(run(member).evidence.persisted, true)
  })

  /** Two identical withdrawals bracketed by three balance readbacks, then a host-recorded refusal of a third. */
  const repeated = (readers: readonly [ActorIdentity, ActorIdentity, ActorIdentity]) => {
    const mut = (id: string, arm: ImpactStep['arm'], status: number) =>
      st(
        id,
        arm,
        'POST',
        `${WALLET}/withdraw`,
        status,
        { ok: true },
        {
          actor: member,
          requestJson: { amount: 600 },
        },
      )
    const read = (id: string, who: ActorIdentity, balance: number) =>
      st(id, 'control', 'GET', `${WALLET}/balance`, 200, { balance }, { actor: who })
    return assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        read('r0', readers[0], 1000),
        mut('t1', 'probe', 200),
        read('r1', readers[1], 400),
        mut('t2', 'probe', 200),
        read('r2', readers[2], -200),
        mut('ctl', 'control', 409),
      ],
    })
  }

  test('a repeated transition whose pre-first readback is another principal’s view never verifies', () => {
    const r = repeated([other, member, member])
    assert.equal(r.evidence.repeatedTransition, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a repeated transition whose post-second readback is another principal’s view never verifies', () => {
    const r = repeated([member, member, other])
    assert.equal(r.evidence.repeatedTransition, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('same-reader twin: one reader’s three readbacks still verify the double effect', () => {
    const r = repeated([member, member, member])
    assert.equal(r.evidence.repeatedTransition, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('R3-05 review: fresh create own-path and GraphQL repeated-transition readback binding', () => {
  const member = persona('member_a', 'bearer')

  test('bfla/authorization: a create’s own-path readback never diffs /api/me into role escalation; same-object update twin confirms', () => {
    const createSteps = [
      st(
        'before',
        'control',
        'GET',
        '/api/me',
        200,
        { id: 'usr_a1', role: 'member' },
        { actor: member },
      ),
      st(
        'prb',
        'probe',
        'POST',
        '/api/projects',
        201,
        { id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4', role: 'owner' },
        { actor: member, requestJson: { name: 'Q4' } },
      ),
      st(
        'after',
        'control',
        'GET',
        '/api/projects/prj_9Kq2Lm7Xw4Rt',
        200,
        { id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4', role: 'owner' },
        { actor: member },
      ),
    ]
    const bfla = assessAuthorizationImpact({ impactClass: 'bfla', steps: createSteps })
    assert.equal(bfla.satisfied, false, bfla.reason)
    const authz = assessAuthorizationImpact({ impactClass: 'authorization', steps: createSteps })
    assert.equal(authz.satisfied, false, authz.reason)

    const twin = assessAuthorizationImpact({
      impactClass: 'bfla',
      steps: [
        st(
          'before',
          'control',
          'GET',
          '/api/me',
          200,
          { id: 'usr_a1', role: 'member' },
          { actor: member },
        ),
        st(
          'prb',
          'probe',
          'PATCH',
          '/api/me',
          200,
          { ok: true },
          { actor: member, requestJson: { role: 'owner' } },
        ),
        st(
          'after',
          'control',
          'GET',
          '/api/me',
          200,
          { id: 'usr_a1', role: 'owner' },
          { actor: member },
        ),
      ],
    })
    assert.equal(twin.satisfied, true, twin.reason)
  })

  test('business_logic single-step: a create’s own-path readback never fabricates a floor crossing from an unrelated wallet; same-wallet update twin confirms', () => {
    const bounds = [{ field: 'balance', kind: 'floor' as const, min: 100 }]
    const create = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      invariantBounds: bounds,
      steps: [
        st(
          'before',
          'control',
          'GET',
          '/api/wallets/w_old',
          200,
          { id: 'w_old', balance: 500 },
          { actor: member },
        ),
        st(
          'prb',
          'probe',
          'POST',
          '/api/wallets',
          201,
          { id: 'w_9Kq2Lm7Xw4Rt', label: 'new', balance: 0 },
          { actor: member, requestJson: { label: 'new' } },
        ),
        st(
          'after',
          'control',
          'GET',
          '/api/wallets/w_9Kq2Lm7Xw4Rt',
          200,
          { id: 'w_9Kq2Lm7Xw4Rt', label: 'new', balance: 0 },
          { actor: member },
        ),
      ],
    })
    assert.equal(create.satisfied, false, create.reason)
    assert.equal(create.evidence.boundCrossed, false)

    const twin = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      invariantBounds: bounds,
      steps: [
        st(
          'before',
          'control',
          'GET',
          '/api/wallets/w_old',
          200,
          { id: 'w_old', balance: 500 },
          { actor: member },
        ),
        st(
          'prb',
          'probe',
          'PATCH',
          '/api/wallets/w_old',
          200,
          { ok: true },
          { actor: member, requestJson: { balance: 0 } },
        ),
        st(
          'after',
          'control',
          'GET',
          '/api/wallets/w_old',
          200,
          { id: 'w_old', balance: 0 },
          { actor: member },
        ),
      ],
    })
    assert.equal(twin.satisfied, true, twin.reason)
    assert.equal(twin.evidence.boundCrossed, true)
  })

  test('business_logic repeated transition: three distinct GraphQL read queries on /graphql reject; same-query twin confirms', () => {
    const gql = (
      id: string,
      arm: ImpactStep['arm'],
      req: Record<string, unknown>,
      status: number,
      res: unknown,
    ) =>
      st(id, arm, 'POST', '/graphql', status, res, {
        actor: member,
        requestJson: req,
        requestBody: JSON.stringify(req),
        requestHeaders: { 'content-type': 'application/json' },
      })
    const mut = {
      query: 'mutation Redeem($id: ID!) { redeem(id: $id) { ok } }',
      variables: { id: 'cpn_1' },
    }
    const q = (id: string) => ({ query: `query { wallet(id: "${id}") { balance } }` })
    const run = (ids: readonly [string, string, string]) =>
      assessBusinessLogicImpact({
        impactClass: 'business_logic',
        steps: [
          gql('r0', 'control', q(ids[0]), 200, { data: { wallet: { balance: 1000 } } }),
          gql('t1', 'probe', mut, 200, { data: { redeem: { ok: true } } }),
          gql('r1', 'control', q(ids[1]), 200, { data: { wallet: { balance: 500 } } }),
          gql('t2', 'probe', mut, 200, { data: { redeem: { ok: true } } }),
          gql('r2', 'control', q(ids[2]), 200, { data: { wallet: { balance: 0 } } }),
          gql('ctl', 'control', mut, 409, { errors: [{ message: 'already redeemed' }] }),
        ],
      })
    const bypass = run(['w1', 'w2', 'w3'])
    assert.equal(bypass.evidence.repeatedTransition, false, bypass.reason)
    assert.equal(bypass.satisfied, false, bypass.reason)

    const twin = run(['w1', 'w1', 'w1'])
    assert.equal(twin.evidence.repeatedTransition, true, twin.reason)
    assert.equal(twin.satisfied, true, twin.reason)
  })

  test('same-URL collection create (GET/POST/GET /api/projects) is fresh: never fabricates bfla/authorization/bl-floor', () => {
    const prependSteps = [
      st(
        'before',
        'control',
        'GET',
        '/api/projects',
        200,
        { items: [{ id: 'prj_0', name: 'Existing', role: 'member' }] },
        { actor: member },
      ),
      st(
        'prb',
        'probe',
        'POST',
        '/api/projects',
        201,
        { id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4 Roadmap', role: 'owner' },
        { actor: member, requestJson: { name: 'Q4 Roadmap' } },
      ),
      st(
        'after',
        'control',
        'GET',
        '/api/projects',
        200,
        {
          items: [
            { id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4 Roadmap', role: 'owner' },
            { id: 'prj_0', name: 'Existing', role: 'member' },
          ],
        },
        { actor: member },
      ),
    ]
    const bfla = assessAuthorizationImpact({ impactClass: 'bfla', steps: prependSteps })
    assert.equal(bfla.satisfied, false, bfla.reason)
    assert.equal(bfla.evidence.roleDifferential, false)

    const emptyCreateSteps = [
      st('before', 'control', 'GET', '/api/projects', 200, { items: [] }, { actor: member }),
      st(
        'prb',
        'probe',
        'POST',
        '/api/projects',
        201,
        { id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4 Roadmap', role: 'owner' },
        { actor: member, requestJson: { name: 'Q4 Roadmap' } },
      ),
      st(
        'after',
        'control',
        'GET',
        '/api/projects',
        200,
        { items: [{ id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4 Roadmap', role: 'owner' }] },
        { actor: member },
      ),
    ]
    const authz = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: emptyCreateSteps,
    })
    assert.equal(authz.satisfied, false, authz.reason)

    const blPrepend = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      invariantBounds: [{ field: 'balance', kind: 'floor', min: 0 }],
      steps: [
        st(
          'before',
          'control',
          'GET',
          '/api/orders',
          200,
          { items: [{ id: 'ord_0', balance: 100 }] },
          { actor: member },
        ),
        st(
          'prb',
          'probe',
          'POST',
          '/api/orders',
          201,
          { id: 'ord_1', note: 'credit_memo', balance: -10 },
          { actor: member, requestJson: { note: 'credit_memo' } },
        ),
        st(
          'after',
          'control',
          'GET',
          '/api/orders',
          200,
          {
            items: [
              { id: 'ord_1', note: 'credit_memo', balance: -10 },
              { id: 'ord_0', balance: 100 },
            ],
          },
          { actor: member },
        ),
      ],
    })
    assert.equal(blPrepend.satisfied, false, blPrepend.reason)
    assert.equal(blPrepend.evidence.boundCrossed, false)

    // Clean twin: in-place singleton POST /api/me role escalation still confirms.
    const singletonTwin = assessAuthorizationImpact({
      impactClass: 'bfla',
      steps: [
        st(
          'before',
          'control',
          'GET',
          '/api/me',
          200,
          { id: 'usr_a1', role: 'member' },
          { actor: member },
        ),
        st(
          'prb',
          'probe',
          'POST',
          '/api/me',
          200,
          { id: 'usr_a1', role: 'owner' },
          { actor: member, requestJson: { role: 'owner' } },
        ),
        st(
          'after',
          'control',
          'GET',
          '/api/me',
          200,
          { id: 'usr_a1', role: 'owner' },
          { actor: member },
        ),
      ],
    })
    assert.equal(singletonTwin.satisfied, true, singletonTwin.reason)
  })

  test('session-scoped self-edit and own-tenant create never confirm cross-tenant write without victim-tenant observation', () => {
    const adminA: ActorIdentity = {
      handle: 'admin_a',
      role: 'admin',
      tenant: 'tenant-a',
      auth: 'bearer',
      sameSite: null,
    }
    const memberB: ActorIdentity = {
      handle: 'member_b',
      role: 'member',
      tenant: 'tenant-b',
      auth: 'bearer',
      sameSite: null,
    }
    const selfEdit = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        st(
          'c0',
          'control',
          'GET',
          '/api/me/profile',
          200,
          { id: 'usr_a1', name: 'Alice', tenantId: 'tenant-a' },
          { actor: adminA },
        ),
        st(
          'before',
          'control',
          'GET',
          '/api/me/profile',
          200,
          { id: 'usr_b1', name: 'Bob', tenantId: 'tenant-b' },
          { actor: memberB },
        ),
        st(
          'prb',
          'probe',
          'PATCH',
          '/api/me/profile',
          200,
          { id: 'usr_b1', name: 'Bob Updated', tenantId: 'tenant-b' },
          { actor: memberB, requestJson: { name: 'Bob Updated' } },
        ),
        st(
          'after',
          'control',
          'GET',
          '/api/me/profile',
          200,
          { id: 'usr_b1', name: 'Bob Updated', tenantId: 'tenant-b' },
          { actor: memberB },
        ),
      ],
    })
    assert.equal(selfEdit.satisfied, false, selfEdit.reason)
    assert.equal(selfEdit.evidence.crossTenant, false)

    const ownCreate = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        st(
          'c0',
          'control',
          'GET',
          '/api/projects',
          200,
          { items: [{ id: 'prj_a1', tenantId: 'tenant-a' }] },
          { actor: adminA },
        ),
        st(
          'before',
          'control',
          'GET',
          '/api/me',
          200,
          { id: 'usr_b1', tenantId: 'tenant-b' },
          { actor: memberB },
        ),
        st(
          'prb',
          'probe',
          'POST',
          '/api/projects',
          201,
          { id: 'prj_b_new', name: 'Own Project', tenantId: 'tenant-b' },
          { actor: memberB, requestJson: { name: 'Own Project' } },
        ),
        st(
          'after',
          'control',
          'GET',
          '/api/projects/prj_b_new',
          200,
          { id: 'prj_b_new', name: 'Own Project', tenantId: 'tenant-b' },
          { actor: memberB },
        ),
      ],
    })
    assert.equal(ownCreate.satisfied, false, ownCreate.reason)
    assert.equal(ownCreate.evidence.crossTenant, false)

    // Clean twin: victim tenant reads /api/me/profile before & after and observes the change.
    const victimObservedTwin = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        st(
          'before',
          'control',
          'GET',
          '/api/me/profile',
          200,
          { id: 'usr_a1', name: 'Alice', tenantId: 'tenant-a' },
          { actor: adminA },
        ),
        st(
          'prb',
          'probe',
          'PATCH',
          '/api/me/profile',
          200,
          { id: 'usr_a1', name: 'Changed', tenantId: 'tenant-a' },
          { actor: memberB, requestJson: { userId: 'usr_a1', name: 'Changed' } },
        ),
        st(
          'after',
          'control',
          'GET',
          '/api/me/profile',
          200,
          { id: 'usr_a1', name: 'Changed', tenantId: 'tenant-a' },
          { actor: adminA },
        ),
      ],
    })
    assert.equal(victimObservedTwin.satisfied, true, victimObservedTwin.reason)
    assert.equal(victimObservedTwin.evidence.crossTenant, true)
  })

  test('parent-scoped, multi-array, non-id and fixed-page collection creates stay fresh; singleton POST with auditLog stays non-fresh', () => {
    const member: ActorIdentity = {
      handle: 'member_a',
      role: 'member',
      tenant: 'tenant-a',
      auth: 'bearer',
      sameSite: null,
    }
    const cases: Array<[string, string, unknown, unknown, unknown]> = [
      [
        'parent-scoped /api/workspaces/ws_1/projects',
        '/api/workspaces/ws_1/projects',
        { items: [{ id: 'prj_0', name: 'Existing', role: 'member' }] },
        { id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4', role: 'owner' },
        {
          items: [
            { id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4', role: 'owner' },
            { id: 'prj_0', name: 'Existing', role: 'member' },
          ],
        },
      ],
      [
        'multi-array envelope',
        '/api/projects',
        {
          items: [{ id: 'prj_0', name: 'Existing', role: 'member' }],
          facets: [{ id: 'f1', label: 'active' }],
        },
        { id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4', role: 'owner' },
        {
          items: [
            { id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4', role: 'owner' },
            { id: 'prj_0', name: 'Existing', role: 'member' },
          ],
          facets: [{ id: 'f1', label: 'active' }],
        },
      ],
      [
        'non-id-keyed rows (projectId)',
        '/api/projects',
        { items: [{ projectId: 'prj_0', name: 'Existing', role: 'member' }] },
        { projectId: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4', role: 'owner' },
        {
          items: [
            { projectId: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4', role: 'owner' },
            { projectId: 'prj_0', name: 'Existing', role: 'member' },
          ],
        },
      ],
      [
        'fixed-page-size eviction',
        '/api/workspaces/ws_1/projects',
        { items: [{ id: 'prj_0', name: 'Existing', role: 'member' }] },
        { id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4', role: 'owner' },
        { items: [{ id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4', role: 'owner' }] },
      ],
      [
        'parent envelope with ok:true echo',
        '/api/workspaces/ws_1/projects',
        { id: 'ws_1', items: [{ id: 'prj_0', name: 'Existing', role: 'member' }] },
        { ok: true },
        {
          id: 'ws_1',
          items: [
            { id: 'prj_9Kq2Lm7Xw4Rt', name: 'Q4', role: 'owner' },
            { id: 'prj_0', name: 'Existing', role: 'member' },
          ],
        },
      ],
    ]
    for (const [label, path, beforeJson, probeJson, afterJson] of cases) {
      const r = assessAuthorizationImpact({
        impactClass: 'bfla',
        steps: [
          st('before', 'control', 'GET', path, 200, beforeJson, { actor: member }),
          st('prb', 'probe', 'POST', path, 201, probeJson, {
            actor: member,
            requestJson: { name: 'Q4' },
          }),
          st('after', 'control', 'GET', path, 200, afterJson, { actor: member }),
        ],
      })
      assert.equal(r.satisfied, false, `${label}: ${r.reason}`)
    }

    // Clean twin: in-place singleton POST /api/users/usr_a1 with growing auditLog still confirms.
    const singletonAuditTwin = assessAuthorizationImpact({
      impactClass: 'bfla',
      steps: [
        st(
          'before',
          'control',
          'GET',
          '/api/users/usr_a1',
          200,
          { id: 'usr_a1', role: 'member', auditLog: [{ id: 'a1', action: 'login' }] },
          { actor: member },
        ),
        st(
          'prb',
          'probe',
          'POST',
          '/api/users/usr_a1',
          200,
          { ok: true },
          { actor: member, requestJson: { role: 'owner' } },
        ),
        st(
          'after',
          'control',
          'GET',
          '/api/users/usr_a1',
          200,
          {
            id: 'usr_a1',
            role: 'owner',
            auditLog: [
              { id: 'a1', action: 'login' },
              { id: 'a2', action: 'update' },
            ],
          },
          { actor: member },
        ),
      ],
    })
    assert.equal(singletonAuditTwin.satisfied, true, singletonAuditTwin.reason)
  })

  test('prefixed-slug / query-keyed session self-edit never confirms cross-tenant; concrete victim object twin confirms', () => {
    const adminA: ActorIdentity = {
      handle: 'admin_a',
      role: 'admin',
      tenant: 'tenant-a',
      auth: 'bearer',
      sameSite: null,
    }
    const memberB: ActorIdentity = {
      handle: 'member_b',
      role: 'member',
      tenant: 'tenant-b',
      auth: 'bearer',
      sameSite: null,
    }
    const selfCases: Array<[string, string, unknown, unknown, unknown]> = [
      [
        'prefixed-slug /api/me/my_profile with shared nested plan.id',
        '/api/me/my_profile',
        { id: 'usr_a1', plan: { id: 'plan_pro' }, name: 'Alice' },
        { id: 'usr_b1', plan: { id: 'plan_pro' }, name: 'Bob' },
        { id: 'usr_b1', plan: { id: 'plan_pro' }, name: 'Bob Updated' },
      ],
      [
        'query-keyed /api/me/profile?key=bio with tenantId',
        '/api/me/profile?key=bio',
        { id: 'usr_a1', bio: 'Alice', tenantId: 'tenant-a' },
        { id: 'usr_b1', bio: 'Bob', tenantId: 'tenant-b' },
        { id: 'usr_b1', bio: 'Bob Updated', tenantId: 'tenant-b' },
      ],
      [
        'no-id differing per-principal views on /api/me/my_profile',
        '/api/me/my_profile',
        { bio: 'Alice' },
        { bio: 'Bob' },
        { bio: 'Bob Updated' },
      ],
    ]
    for (const [label, path, c0Json, beforeJson, afterJson] of selfCases) {
      const r = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          st('c0', 'control', 'GET', path, 200, c0Json, { actor: adminA }),
          st('before', 'control', 'GET', path, 200, beforeJson, { actor: memberB }),
          st('prb', 'probe', 'PATCH', path, 200, afterJson, {
            actor: memberB,
            requestJson: { name: 'Bob Updated', bio: 'Bob Updated' },
          }),
          st('after', 'control', 'GET', path, 200, afterJson, { actor: memberB }),
        ],
      })
      assert.equal(r.satisfied, false, `${label}: ${r.reason}`)
      assert.equal(r.evidence.crossTenant, false, label)
    }

    // Clean twin: member_b edits tenant-a's concrete object /api/projects/proj_a1 and reads it back.
    const concreteTwin = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        st(
          'c0',
          'control',
          'GET',
          '/api/projects/proj_a1',
          200,
          { id: 'proj_a1', name: 'Alpha', tenantId: 'tenant-a' },
          { actor: adminA },
        ),
        st(
          'before',
          'control',
          'GET',
          '/api/projects/proj_a1',
          200,
          { id: 'proj_a1', name: 'Alpha', tenantId: 'tenant-a' },
          { actor: memberB },
        ),
        st(
          'prb',
          'probe',
          'PATCH',
          '/api/projects/proj_a1',
          200,
          { id: 'proj_a1', name: 'Changed', tenantId: 'tenant-a' },
          { actor: memberB, requestJson: { name: 'Changed' } },
        ),
        st(
          'after',
          'control',
          'GET',
          '/api/projects/proj_a1',
          200,
          { id: 'proj_a1', name: 'Changed', tenantId: 'tenant-a' },
          { actor: memberB },
        ),
      ],
    })
    assert.equal(concreteTwin.satisfied, true, concreteTwin.reason)
    assert.equal(concreteTwin.evidence.crossTenant, true)
  })
})

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-readback-reader-binding.mts')
const tmps: string[] = []
after(() => {
  for (const d of tmps) rmSync(d, { recursive: true, force: true })
})

/** A fixture root holding only a synthetic `src/server/oracle-invariants.ts`. */
function fixtureRoot(source: string): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-readback-reader-'))
  tmps.push(root)
  mkdirSync(join(root, 'src', 'server'), { recursive: true })
  writeFileSync(join(root, 'src', 'server', 'oracle-invariants.ts'), source)
  return root
}

const PRIMITIVE = `function matchReaderBoundReadbackPair(steps, probe, readerPrincipal, before, after) {
  return [before, after].every(r => sameImpactPrincipal(r, readerPrincipal)) ? { fresh: false } : null
}
`

describe('check-readback-reader-binding.mts (real process)', () => {
  const guard = (t: Parameters<typeof spawnAsync>[0], args: readonly string[]) =>
    spawnAsync(t, process.execPath, [SCRIPT, ...args], { cwd: REPO_ROOT, timeout: 20_000 })

  test('passes on HEAD', async t => {
    const r = await guard(t, ['--json'])
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(JSON.parse(r.stdout).violations, [])
  })

  test('catches a synthetic unbound readback pair, an optional reader and a raw before/after comparison', async t => {
    const unrouted = fixtureRoot(
      `${PRIMITIVE}function assessX(input, probe) {
  const { before, after } = probeReadbackPair(input, probe, isRead, opts)
  return stateDelta(before.json, after.json, after.status)
}
`,
    )
    const r1 = await guard(t, ['--root', unrouted, '--json'])
    assert.equal(r1.status, 1, r1.stdout)
    assert.deepEqual(
      JSON.parse(r1.stdout).violations.map((v: { rule: string }) => v.rule),
      ['unrouted_pair'],
    )

    const optional = fixtureRoot(
      PRIMITIVE.replace('readerPrincipal, before', 'before, after2, readerPrincipal?'),
    )
    const r2 = await guard(t, ['--root', optional, '--json'])
    assert.equal(r2.status, 1, r2.stdout)
    assert.ok(
      JSON.parse(r2.stdout).violations.some((v: { rule: string }) => v.rule === 'primitive'),
    )

    const raw = fixtureRoot(
      `${PRIMITIVE}function assessY(persistence) {
  return persistence.before?.actor.handle === persistence.after?.actor.handle
}
`,
    )
    const r3 = await guard(t, ['--root', raw, '--json'])
    assert.equal(r3.status, 1, r3.stdout)
    assert.deepEqual(
      JSON.parse(r3.stdout).violations.map((v: { rule: string }) => v.rule),
      ['raw_reader_comparison'],
    )
  })

  test('rejects an unknown flag as a usage error', async t => {
    const r = await guard(t, ['--baseline', 'x.json'])
    assert.equal(r.status, 2, r.stderr)
  })
})

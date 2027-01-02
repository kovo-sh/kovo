/**
 * Rung-1 (<5s, $0, 127.0.0.1 only): a role's permissions changed on the probe's own fork explain why the probe was served.
 * A real app with a real role store, over the real broker, prove host and kernel, each capsule read back as the review reads it.
 *
 *   CLEAN  a write to a role across which the very probe was refused, then served, keeps the lead out of review;
 *   shown  the same write with no refusal on record: it names no user, so the reviewer weighs its raw exchange;
 *   TP     the same probe stays reviewable when that write ran on another fork, was only a read or a plain record, came
 *          after the probe, or says itself that it helped somebody else, and when the claim is not about access.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { isPrivilegePath } from '../src/domain.ts'
import {
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
  type SuspectedGrantFact,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { shownEventsOf } from './helpers/earlier-grants.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const persona = (handle: string, tenant: string, role: string): LoopbackPersona => ({
  ...{ handle, tenant, role, token: `tok-${handle}-role-grant-58d2` },
})
const PERSONAS = [
  persona('root_admin', 'head-office', 'admin'),
  persona('owner_b', 'branch-b', 'member'),
  persona('member_a', 'branch-a', 'member'),
]
/** Role 3 is what every member holds; the store starts without the permission the probe needs. */
const MEMBER_ROLE = 3
const GRANT = `await kovo.user('root_admin').fetch('/api/roles/3/permissions', {
  method: 'PUT', json: { permissions: { READ_CLIENT: true } } })`
const PLAIN_WRITE = `await kovo.user('root_admin').fetch('/api/offices', {
  method: 'POST', json: { name: 'North' } })`
const ROLE_READ = `await kovo.user('root_admin').fetch('/api/roles/3/permissions')`

/** `open`: the app never checks the permission, so the probe is served with or without the grant. */
async function startApp(t: TestContext, policy: 'checks_role' | 'open'): Promise<string> {
  const permissions = new Map<number, Set<string>>([[MEMBER_ROLE, new Set()]])
  const clients = new Map<string, { owner: string; note: string }>()
  return startJsonFixture(t, PERSONAS, ({ actor, method, url, json }): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const [, , kind, id] = url.pathname.split('/')
    if (kind === 'offices' && method === 'POST') return [201, { resourceId: 7, name: json['name'] }]
    if (kind === 'roles') {
      if (actor !== 'root_admin') return [403, { error: 'forbidden' }]
      const held = permissions.get(Number(id))
      if (held === undefined) return [404, { error: 'not_found' }]
      if (method === 'PUT')
        for (const [name, on] of Object.entries(json['permissions'] as Record<string, boolean>))
          on ? held.add(name) : held.delete(name)
      return [200, { resourceId: Number(id), granted: [...held] }]
    }
    if (kind === 'clients' && method === 'POST') {
      const made = `cl_${clients.size + 1}Qx7Lm4Hz`
      clients.set(made, { owner: actor, note: String(json['note']) })
      return [201, { id: made }]
    }
    const client = clients.get(id ?? '')
    if (client === undefined) return [404, { error: 'not_found' }]
    const mayRead =
      policy === 'open' ||
      client.owner === actor ||
      permissions.get(MEMBER_ROLE)!.has('READ_CLIENT')
    return mayRead ? [200, { id, note: client.note }] : [403, { error: 'forbidden' }]
  })
}

/** The one capsule of a round whose setup runs `before`. */
async function capsule(
  t: TestContext,
  policy: 'checks_role' | 'open',
  before: string,
  /** Runs once the owner's record (`id`) exists. */
  between = '',
): Promise<KernelInputSnapshotV1> {
  const origin = await startApp(t, policy)
  const kis = loopbackKisCapture(t, origin, PERSONAS)
  const { host } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
  const outcome = await kis.prove(host, {
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const canary = kovo.mint('victimCanary')
      const made = await kovo.setup(async () => {
        ${before}
        return kovo.user('owner_b').fetch('/api/clients', { method: 'POST', json: { note: canary } })
      })
      const { id } = await made.json()
      ${between}
      await kovo.control(() => kovo.user('owner_b').fetch('/api/clients/' + id))
      await kovo.probe(() => kovo.user('member_a').fetch('/api/clients/' + id))
    `,
  })
  const snapshot = kis.rows.map(kis.read).findLast(s => s !== null)
  assert.ok(snapshot, JSON.stringify(outcome))
  return snapshot
}

const probeOf = (s: KernelInputSnapshotV1): KisFact =>
  s.facts.find(f => f.exchangeId === s.claims.probe)!
const roleWriteOf = (s: KernelInputSnapshotV1): KisFact =>
  s.facts.find(f => f.method === 'PUT' && f.path === '/api/roles/3/permissions')!

/** Every exchange on fork `fork-a`, as the broker rows place them; the role write is changed by `edit`. */
const placed = (s: KernelInputSnapshotV1, edit: Partial<KisFact> = {}): KernelInputSnapshotV1 => {
  const grant = roleWriteOf(s)
  return {
    ...s,
    facts: s.facts.map(f => ({
      ...{ ...f, stateUniverse: { kind: 'fork', forkId: 'fork-a' } as const },
      ...(f === grant ? edit : {}),
    })),
  }
}

/** What the review makes of the capsule, and the grants it would only mention to the reviewer. */
function read(s: KernelInputSnapshotV1) {
  const told: SuspectedGrantFact[] = []
  const pollution = statePollutionOf(s, {
    ...NO_RUN_AUTHORITY,
    windowGrants: { kind: 'shown_to_reviewer', onSuspected: g => void told.push(g) },
  })
  return { pollution, told }
}
const isReviewable = (s: KernelInputSnapshotV1, why: string): void =>
  assert.deepEqual(read(s), { pollution: null, told: [] }, why)
/** Nothing refuses the capsule, and the reviewer is told of the role write alone. */
const isShown = (s: KernelInputSnapshotV1, why: string): SuspectedGrantFact => {
  const { pollution, told } = read(s)
  assert.equal(pollution, null, why)
  const [grant, ...others] = told
  assert.ok(grant !== undefined && others.length === 0, why)
  assert.equal(grant.code, SEALED_GRANT_BEFORE_PROBE, why)
  assert.equal(grant.exchangeIds.length, 1, why)
  return grant
}

describe('a role write in the setup of the probe’s own fork', () => {
  test('CLEAN: a role write that turned the 403 of the very probe into a 200 keeps the lead out of review', async t => {
    const refused = `await kovo.user('member_a').fetch('/api/clients/' + id)`
    const s = await capsule(t, 'checks_role', '', `${refused}\n${GRANT}`)
    assert.equal(probeOf(s).status, 200)
    for (const [why, sealed] of [
      ['as sealed', s],
      ['on one attested fork', placed(s)],
    ] as const) {
      const { pollution } = read(sealed)
      assert.equal(pollution?.code, PERSONA_AUTHORITY_CHANGED, why)
      assert.equal(pollution?.scope, 'principal_authority', why)
      assert.deepEqual(pollution?.events, ['PUT /api/roles/3/permissions -> 200'], why)
      const causes = { kind: 'exchanges', ids: [roleWriteOf(s).exchangeId] }
      assert.deepEqual(pollution?.causes, causes, why)
    }
    // The open app served the same request before the write as well: nothing flipped.
    isShown(await capsule(t, 'open', '', `${refused}\n${GRANT}`), 'TP: served before it too')
  })

  test('a role write with no refusal before it is shown to the reviewer', async t => {
    const refused = await capsule(t, 'checks_role', '')
    assert.equal(probeOf(refused).status, 403, 'the store really decides')
    const s = await capsule(t, 'checks_role', GRANT)
    assert.equal(probeOf(s).status, 200)
    assert.equal(roleWriteOf(s).status, 200)
    isShown(s, 'as sealed')
    const onFork = placed(s)
    const grant = isShown(onFork, 'on one attested fork')
    assert.deepEqual(shownEventsOf(onFork, grant), ['PUT /api/roles/3/permissions -> 200'])
    assert.deepEqual(grant.forkScope, ['same_fork'])
    // The name of a role is no user, though another principal goes by it.
    isShown(
      placed(identified(s), { path: '/api/roles/branch_b_login/permissions' }),
      'a role named like a user',
    )
  })

  test('TP: the open app’s probe stays reviewable beside an unrelated write or a role read', async t => {
    for (const before of [PLAIN_WRITE, ROLE_READ, '']) {
      const s = await capsule(t, 'open', before)
      assert.equal(probeOf(s).status, 200)
      isReviewable(s, before)
    }
  })

  test('TP: a role write that did not reach the probe', async t => {
    const s = await capsule(t, 'open', GRANT)
    const { sentOrder, doneOrder } = probeOf(s)
    assert.ok(typeof sentOrder === 'number' && typeof doneOrder === 'number')
    const elsewhere = { stateUniverse: { kind: 'fork', forkId: 'fork-b' } } as const
    isReviewable(placed(s, elsewhere), 'on another fork')
    isReviewable(placed(s, { status: 403 }), 'refused')
    isReviewable(
      placed(s, { sentOrder: doneOrder + 1, doneOrder: doneOrder + 2, seq: 9_999 }),
      'after the probe',
    )
    isReviewable(
      placed(identified(s), { path: '/api/users/branch_b_login/roles' }),
      'it names the user it helped',
    )
    // A run-wide sibling whose universe nobody attests is on no record as the probe's fork.
    const { exchangeId } = roleWriteOf(s)
    const runWide = placed(s, { stateUniverse: { kind: 'unattested' } })
    isReviewable(
      {
        ...runWide,
        claims: {
          ...runWide.claims,
          transcript: (runWide.claims.transcript ?? []).filter(id => id !== exchangeId),
          priorRunGrants: [exchangeId],
        },
      },
      'run-wide and unattested',
    )
  })

  test('TP: a claim that is not about access rests on no role', async t => {
    const s = placed(await capsule(t, 'open', GRANT))
    isReviewable({ ...s, oracle: 'ssrf' }, 'ssrf')
  })
})

/** The capsule with the login of `owner_b` and of the prober attested. */
const identified = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
  ...s,
  runGrantCustody: {
    ...s.runGrantCustody!,
    personaIdentities: [
      { kind: 'attested', persona: 'owner_b', identities: ['branch_b_login'] },
      { kind: 'attested', persona: 'member_a', identities: ['branch_a_login'] },
    ],
  },
})

test('a privilege path is no credential path', () => {
  for (const path of ['/roles/3', '/userPermissions', '/acl'])
    assert.ok(isPrivilegePath(path), path)
  for (const path of ['/access-token', '/members/3', '/password', '/offices'])
    assert.ok(!isPrivilegePath(path), path)
})

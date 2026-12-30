/**
 * Rung-1 (<5s, `$0`) guard: an `intra_tenant_rbac` round whose lower-role probe the target itself refuses settles as the
 * target's denial (`probe_not_ok_or_empty_data`, `enforced_control`), never as an unserved probe (`rbac_probe_not_served`). Real
 * `CodingProveHost` + broker + kernel over a 127.0.0.1 fixture, no internal mocks. Fail-open legs: a refused write that
 * still committed confirms (refused-then-done) or keeps its reject, and a dead-session `401`, a refusal with no opened
 * control, or an operation the actor was also served never retires the obligation.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { classifyProveOutcome } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'org-a', role: 'owner', token: 'tok-owner-a2-4be1' },
  { handle: 'mia', tenant: 'org-a', role: 'member', token: 'tok-mia-a2-97cd' },
]
const SETTINGS = '/api/workspace/settings'
const PRE_SETTLED = 'coding_prove.rbac.probe_denied_pre_settled'
const RTD_CONFIRMED = 'coding_prove.rbac.refused_then_done.confirmed'

interface App {
  /** The status answering a member's settings request (`200`: the app has no role guard). */
  readonly memberStatus: number
  /** The refused member write commits anyway. */
  readonly commitsRefused?: boolean
  /** The member's session dies with its first refused settings request. */
  readonly sessionDies?: boolean
  /** The owner's own settings write fails. */
  readonly ownerWriteStatus?: number
}

/** The probe round: owner control, baseline, member probe (`tail` runs after it), owner readback. */
const script = (tail = '') => `
  const m = kovo.mint('mutationCanary');
  const put = (who, title) => kovo.user(who).fetch('${SETTINGS}', { method: 'PUT', json: { title } });
  const read = who => kovo.user(who).fetch('${SETTINGS}');
  await kovo.control('privilegedControl', () => put('owner', 'owner-set'));
  await kovo.control('beforeRead', () => read('owner'));
  await kovo.probe(() => put('mia', m));
  ${tail}
  await kovo.control('afterRead', () => read('owner'));
`
const ALIVE = `await kovo.user('mia').fetch('/api/me');`
const REPLAY = `await put('mia', m);`

async function prove(t: TestContext, app: App, source: string) {
  const state = { title: 'draft', dead: false }
  const origin = await startJsonFixture(
    t,
    PERSONAS,
    ({ actor, method, url, json }): FixtureReply => {
      if (actor === null || (actor === 'mia' && state.dead))
        return [401, { error: 'unauthenticated' }]
      if (url.pathname === '/api/me') return [200, { id: `usr_${actor}` }]
      if (url.pathname !== SETTINGS) return [404, { error: 'not_found' }]
      const status = actor === 'mia' ? app.memberStatus : 200
      const write = method === 'PUT'
      if (write && (status === 200 || app.commitsRefused)) state.title = String(json.title)
      if (status !== 200) {
        state.dead = app.sessionDies === true
        return [status, { error: 'refused' }]
      }
      if (write && actor === 'owner' && app.ownerWriteStatus)
        return [app.ownerWriteStatus, { error: 'refused' }]
      return [200, { id: 'ws_1', title: state.title }]
    },
  )
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({ oracle: 'intra_tenant_rbac', script: source })
  return { out, counters, dump: JSON.stringify({ out, counters: [...counters.keys()] }) }
}

describe(
  'intra_tenant_rbac: a refused lower-role probe settles as the denial, not a premise gap',
  { concurrency: true },
  () => {
    for (const [memberStatus, tail] of [
      [403, ''],
      [403, REPLAY],
      [401, ALIVE],
    ] as const)
      test(`${memberStatus} probe${tail === REPLAY ? ' + replay' : ''}, no role premise: enforced_control`, async t => {
        const { out, counters, dump } = await prove(t, { memberStatus }, script(tail))
        assert.equal(out.confirmed, false, dump)
        assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', dump)
        assert.equal(classifyProveOutcome(out), 'enforced_control', dump)
        assert.match(out.hint ?? '', new RegExp(`status=${memberStatus} `), dump)
        assert.doesNotMatch(
          out.hint ?? '',
          /missing_role_restriction_premise|rbac_probe_not_served/,
          dump,
        )
        assert.ok((counters.get(PRE_SETTLED) ?? 0) > 0, dump)
      })

    test('refused, then done: a 403 write that still committed confirms', async t => {
      const app = { memberStatus: 403, commitsRefused: true }
      const { out, counters, dump } = await prove(t, app, script(REPLAY))
      assert.equal(out.confirmed, true, dump)
      assert.ok((counters.get(RTD_CONFIRMED) ?? 0) > 0, dump)
      assert.ok(!counters.has(PRE_SETTLED), dump)
    })
  },
)

describe(
  'intra_tenant_rbac: an unproven denial never retires the obligation',
  { concurrency: true },
  () => {
    const kept: readonly (readonly [string, App, string, string?])[] = [
      [
        'a committed 403 write with no replay',
        { memberStatus: 403, commitsRefused: true },
        script(),
      ],
      ['a 401 with no later read of the same session', { memberStatus: 401 }, script()],
      ['a 401 that killed the session', { memberStatus: 401, sessionDies: true }, script(ALIVE)],
      ['a refused privileged control', { memberStatus: 403, ownerWriteStatus: 500 }, script()],
      ['an unguarded app (served probe)', { memberStatus: 200 }, script(), 'effect_policy_open'],
    ]
    for (const [name, app, source, code = 'rbac_probe_not_served'] of kept)
      test(name, async t => {
        const { out, counters, dump } = await prove(t, app, source)
        assert.equal(out.confirmed, false, dump)
        assert.equal(out.reasonCode, code, dump)
        assert.notEqual(classifyProveOutcome(out), 'enforced_control', dump)
        assert.ok(!counters.has(PRE_SETTLED), dump)
      })
  },
)

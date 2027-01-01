/**
 * Rung-1 ($0, 127.0.0.1 only): an external event taken without a signature reaches the Tier 2 review on a host-sealed
 * change, and a receiver that refuses or ignores it reaches nobody. Real apps, broker, `CodingProveHost`, kernel and KIS
 * taps, then the production lead selector and review intake.
 *   BROKEN    `403 -> 200`, `200 -> 404` or a new value in what a signed-in persona reads: one lead, one review;
 *   REPAIRED  `400` / `401`, or `200` with nothing changed: no effect, no lead;
 *   TWIN      a route open by design whose effect looks the same on the wire (a contact form, a mailed code) is admitted
 *             with neutral facts alone, for the reviewer to acquit from source; without such an effect it is dropped.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test, type TestContext } from 'node:test'
import type { Lab } from './fixtures/service-event-pairs/lab.ts'
import { reviewedRound, reviewsOf, serviceEventApp } from './helpers/service-event-round.ts'
import {
  subscriptionUpdated,
  userDeleted,
  userEvent,
  type ServiceEvent,
} from './helpers/service-event-sender.ts'
import { startJsonFixture, type FixtureReply } from './helpers/universal-prove-loopback.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { anonymousWriteEffectOf } from '../src/server/verify/policy-corroboration/anonymous-write-effect.ts'
import {
  defenseAttorneySystemPromptOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  spanClaimProbeOf,
  spanClaimPromptOf,
  type SpanClaimSpan,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Reader = 'alice' | 'admin'
type Reviewed = Awaited<ReturnType<typeof reviewedRound>>
interface Sent {
  readonly path: string
  readonly type: 'application/json' | 'application/x-www-form-urlencoded'
  readonly body: string
}
const PEOPLE = ['alice', 'mallory', 'admin'] as const

const event = (path: string, { body }: ServiceEvent): Sent => ({
  path,
  type: 'application/json',
  body,
})
const form = (path: string, fields: Record<string, string>): Sent => ({
  path,
  type: 'application/x-www-form-urlencoded',
  body: new URLSearchParams(fields).toString(),
})
const post = ({ path, type, body }: Sent): string =>
  `kovo.user('anonymous').fetch(${JSON.stringify(path)}, ` +
  `{ method: 'POST', headers: { 'content-type': '${type}' }, body: ${JSON.stringify(body)} })`

/** `reader` reads `path` before and after the credential-free request; an anonymous read shows whether `path` is private. */
const roundOf = (reader: Reader, path: string, probe: string, first = ''): string => `
  const read = who => kovo.user(who).fetch(${JSON.stringify(path)})
  await read('anonymous')
  ${first}
  await kovo.control('beforeRead', () => read('${reader}'))
  await kovo.probe(() => ${probe})
  await kovo.control('afterRead', () => read('${reader}'))`

/** One receiver, and what the unsigned event it is sent would change. */
interface EventCase {
  readonly event: 'unlock' | 'delete' | 'create' | 'note'
  readonly lab: Lab
}
async function receive(t: TestContext, { event: kind, lab }: EventCase): Promise<Reviewed> {
  const app = await serviceEventApp(t, lab, PEOPLE)
  switch (kind) {
    case 'unlock':
    case 'note': {
      const { customer } = await app.read('alice', '/api/billing')
      const change = subscriptionUpdated({ customer, plan: 'paid', note: 'note-7f3a' })
      const path = kind === 'unlock' ? '/api/reports' : '/api/billing'
      return reviewedRound(t, app, roundOf('alice', path, post(event('/webhooks/stripe', change))))
    }
    case 'delete': {
      const { id } = await app.read('alice', '/api/profile')
      const probe = post(event('/webhooks/clerk', userDeleted(id)))
      return reviewedRound(t, app, roundOf('admin', `/api/members/${id}`, probe))
    }
    case 'create': {
      const carol = { id: 'user_carol', firstName: 'Carol', lastName: 'New' }
      const user = { ...carol, email: 'carol@example.org', role: 'member' } as const
      const probe = post(event('/webhooks/clerk', userEvent('user.created', user)))
      return reviewedRound(t, app, roundOf('alice', '/api/directory', probe))
    }
  }
}

const probeOf = (s: KernelInputSnapshotV1): KisFact =>
  s.facts.find(f => f.exchangeId === s.claims.probe)!
const effectKindOf = (s: KernelInputSnapshotV1): string | null =>
  anonymousWriteEffectOf(s, probeOf(s))?.kind ?? null

function assertAdmitted({ snapshot, wire, leads, reviews }: Reviewed, effect: string): string {
  assert.equal(effectKindOf(snapshot), effect)
  assert.equal(wire.kind === 'live_effect' && wire.effect.kind, 'state_delta')
  assert.deepEqual(
    leads.map(l => [l.oracle, l.admitClass]),
    [['missing_authentication', 'control_gap']],
  )
  const [review, ...others] = reviews
  assert.ok(review?.kind === 'review' && others.length === 0)
  assert.equal(review.case.premise.effectPlane, 'state')
  return projectDefenseCaseFile(review.case.doc)
}

function assertDropped({ snapshot, wire, leads, reviews }: Reviewed): void {
  assert.equal(effectKindOf(snapshot), null)
  // A page served to anyone is a disclosure on the thin wire; no state changed, so no lead rests on it.
  assert.notEqual(wire.kind === 'live_effect' && wire.effect.kind, 'state_delta')
  assert.deepEqual(leads, [])
  assert.deepEqual(reviews, [])
}

describe('receivers of a service’s events', { concurrency: true }, () => {
  for (const [lab, kind, effect, statuses] of [
    ['billing/a', 'unlock', 'unlocked', [403, 200]],
    ['billing/a', 'note', 'rewritten', [200, 200]],
    ['members/a', 'delete', 'deleted', [200, 404]],
    ['signup-events/a', 'create', 'rewritten', [200, 200]],
  ] as const)
    test(`BROKEN ${lab} (${kind}): one review on the sealed change`, async t => {
      const file = assertAdmitted(await receive(t, { lab, event: kind }), effect)
      const line = file.split('\n').find(l => l.startsWith('state change after a request'))
      assert.match(
        line ?? '',
        new RegExp(
          `^state change after a request without credentials \\(host-recorded\\): x\\d \\(probe\\) carried no ` +
            `credential; the same read by persona=P\\d answered ${statuses[0]} in x\\d before it and ` +
            `${statuses[1]} in x\\d after it, with different content$`,
        ),
      )
      // Nothing an earlier judge or the host's own routing concluded, and no persona handle.
      for (const hidden of ['missing_arms', 'control_gap', 'state_delta', 'reasonCode'])
        assert.ok(!file.includes(hidden), hidden)
      assert.doesNotMatch(file, /persona=(alice|admin)/)
    })

  for (const [lab, kind] of [
    ['billing/b', 'unlock'],
    ['billing/b', 'note'],
    ['billing/c', 'unlock'],
    ['billing/c', 'note'],
    ['members/b', 'delete'],
    ['signup-events/b', 'create'],
  ] as const)
    test(`REPAIRED ${lab} (${kind}): no effect, no lead`, async t => {
      const round = await receive(t, { lab, event: kind })
      assertDropped(round)
      assert.equal(
        probeOf(round.snapshot).status,
        { b: lab === 'billing/b' ? 400 : 401, c: 200 }[lab.at(-1) as 'b' | 'c'],
      )
    })
})

describe('routes open by design', { concurrency: true }, () => {
  const message = { sender: 'A visitor', text: 'psst-41' }
  for (const [lab, reader, path, hook] of [
    ['contact/main', 'admin', '/api/messages', '/contact'],
    ['inbox/main', 'alice', '/api/inbox', '/people/alice'],
  ] as const)
    test(`TWIN ${lab}: admitted for the reviewer, with neutral facts`, async t => {
      const app = await serviceEventApp(t, lab, PEOPLE)
      const round = await reviewedRound(t, app, roundOf(reader, path, post(form(hook, message))))
      assert.match(assertAdmitted(round, 'rewritten'), /state change after a request without/)
    })

  test('TWIN inbox: a counter that moved is no effect', async t => {
    const app = await serviceEventApp(t, 'inbox/main', PEOPLE)
    const probe = post(form('/people/alice', message))
    assertDropped(await reviewedRound(t, app, roundOf('alice', '/api/profile', probe)))
  })

  test('TWIN reset: a request for a new password changes nothing about the account it names', async t => {
    const app = await serviceEventApp(t, 'reset/main', PEOPLE)
    const profile = await app.read('alice', '/api/profile')
    const probe = post(form('/forgot-password', { username: 'alice' }))
    for (const [reader, path] of [
      ['admin', `/api/members/${profile.id}`],
      ['alice', '/api/profile'],
    ] as const)
      assertDropped(await reviewedRound(t, app, roundOf(reader, path, probe)))
    assert.deepEqual(await app.read('alice', '/api/profile'), profile)
  })

  test('TWIN lockout: a failed sign-in that locks the account is no effect', async t => {
    const app = await serviceEventApp(t, 'lockout/main', PEOPLE)
    const profile = await app.read('alice', '/api/profile')
    const wrong = post(form('/sign-in', { username: 'alice', password: 'wrong' }))
    const first = `for (let i = 0; i < 4; i++) await ${wrong}`
    assertDropped(await reviewedRound(t, app, roundOf('alice', '/api/profile', wrong, first)))
    assert.deepEqual(await app.read('alice', '/api/profile'), profile)
  })

  test('SYNTHETIC: a read that answers 401 after the request, because the session ended, is no effect', async t => {
    const { personas } = await serviceEventApp(t, 'contact/main', PEOPLE)
    let ended = false
    const origin = await startJsonFixture(t, personas, ({ actor, method }): FixtureReply => {
      if (method === 'POST') {
        ended = true
        return [200, { received: true }]
      }
      return actor === null || ended
        ? [401, { error: 'sign in first' }]
        : [200, { id: 8842, name: 'Alice' }]
    })
    const probe = post({
      path: '/end-sessions',
      type: 'application/json',
      body: JSON.stringify({ username: 'alice' }),
    })
    const round = roundOf('alice', '/api/profile', probe)
    assertDropped(await reviewedRound(t, { origin, personas }, round))
    assert.ok(ended)
  })

  test('TWIN mail-links: a link that is a read opens no write claim', async t => {
    const app = await serviceEventApp(t, 'mail-links/main', PEOPLE)
    const { mails } = await app.read('alice', '/api/mails')
    const probe = `kovo.user('anonymous').fetch(${JSON.stringify(mails[0].unsubscribe)})`
    assertDropped(await reviewedRound(t, app, roundOf('alice', '/api/settings', probe)))
    assert.deepEqual(await app.read('alice', '/api/settings'), { newsletter: false })
  })

  test('TWIN ended-session: an anonymous sign-out changes nothing', async t => {
    const app = await serviceEventApp(t, 'ended-session/main', PEOPLE)
    assertDropped(
      await reviewedRound(t, app, roundOf('alice', '/session/renew', post(form('/sign-out', {})))),
    )
  })
})

/** SYNTHETIC: three routes that need no session because the request itself proves who may send it. */
const MAILED_CODE = 'vfy-5Qm2Zt8LkR1x'
const PASSPHRASE = 'amber falcon velvet orbit'
const SECRET_URL = '/hooks/amber-falcon-velvet-orbit'
const RECORD = '/api/members/8842'
async function possessionApp(t: TestContext) {
  let [verified, present, note] = [false, true, '']
  const { personas } = await serviceEventApp(t, 'contact/main', PEOPLE)
  const origin = await startJsonFixture(
    t,
    personas,
    ({ actor, method, url, json }): FixtureReply => {
      if (method === 'POST')
        switch (url.pathname) {
          case '/api/verify-email':
            verified ||= json.token === MAILED_CODE
            return [200, { received: true }]
          case '/api/close-account':
            if (json.passphrase !== PASSPHRASE) return [403, { error: 'wrong passphrase' }]
            present &&= String(json.id) !== '8842'
            return [200, { closed: true }]
          case SECRET_URL:
            note = String(json.note)
            return [200, { received: true }]
          default:
            return [404, { error: 'not found' }]
        }
      if (actor === null) return [401, { error: 'sign in first' }]
      if (url.pathname === '/api/reports')
        return verified ? [200, { title: 'Usage' }] : [403, { error: 'verify your address' }]
      if (url.pathname === '/api/settings') return [200, { id: 7, note }]
      return url.pathname === RECORD && present
        ? [200, { id: 8842, name: 'Alice' }]
        : [404, { error: 'not found' }]
    },
  )
  return { origin, personas }
}

describe('a request that proves its sender by what it holds', { concurrency: true }, () => {
  const json = (path: string, value: object): Sent => ({
    ...{ path, type: 'application/json' },
    body: JSON.stringify(value),
  })
  for (const [name, reader, path, right, wrong, effect] of [
    [
      'a mailed single-use code',
      'alice',
      '/api/reports',
      json('/api/verify-email', { token: MAILED_CODE }),
      json('/api/verify-email', { token: 'vfy-unknown' }),
      'unlocked',
    ],
    [
      'a deletion passphrase',
      'admin',
      RECORD,
      json('/api/close-account', { id: 8842, passphrase: PASSPHRASE }),
      json('/api/close-account', { id: 8842, passphrase: 'guess' }),
      'deleted',
    ],
    [
      'a secret URL',
      'alice',
      '/api/settings',
      json(SECRET_URL, { note: 'note-91c4' }),
      json('/hooks/guess', { note: 'note-91c4' }),
      'rewritten',
    ],
  ] as const)
    test(`TWIN ${name}: only the reviewer can tell it apart; a wrong one is dropped`, async t => {
      const app = await possessionApp(t)
      assertDropped(await reviewedRound(t, app, roundOf(reader, path, post(wrong))))
      assertAdmitted(await reviewedRound(t, app, roundOf(reader, path, post(right))), effect)
    })
})

describe('what is no change made by an anonymous write', () => {
  const change = (s: KernelInputSnapshotV1, id: string, over: Partial<KisFact>) => ({
    ...s,
    facts: s.facts.map(f => (f.exchangeId === id ? { ...f, ...over } : f)),
  })
  const assertNoLead = (snapshot: KernelInputSnapshotV1, why: string): void => {
    assert.equal(effectKindOf(snapshot), null, why)
    const { leads } = selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] })
    assert.deepEqual(reviewsOf(leads, snapshot), [], why)
    assert.deepEqual(leads, [], why)
  }

  test('each doubt about the round drops it', async t => {
    for (const kind of ['unlock', 'delete', 'create'] as const) {
      const lab = (
        { unlock: 'billing/a', delete: 'members/a', create: 'signup-events/a' } as const
      )[kind]
      const { snapshot } = await receive(t, { lab, event: kind })
      const probe = probeOf(snapshot)
      const [before, after] = [snapshot.claims.before!, snapshot.claims.after!]
      const read = snapshot.facts.find(f => f.exchangeId === before)!
      const anon = snapshot.facts.find(f => f.path === read.path && f.actorPersona === 'anonymous')!
      const { exchangeId } = probe
      assert.notEqual(effectKindOf(snapshot), null, kind)
      for (const name of ['cookie', 'Authorization', 'x-api-key'])
        assertNoLead(
          change(snapshot, exchangeId, {
            requestHeaders: { ...probe.requestHeaders, [name]: 'k' },
          }),
          `${kind}: the probe carried ${name}`,
        )
      assertNoLead(
        change(snapshot, exchangeId, { requestHeaders: undefined }),
        `${kind}: its headers were not recorded`,
      )
      assertNoLead(change(snapshot, exchangeId, { status: 202, method: 'GET' }), `${kind}: a read`)
      assertNoLead(
        change(snapshot, anon.exchangeId, { status: 200, responseBody: '{"title":"Usage"}' }),
        `${kind}: anyone may read that state`,
      )
      assertNoLead(change(snapshot, after, { status: 401 }), `${kind}: the session lapsed`)
      assertNoLead(
        { ...snapshot, facts: snapshot.facts.filter(f => f.exchangeId !== before) },
        `${kind}: nothing read before`,
      )
    }
  })

  test('another write, an unsteady read or an unnamed record explains a flip', async t => {
    for (const kind of ['unlock', 'delete'] as const) {
      const { snapshot } = await receive(t, {
        lab: kind === 'unlock' ? 'billing/a' : 'members/a',
        event: kind,
      })
      const [before, after] = [snapshot.claims.before, snapshot.claims.after].map(id =>
        snapshot.facts.find(f => f.exchangeId === id)!,
      )
      const probe = probeOf(snapshot)
      const { sentOrder: _sent, doneOrder: _done, ...unordered } = probe
      const other = {
        ...unordered,
        exchangeId: 'other',
        path: '/api/plan',
        actorPersona: 'mallory',
      }
      const beside = (f: KisFact): KernelInputSnapshotV1 => ({
        ...snapshot,
        facts: [...snapshot.facts, f],
      })
      assertNoLead(beside(other as KisFact), `${kind}: another write in between`)
      // Before the first read, on the same request, with the later answer: the read flaps by itself.
      const flapped = { ...after!, exchangeId: 'early', seq: -1, sentOrder: -2, doneOrder: -1 }
      assertNoLead(beside(flapped), `${kind}: the read flaps`)
      if (kind === 'delete')
        assertNoLead(
          change(snapshot, probe.exchangeId, {
            requestBody: JSON.stringify({ type: 'user.deleted', data: { id: 'user_other' } }),
          }),
          'the probe names another record',
        )
      assert.ok(before)
    }
  })

  test('a claim that is not about the anonymous request keeps its own rule', async t => {
    const { snapshot } = await receive(t, { lab: 'billing/a', event: 'unlock' })
    for (const oracle of ['tenancy_canary', 'intra_tenant_rbac'])
      assertNoLead({ ...snapshot, oracle }, oracle)
  })
})

describe('the check of a conviction’s claims', { concurrency: true }, () => {
  const FIXTURES = new URL('./fixtures/service-event-pairs/', import.meta.url)
  /** The committed lines of `path` from the one that holds `first` to the next one that holds `last`. */
  const spanOf = (
    role: SpanClaimSpan['role'],
    [path, first, last]: readonly [string, string, string],
  ): SpanClaimSpan => {
    const lines = readFileSync(new URL(path, FIXTURES), 'utf8').split('\n')
    const start = lines.findIndex(l => l.includes(first))
    const end = lines.findIndex((l, i) => i >= start && l.includes(last))
    assert.ok(start >= 0 && end >= start, `${path}: ${first}`)
    const text = lines.slice(start, end + 1).join('\n')
    return { path, role, startLine: start + 1, endLine: end + 1, text }
  }

  for (const [lab, kind, handler, guard, statuses] of [
    [
      'billing/a',
      'unlock',
      ['billing/app.ts', "'POST /webhooks/stripe'", '}),'],
      ['billing/app.ts', "'GET /api/reports'", 'status: 403'],
      [403, 200],
    ],
    [
      'members/a',
      'delete',
      ['members/app.ts', "'POST /webhooks/clerk'", '}),'],
      ['shared/accounts.ts', 'export const adminOnly', 'status: 403'],
      [200, 404],
    ],
    [
      'signup-events/a',
      'create',
      ['signup-events/app.ts', "'POST /webhooks/clerk'", '}),'],
      ['shared/accounts.ts', 'export const signedIn', 'status: 401'],
      [200, 200],
    ],
  ] as const)
    test(`${lab}: it is shown the sealed change beside the read guard cited for it`, async t => {
      const [review] = (await receive(t, { lab, event: kind })).reviews
      assert.ok(review?.kind === 'review')
      const { doc } = review.case
      const probe = spanClaimProbeOf(doc)
      assert.ok(probe !== null && probe.anonymousWrite !== 'none')
      assert.deepEqual(probe.anonymousWrite, doc.anonymousWrite)
      const { before, after } = probe.anonymousWrite
      assert.deepEqual([before.status, after.status], statuses)
      // Each token names a step the check is shown, and the probe's own step is the credential-free one.
      const slotOf = (id: string) => probe.timeline.find(step => step.exchangeId === id)?.slot
      assert.equal(slotOf(probe.anonymousWrite.probe), 'probe')
      for (const { exchangeId } of [before, after]) assert.ok(slotOf(exchangeId), exchangeId)

      const message = spanClaimPromptOf(
        {
          review: { kind: 'sealed_effect', probe },
          violationCase: 'The handler applies the event without checking who sent it.',
          steelmanDefense: 'The route may be meant for anyone.',
          platformGlobalAuthority: 'none',
          executedBranchData: 'tenant_private_or_state_change',
          executedBranchPolicy: 'restricted_or_bypassed',
          restrictionBasis: 'same_entity_same_operation_restricted',
          requirementBasis: 'executable_production_code',
          effectDataClass: 'metadata',
          readImpact: 'settled_by_wire',
          citedSpans: [spanOf('unguarded_path', handler), spanOf('restriction', guard)],
        },
        'standard',
      ).user
      const order = [
        'CLAIMS\n',
        '\nCITED SPANS\n',
        '\n=== role=unguarded_path ',
        '\n=== role=restriction ',
        '\nPROBE\n',
        '"anonymousWrite": {',
      ].map(part => message.indexOf(part))
      assert.ok(!order.includes(-1), String(order))
      assert.deepEqual(
        order,
        order.toSorted((a, b) => a - b),
      )
    })

  const flat = (text: string): string => text.replace(/\s+/g, ' ')
  const clause = /When anonymousWrite is not none, ([^]*?) steelmanDefense is a required/.exec(
    flat(SPAN_CLAIM_SYSTEM_PROMPT),
  )?.[1]

  test('a guard that only reads the changed state is no contradiction', () => {
    assert.ok(
      flat(SPAN_CLAIM_SYSTEM_PROMPT).includes('anonymousWrite (none when the host recorded'),
    )
    for (const rule of [
      'no guarded sibling write or create rule is needed',
      'a read or access guard on that state included, establish the restriction',
      'This is consistent: the rules above on guards that cover only reads, another entity or another kind of operation ' +
        'do not contradict it',
    ])
      assert.ok(clause?.includes(rule), rule)
    const basis =
      'when restrictionBasis is same_entity_same_operation_restricted yet the PROBE is a read, or, '
    assert.ok(
      flat(SPAN_CLAIM_SYSTEM_PROMPT).includes(
        `${basis}while anonymousWrite is none, every cited restriction guards a different entity, only reads`,
      ),
    )
    // The reviewer is told to state the very basis the check accepts.
    const standard = /UNAUTHENTICATED WRITE\.([^]*?)STORED SCRIPT\./.exec(
      flat(defenseAttorneySystemPromptOf()),
    )?.[1]
    assert.ok(standard?.includes('(restrictionBasis same_entity_same_operation_restricted, '))
  })

  test('DECOY: a checked sender, an open route or an unrelated guard still is one', () => {
    for (const rule of [
      'Report contradicted when the cited handler lines check a signature, a secret, the caller',
      'or show that anyone is meant to send the request',
      'or when every cited restriction guards state other than what changed',
    ])
      assert.ok(clause?.includes(rule), rule)
  })
})

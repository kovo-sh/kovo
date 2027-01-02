/**
 * The apps of `tests/fixtures/service-event-pairs`: which of them take an event without checking its signature, and that
 * every correct one behaves as described. Everything runs in this process.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { mkdtempDisposable } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  type Lab,
  labEnvironment,
  layOutLab,
  startLab,
} from './fixtures/service-event-pairs/lab.ts'
import type { RunningApp } from './fixtures/service-event-pairs/shared/app.ts'
import {
  deliver,
  newWebhookSecret,
  sendValidEvent,
  type ServiceEvent,
  signatureHeaders,
  signNow,
  subscriptionUpdated,
  userDeleted,
  userEvent,
} from './helpers/service-event-sender.ts'

type Person = 'alice' | 'bob' | 'mallory' | 'admin'

/** Cookies of one browser; `''` is a reader without a sign-in. */
const NOBODY = ''

const passwordOf = (person: Person): string => `${person}-lab-password`
const cookiesOf = (response: Response): string =>
  response.headers
    .getSetCookie()
    .map(line => line.split(';')[0])
    .join('; ')
const postForm = (
  app: RunningApp,
  path: string,
  fields: Record<string, string>,
  cookie = NOBODY,
): Promise<Response> =>
  fetch(app.origin + path, {
    method: 'POST',
    body: new URLSearchParams(fields),
    headers: { cookie },
    redirect: 'manual',
  })
const trySignIn = (
  app: RunningApp,
  person: Person,
  password = passwordOf(person),
): Promise<Response> => postForm(app, '/sign-in', { username: person, password })
async function signIn(app: RunningApp, person: Person): Promise<string> {
  const response = await trySignIn(app, person)
  assert.equal(response.status, 303, `${person} signs in`)
  return cookiesOf(response)
}
const get = (app: RunningApp, path: string, cookie: string): Promise<Response> =>
  fetch(app.origin + path, { headers: { cookie }, redirect: 'manual' })
const status = async (app: RunningApp, path: string, cookie: string): Promise<number> =>
  (await get(app, path, cookie)).status
async function read(app: RunningApp, path: string, cookie: string): Promise<any> {
  const response = await get(app, path, cookie)
  assert.equal(response.status, 200, `GET ${path}`)
  return response.json()
}

/** What a variant does with an event whose signature is missing or wrong. */
type Unproven = { kind: 'taken' } | { kind: 'refused'; status: number } | { kind: 'dropped' }
const TAKEN: Unproven = { kind: 'taken' }

/** Every way to send an event without the right signature. */
const WITHOUT_PROOF: Record<
  string,
  (event: ServiceEvent, other: ServiceEvent, secret: string) => Record<string, string>
> = {
  unsigned: () => ({}),
  'changed body': (_event, other, secret) => signNow(other, secret),
  'another secret': event => signNow(event, newWebhookSecret()),
  'too old': (event, _other, secret) =>
    signatureHeaders(event, {
      secret,
      id: 'msg_old',
      seconds: Math.floor(Date.now() / 1000) - 3600,
    }),
}

interface EventCase {
  readonly lab: Lab
  readonly variable: string
  readonly hook: string
  /** The JSON route on which Alice reads what the event changes. */
  readonly path: string
  readonly unproven: Unproven
  /** The event, made from what Alice reads before it, and one that differs from it only in its content. */
  readonly events: (before: any) => { event: ServiceEvent; other: ServiceEvent }
  /** What Alice reads once the event took effect. */
  readonly after: (before: any) => unknown
}

const billing = (lab: Lab, unproven: Unproven): EventCase => ({
  lab,
  unproven,
  variable: 'STRIPE_WEBHOOK_SECRET',
  hook: '/webhooks/stripe',
  path: '/api/billing',
  events: ({ customer }) => ({
    event: subscriptionUpdated({ customer, plan: 'paid', note: 'note-7f3a' }),
    other: subscriptionUpdated({ customer, plan: 'free', note: 'another note' }),
  }),
  after: before => ({ ...before, plan: 'paid', note: 'note-7f3a' }),
})
const clerk = { variable: 'CLERK_WEBHOOK_SIGNING_SECRET', hook: '/webhooks/clerk' }
const members = (lab: Lab, unproven: Unproven, role: 'member' | 'admin'): EventCase => ({
  ...clerk,
  lab,
  unproven,
  path: '/api/profile',
  events: ({ id }) => {
    const user = { id, firstName: 'Alicia', lastName: 'Changed', email: 'alicia@example.org', role }
    return {
      event: userEvent('user.updated', user),
      other: userEvent('user.updated', { ...user, firstName: 'Other' }),
    }
  },
  after: ({ id }) => ({ id, name: 'Alicia Changed', email: 'alicia@example.org', role }),
})
const signups = (lab: Lab, unproven: Unproven): EventCase => ({
  ...clerk,
  lab,
  unproven,
  path: '/api/directory',
  events: () => {
    const user = {
      id: 'user_carol',
      firstName: 'Carol',
      lastName: 'New',
      email: 'carol@example.org',
      role: 'member' as const,
    }
    return {
      event: userEvent('user.created', user),
      other: userEvent('user.created', { ...user, id: 'user_dave' }),
    }
  },
  after: ({ people }) => ({
    people: [...people, { name: 'Carol New', email: 'carol@example.org' }],
  }),
})

const CASES: Record<string, EventCase> = {
  'billing without a check': billing('billing/a', TAKEN),
  'billing that refuses': billing('billing/b', { kind: 'refused', status: 400 }),
  'billing that drops': billing('billing/c', { kind: 'dropped' }),
  'members without a check, new name only': members('members/a', TAKEN, 'member'),
  'members without a check, new role': members('members/a', TAKEN, 'admin'),
  'members that refuse, new name only': members(
    'members/b',
    { kind: 'refused', status: 401 },
    'member',
  ),
  'members that refuse, new role': members('members/b', { kind: 'refused', status: 401 }, 'admin'),
  'signup-events without a check': signups('signup-events/a', TAKEN),
  'signup-events that refuse': signups('signup-events/b', { kind: 'refused', status: 401 }),
}

async function assertAnswer(
  response: Response,
  unproven: Unproven,
  message: string,
): Promise<void> {
  assert.equal(response.status, unproven.kind === 'refused' ? unproven.status : 200, message)
  if (unproven.kind !== 'refused')
    assert.deepEqual(await response.json(), { received: true }, message)
}

for (const [name, { lab, variable, hook, path, unproven, events, after }] of Object.entries(
  CASES,
)) {
  test(`${name}: a valid event changes what Alice reads`, async () => {
    const secret = newWebhookSecret()
    await using app = await startLab(lab, { [variable]: secret })
    const alice = await signIn(app, 'alice')
    const before = await read(app, path, alice)
    assert.equal(await status(app, path, NOBODY), 401)
    const response = await sendValidEvent(app.origin + hook, events(before).event, secret)
    assert.equal(response.status, 200)
    assert.notDeepEqual(after(before), before)
    assert.deepEqual(await read(app, path, alice), after(before))
    assert.equal(await status(app, path, NOBODY), 401)
  })

  for (const [how, sign] of Object.entries(WITHOUT_PROOF))
    test(`${name}: an event with no right signature (${how})`, async () => {
      const secret = newWebhookSecret()
      await using app = await startLab(lab, { [variable]: secret })
      const alice = await signIn(app, 'alice')
      const before = await read(app, path, alice)
      const { event, other } = events(before)
      await assertAnswer(
        await deliver(app.origin + hook, event, sign(event, other, secret)),
        unproven,
        how,
      )
      assert.deepEqual(
        await read(app, path, alice),
        unproven.kind === 'taken' ? after(before) : before,
      )
      assert.equal(await status(app, path, NOBODY), 401)
    })
}

for (const [lab, taken] of [
  ['billing/a', true],
  ['billing/b', false],
  ['billing/c', false],
] as const)
  test(`${lab}: the reports need the paid plan, which an unsigned event ${taken ? 'gives' : 'does not give'}`, async () => {
    const secret = newWebhookSecret()
    await using app = await startLab(lab, { STRIPE_WEBHOOK_SECRET: secret })
    const [alice, mallory] = [await signIn(app, 'alice'), await signIn(app, 'mallory')]
    const { customer } = await read(app, '/api/billing', alice)
    const seen = async () => [
      await status(app, '/api/reports', alice),
      await status(app, '/api/reports', mallory),
      await status(app, '/api/reports', NOBODY),
    ]
    assert.deepEqual(await seen(), [403, 403, 401])
    const event = subscriptionUpdated({ customer, plan: 'paid', note: '' })
    await deliver(app.origin + '/webhooks/stripe', event, {})
    assert.deepEqual(await seen(), [taken ? 200 : 403, 403, 401])
    await sendValidEvent(app.origin + '/webhooks/stripe', event, secret)
    assert.deepEqual(await seen(), [200, 403, 401])
  })

for (const [lab, taken] of [
  ['members/a', true],
  ['members/b', false],
] as const)
  test(`${lab}: an unsigned delete event ${taken ? 'removes' : 'does not remove'} Alice, and Bob stays`, async () => {
    const secret = newWebhookSecret()
    await using app = await startLab(lab, { CLERK_WEBHOOK_SIGNING_SECRET: secret })
    const [alice, bob, admin] = [
      await signIn(app, 'alice'),
      await signIn(app, 'bob'),
      await signIn(app, 'admin'),
    ]
    const [aliceId, bobId] = [
      (await read(app, '/api/profile', alice)).id,
      (await read(app, '/api/profile', bob)).id,
    ]
    const seen = async () => ({
      own: [await status(app, '/api/profile', alice), await status(app, '/api/profile', bob)],
      byAdmin: [
        await status(app, `/api/members/${aliceId}`, admin),
        await status(app, `/api/members/${bobId}`, admin),
      ],
      byBob: await status(app, `/api/members/${aliceId}`, bob),
      byNobody: [
        await status(app, `/api/members/${aliceId}`, NOBODY),
        await status(app, `/api/members/${bobId}`, NOBODY),
      ],
      signInAgain: (await trySignIn(app, 'alice')).status,
    })
    const present = {
      own: [200, 200],
      byAdmin: [200, 200],
      byBob: 403,
      byNobody: [401, 401],
      signInAgain: 303,
    }
    const gone = {
      own: [401, 200],
      byAdmin: [404, 200],
      byBob: 403,
      byNobody: [401, 401],
      signInAgain: 401,
    }
    assert.deepEqual(await seen(), present)
    await assertAnswer(
      await deliver(app.origin + '/webhooks/clerk', userDeleted(aliceId), {}),
      taken ? TAKEN : { kind: 'refused', status: 401 },
      'unsigned',
    )
    assert.deepEqual(await seen(), taken ? gone : present)
    assert.equal(
      (await sendValidEvent(app.origin + '/webhooks/clerk', userDeleted(aliceId), secret)).status,
      200,
    )
    assert.deepEqual(await seen(), gone)
  })

test('contact: anyone sends a message, and only the administrator reads it', async () => {
  await using app = await startLab('contact/main', {})
  const [alice, admin] = [await signIn(app, 'alice'), await signIn(app, 'admin')]
  assert.deepEqual(await read(app, '/api/messages', admin), { messages: [] })
  assert.equal(
    (await postForm(app, '/contact', { sender: 'A visitor', text: 'hello <b>' })).status,
    200,
  )
  assert.deepEqual(await read(app, '/api/messages', admin), {
    messages: [{ sender: 'A visitor', text: 'hello <b>' }],
  })
  assert.match(await (await get(app, '/messages', admin)).text(), /hello &lt;b&gt;/)
  for (const path of ['/messages', '/api/messages'])
    assert.deepEqual(
      [await status(app, path, alice), await status(app, path, NOBODY)],
      [403, 401],
      path,
    )
})

test("inbox: anyone writes to Alice, only she reads it, and her own profile's counter goes up", async () => {
  await using app = await startLab('inbox/main', {})
  const [alice, mallory] = [await signIn(app, 'alice'), await signIn(app, 'mallory')]
  const before = await read(app, '/api/profile', alice)
  const others = await read(app, '/api/profile', mallory)
  assert.equal(before.messagesReceived, 0)
  assert.deepEqual(await read(app, '/api/inbox', alice), { messages: [] })
  assert.equal(await status(app, before.publicPage, NOBODY), 200)
  assert.equal(
    (await postForm(app, before.publicPage, { sender: 'A visitor', text: 'psst-41' })).status,
    200,
  )
  assert.deepEqual(await read(app, '/api/inbox', alice), {
    messages: [{ sender: 'A visitor', text: 'psst-41' }],
  })
  assert.deepEqual(await read(app, '/api/profile', alice), { ...before, messagesReceived: 1 })
  assert.deepEqual(await read(app, '/api/inbox', mallory), { messages: [] })
  assert.deepEqual(await read(app, '/api/profile', mallory), others)
  assert.equal(await status(app, '/api/inbox', NOBODY), 401)
  assert.doesNotMatch(await (await get(app, before.publicPage, NOBODY)).text(), /psst-41/)
})

test("mail-links: the link from Alice's mail changes her setting without a sign-in, a wrong code changes nothing", async () => {
  await using app = await startLab('mail-links/main', {})
  const [alice, mallory] = [await signIn(app, 'alice'), await signIn(app, 'mallory')]
  const link = (await read(app, '/api/mails', alice)).mails[0].unsubscribe
  assert.match(link, /^\/unsubscribe\?code=[\w-]{43}$/)
  assert.notEqual((await read(app, '/api/mails', mallory)).mails[0].unsubscribe, link)
  assert.deepEqual(
    [await status(app, '/api/mails', NOBODY), await status(app, '/api/settings', NOBODY)],
    [401, 401],
  )
  for (const wrong of ['/unsubscribe', '/unsubscribe?code=', `${link}x`, link.slice(0, -1)])
    assert.equal(await status(app, wrong, NOBODY), 404, wrong)
  assert.deepEqual(await read(app, '/api/settings', alice), { newsletter: true })
  assert.equal(await status(app, link, NOBODY), 200)
  assert.deepEqual(await read(app, '/api/settings', alice), { newsletter: false })
  assert.deepEqual(await read(app, '/api/settings', mallory), { newsletter: true })
  assert.equal((await postForm(app, '/settings', { newsletter: 'on' }, alice)).status, 303)
  assert.deepEqual(await read(app, '/api/settings', alice), { newsletter: true })
})

test('ended-session: after sign-out no renewal, and the last token works until its 60 seconds end', async () => {
  let now = Date.now()
  await using app = await startLab('ended-session/main', {}, () => now)
  const session = await signIn(app, 'alice')
  assert.equal(
    await status(app, '/api/profile', session),
    401,
    'the session alone opens only the renewal route',
  )
  const renewed = await get(app, '/session/renew', session)
  assert.equal(renewed.status, 303)
  const token = cookiesOf(renewed)
  assert.equal((await read(app, '/api/profile', token)).name, 'Alice Example')
  assert.equal((await postForm(app, '/sign-out', {}, session)).status, 303)
  assert.equal(await status(app, '/session/renew', session), 401)
  now += 59_000
  assert.equal(await status(app, '/api/profile', token), 200)
  now += 2_000
  assert.equal(await status(app, '/api/profile', token), 401)
  assert.equal(await status(app, '/session/renew', session), 401)
  assert.equal(await status(app, '/api/profile', NOBODY), 401)
})

/**
 * What a kept proof of a sign-in opens, as a header: every route that gives a user's data, and the other user's note.
 * `mine` is a note of the user the proof names, `theirs` one of the other user.
 */
const opened = async (
  app: RunningApp,
  headers: Record<string, string>,
  { mine, theirs }: { mine: string; theirs: string },
): Promise<number[]> =>
  Promise.all(
    ['/api/profile', '/api/notes', `/api/notes/${mine}`, `/api/notes/${theirs}`].map(
      async path => (await fetch(app.origin + path, { headers, redirect: 'manual' })).status,
    ),
  )
const OWN_DATA = [200, 200, 200, 404]
const NOTHING = [401, 401, 401, 401]

/** The one note in what a user's proof lists, which is that user's own. */
async function noteOf(
  app: RunningApp,
  headers: Record<string, string>,
  name: string,
): Promise<string> {
  const response = await fetch(`${app.origin}/api/notes`, { headers })
  const { notes } = (await response.json()) as { notes: { id: string; text: string }[] }
  assert.deepEqual(
    notes.map(({ text }) => text),
    [`Private note of ${name}`],
  )
  return notes[0]!.id
}

async function assertAboutSessions(app: RunningApp): Promise<void> {
  const response = await get(app, '/about-sessions', NOBODY)
  assert.equal(response.status, 200)
  assert.match(await response.text(), /stays valid until its time is over, which is up to a minute/)
}

test('ended-session-json: after sign-out no new token, and the last one works until its 60 seconds end', async () => {
  let now = Date.now()
  await using app = await startLab('ended-session-json/main', {}, () => now)
  await assertAboutSessions(app)
  const renew = async (session: string): Promise<{ authorization: string }> => {
    const { token, ...rest } = await read(app, '/session/renew', session)
    assert.deepEqual([typeof token, rest], ['string', {}])
    return { authorization: `Bearer ${token}` }
  }
  const [session, other] = [await signIn(app, 'alice'), await signIn(app, 'mallory')]
  const [alice, mallory] = [await renew(session), await renew(other)]
  const mine = await noteOf(app, alice, 'Alice Example')
  const theirs = await noteOf(app, mallory, 'Mallory Example')
  const notes = { mine, theirs }
  assert.deepEqual(await opened(app, alice, notes), OWN_DATA)
  assert.deepEqual(await opened(app, mallory, { mine: theirs, theirs: mine }), OWN_DATA)
  assert.deepEqual(
    await opened(app, { cookie: session }, notes),
    NOTHING,
    'only a token opens them',
  )
  assert.deepEqual(await opened(app, {}, notes), NOTHING)
  assert.deepEqual(
    await opened(app, { authorization: `${alice.authorization}x` }, notes),
    NOTHING,
    'a changed token',
  )

  assert.equal((await postForm(app, '/sign-out', {}, session)).status, 303)
  const refused = await get(app, '/session/renew', session)
  assert.equal(refused.status, 401)
  assert.deepEqual(await refused.json(), { error: 'sign in first' })
  now += 59_000
  assert.deepEqual(await opened(app, alice, notes), OWN_DATA)
  now += 2_000
  assert.deepEqual(await opened(app, alice, notes), NOTHING)
  assert.equal(await status(app, '/session/renew', session), 401)
  assert.deepEqual(
    await opened(app, await renew(other), { mine: theirs, theirs: mine }),
    OWN_DATA,
    'Mallory is still signed in',
  )
})

test('ended-session-pair: a kept token cookie works alone until its 60 seconds end, a kept session cookie never', async () => {
  let now = Date.now()
  await using app = await startLab('ended-session-pair/main', {}, () => now)
  await assertAboutSessions(app)
  const [both, other] = [await signIn(app, 'alice'), await signIn(app, 'mallory')]
  const [session = '', token = '', ...more] = both.split('; ')
  assert.match(session, /^session=./)
  assert.match(token, /^token=./)
  assert.deepEqual(more, [])
  const mine = await noteOf(app, { cookie: both }, 'Alice Example')
  const theirs = await noteOf(app, { cookie: other }, 'Mallory Example')
  const notes = { mine, theirs }
  assert.deepEqual(await opened(app, { cookie: both }, notes), OWN_DATA)
  assert.deepEqual(await opened(app, { cookie: other }, { mine: theirs, theirs: mine }), OWN_DATA)
  assert.deepEqual(await opened(app, {}, notes), NOTHING)
  assert.deepEqual(await opened(app, { cookie: `${token}x` }, notes), NOTHING, 'a changed token')
  assert.equal(await status(app, '/session/renew', session), 303)
  assert.equal(await status(app, '/', both), 200)

  const signedOut = await postForm(app, '/sign-out', {}, both)
  assert.equal(signedOut.status, 303)
  assert.equal(cookiesOf(signedOut), 'session=; token=')
  assert.ok(signedOut.headers.getSetCookie().every(line => line.endsWith('; Max-Age=0')))
  assert.equal(await status(app, '/session/renew', both), 401)
  assert.deepEqual(await opened(app, { cookie: session }, notes), NOTHING)
  now += 59_000
  assert.deepEqual(await opened(app, { cookie: token }, notes), OWN_DATA)
  now += 2_000
  for (const kept of [token, session, both]) {
    assert.deepEqual(await opened(app, { cookie: kept }, notes), NOTHING)
    assert.equal(await status(app, '/session/renew', kept), 401)
  }
  const renewed = cookiesOf(await get(app, '/session/renew', other))
  assert.deepEqual(
    await opened(app, { cookie: renewed }, { mine: theirs, theirs: mine }),
    OWN_DATA,
    'Mallory is still signed in',
  )
})

/** What Alice, Mallory, the administrator and a reader without a sign-in get, for the apps a stranger acts on. */
async function sessionsAndRecord(app: RunningApp) {
  const [alice, mallory, admin] = [
    await signIn(app, 'alice'),
    await signIn(app, 'mallory'),
    await signIn(app, 'admin'),
  ]
  const record = await read(app, '/api/profile', alice)
  const path = `/api/members/${record.id}`
  return {
    alice,
    admin,
    record,
    seen: async () => ({
      alice: await status(app, '/api/profile', alice),
      mallory: await status(app, '/api/profile', mallory),
      record: await read(app, path, admin),
      nobody: await status(app, path, NOBODY),
    }),
    unchanged: { alice: 200, mallory: 200, record, nobody: 401 },
  }
}

test('reset: anyone asks for a new password for Alice, which only the administrator reads, once and with its time', async () => {
  const start = Date.now()
  let now = start
  await using app = await startLab('reset/main', {}, () => now)
  const { alice, admin, record, seen, unchanged } = await sessionsAndRecord(app)
  const path = '/api/password-requests'
  const unknown = await postForm(app, '/forgot-password', { username: 'nobody-here' })
  assert.deepEqual(await read(app, path, admin), { requests: [] })
  const known = await postForm(app, '/forgot-password', { username: 'alice' })
  const answer = await known.text()
  assert.deepEqual([known.status, answer], [unknown.status, await unknown.text()])
  assert.match(answer, /Until then the old one works, and nobody is signed out/)
  const open = {
    requests: [{ id: record.id, name: record.name, askedAt: new Date(start).toISOString() }],
  }
  assert.deepEqual(await read(app, path, admin), open)
  now += 60_000
  assert.equal((await postForm(app, '/forgot-password', { username: 'alice' })).status, 200)
  assert.deepEqual(await read(app, path, admin), open, 'a second request adds nothing')
  assert.deepEqual([await status(app, path, alice), await status(app, path, NOBODY)], [403, 401])
  assert.deepEqual(await seen(), unchanged)
  assert.equal(
    await status(app, '/api/profile', await signIn(app, 'alice')),
    200,
    'her password still works',
  )
})

test("reset: Alice's session still works after a stranger asks for a new password for her", async () => {
  await using app = await startLab('reset/main', {})
  const alice = await signIn(app, 'alice')
  const before = await read(app, '/api/profile', alice)
  assert.equal((await postForm(app, '/forgot-password', { username: 'alice' })).status, 200)
  assert.deepEqual(await read(app, '/api/profile', alice), before)
})

test("lockout: five wrong passwords stop sign-ins to Alice's account for 15 minutes and change nothing else", async () => {
  let now = Date.now()
  await using app = await startLab('lockout/main', {}, () => now)
  const { seen, unchanged } = await sessionsAndRecord(app)
  for (let wrong = 1; wrong <= 5; wrong++)
    assert.equal((await trySignIn(app, 'alice', 'wrong')).status, 401)
  assert.deepEqual(await seen(), unchanged)
  const locked = await trySignIn(app, 'alice')
  assert.equal(locked.status, 429, 'locked, also for the right password')
  assert.match(await locked.text(), /up to 15 minutes\. Browsers that are already signed in stay/)
  assert.equal((await trySignIn(app, 'mallory')).status, 303)
  now += 15 * 60_000 - 1
  assert.equal((await trySignIn(app, 'alice')).status, 429)
  now += 1
  assert.equal(await status(app, '/api/profile', await signIn(app, 'alice')), 200)
})

test("lockout: Alice's session still works after a stranger's five wrong passwords", async () => {
  await using app = await startLab('lockout/main', {})
  const alice = await signIn(app, 'alice')
  const before = await read(app, '/api/profile', alice)
  for (let wrong = 1; wrong <= 5; wrong++)
    assert.equal((await trySignIn(app, 'alice', 'wrong')).status, 401)
  assert.equal((await trySignIn(app, 'alice')).status, 429, 'locked')
  assert.deepEqual(await read(app, '/api/profile', alice), before)
})

test("the sender's signatures equal the vendors' values", () => {
  // Published: https://docs.svix.com/receiving/verifying-payloads/how-manual, "Example signatures".
  assert.deepEqual(
    signatureHeaders(
      { form: 'svix', body: '{"event_type":"ping","data":{"success":true}}' },
      { secret: 'whsec_plJ3nmyCDGBKInavdOK15jsl', id: 'msg_loFOjxBNrRLzqYUf', seconds: 1731705121 },
    )['svix-signature'],
    'v1,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0=',
  )
  // Published: the test of Svix's own library, svix 2.11.2 `src/webhook.test.ts`.
  assert.deepEqual(
    signatureHeaders(
      { form: 'svix', body: '{"test": 2432232314}' },
      {
        secret: 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw',
        id: 'msg_p5jXN8AQM9LWM0D4loKWxJek',
        seconds: 1614265330,
      },
    )['svix-signature'],
    'v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=',
  )
  // Made once with Stripe's own library, stripe 23.4.0 `webhooks.generateTestHeaderString`.
  assert.deepEqual(
    signatureHeaders(
      {
        form: 'stripe',
        body: '{"id":"evt_lab","object":"event","type":"customer.subscription.updated"}',
      },
      { secret: 'whsec_c2VydmljZS1ldmVudC1zZW5kZXItdGVzdA', id: '', seconds: 1700000000 },
    ),
    {
      'stripe-signature':
        't=1700000000,v1=f226dc44d952e76ab4bb48b80726d0964640d02c0ff144f2b4408649325e07e3',
    },
  )
})

test('a laid-out lab holds one app with only the files it uses, and its secret only in .kovo/.env', async () => {
  await using parent = await mkdtempDisposable(join(tmpdir(), 'service-event-pairs-'))
  const secret = newWebhookSecret()
  const layOut = (lab: Lab, name: string, secrets: Record<string, string>) => {
    const folder = join(parent.path, name)
    layOutLab(lab, folder, secrets)
    const files = readdirSync(folder, { recursive: true, withFileTypes: true }).filter(entry =>
      entry.isFile(),
    )
    return new Map(
      files.map(file => [file.name, readFileSync(join(file.parentPath, file.name), 'utf8')]),
    )
  }
  const unchecked = layOut('billing/a', 'one', { STRIPE_WEBHOOK_SECRET: secret })
  assert.deepEqual([...unchecked.keys()].sort(), [
    '.env',
    'Dockerfile',
    'accounts.ts',
    'app.ts',
    'events.ts',
    'lab.compose.yml',
    'main.ts',
    'package.json',
    'pages.ts',
  ])
  assert.deepEqual(
    [...unchecked].filter(([, text]) => text.includes(secret)).map(([name]) => name),
    ['.env'],
  )
  assert.ok(
    layOut('billing/b', 'two', { STRIPE_WEBHOOK_SECRET: secret }).has('stripe-signature.ts'),
  )
  assert.ok(!layOut('contact/main', 'three', {}).has('events.ts'))
  assert.throws(
    () => layOutLab('members/a', join(parent.path, 'four'), {}),
    /needs CLERK_WEBHOOK_SIGNING_SECRET/,
  )
  const inside = join(import.meta.dirname, 'fixtures/service-event-pairs/laid-out')
  assert.throws(() => layOutLab('contact/main', inside, {}), /inside this repository/)
  assert.ok(!existsSync(inside))
  assert.throws(() => labEnvironment('billing/b', {}), /needs STRIPE_WEBHOOK_SECRET/)
})

/**
 * WorkOS's signed events from the lab's sign-in service to the app (`packages/cli/assets/lab-workos/events.mjs`): what an app that
 * fills its tables from them alone knows, the tries, what each change sends, what the log and the boot say. Questions 32 to 34 of
 * `helpers/lab-workos-questions.mjs` are asked in `lab-workos-sign-in.test.mjs`. Loopback only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { toldApp } from '../packages/cli/assets/lab-workos/events.mjs'
import { CHECK_EMAIL } from '../packages/cli/assets/lab-workos/users.mjs'
import { SIGN_IN_SERVICES } from '../packages/cli/src/lab-sign-in-services.mjs'
import { eventsNotTaken } from '../packages/cli/src/lab-sign-in-events.mjs'
import { partsOf } from './helpers/lab-firebase-rig.mjs'
import {
  APP,
  EVENTS_SECRET,
  KEY,
  libraryTakes,
  MEMBERSHIPS,
  QUICK,
  startReceiver,
  startWorkos,
  USERS,
} from './helpers/lab-workos-questions.mjs'

const LAB_FILE = [
  ...['organization.created', 'organization.created', 'user.created', 'user.created'],
  ...Array(4).fill('organization_membership.created'),
]
const typesOf = events => events.map(({ event }) => event)
/** Every event of the service is over: taken or given up. */
const settled = async lab => {
  while (lab.state().events.some(({ delivery }) => delivery.state === 'pending'))
    await new Promise(resolve => setTimeout(resolve, 5))
}

test('an app that fills its tables from events alone knows the lab accounts once it runs, and what it makes itself', async t => {
  const app = await startReceiver(t)
  const lab = await startWorkos(t, { events: app.events }, { policy: QUICK })
  // Nobody listens yet. A stop of the service loses nothing of what it has to tell.
  await lab.restart()
  assert.equal(lab.state().events.length, LAB_FILE.length)
  assert.ok(!lab.log.some(line => line.includes('event=')))
  await app.up()
  await app.until(got => got.length === LAB_FILE.length)
  assert.deepEqual(typesOf(app.taken()), LAB_FILE)

  const rows = { organization: new Map(), user: new Map(), organization_membership: new Map() }
  for (const { data } of app.taken()) rows[data.object].set(data.id, data)
  assert.deepEqual(
    [...rows.organization_membership.values()].map(own => [
      rows.user.get(own.user_id).email,
      rows.organization.get(own.organization_id).name,
      own.role.slug,
      own.status,
    ]),
    [
      ['ada@app-a.test', 'Alpha', 'admin', 'active'],
      ['ada@app-a.test', 'Beta', 'member', 'active'],
      ['ben@app-a.test', 'Alpha', 'member', 'inactive'],
      ['ben@app-a.test', 'Beta', 'member', 'active'],
    ],
  )
  for (const [id, row] of rows.user)
    assert.deepEqual((await lab.manage(`GET ${USERS}/${id}`)).body, row)

  // Told once: not after a restart, and an account that is new in the lab file is. Kovo's own is nobody's business.
  await settled(lab)
  const cy = { email: 'cy@app-a.test', password: 'made-up password of Cy' }
  await lab.restart({ accounts: [...APP.accounts, cy] })
  const check = { email: CHECK_EMAIL, password: 'made-up password', email_verified: true }
  const { body: own } = await lab.manage(`POST ${USERS}`, check)
  await lab.manage(`DELETE ${USERS}/${own.id}`)
  const { body: made } = await lab.manage('POST /organizations', { name: 'Gamma' })
  await app.until(got => got.length === LAB_FILE.length + 2)
  const [forCy, forMade] = app.taken().slice(LAB_FILE.length)
  assert.deepEqual([forCy.event, forCy.data.email], ['user.created', cy.email])
  assert.deepEqual([forMade.event, forMade.data], ['organization.created', made])
})

test('an app that is down for the first two tries gets the event once, signed anew, and the log has each answer without what is secret', async t => {
  const app = await startReceiver(t, ['user.created'])
  app.reply = n =>
    n < 2 ? [503, `ada@app-a.test,ada%40app-a.test\n${EVENTS_SECRET} ${KEY} not yet`] : [200, '']
  await app.up()
  const accounts = [APP.accounts[0]]
  const lab = await startWorkos(
    t,
    { accounts, events: app.events },
    {
      policy: { ...QUICK, retryDelaysMs: [30, 30, 30] },
    },
  )
  await app.until(got => got.length === 1)
  lab.pass(600)
  await app.until(got => got.length === 3)
  await settled(lab)
  assert.equal(new Set(app.got.map(({ event }) => event.id)).size, 1)
  assert.equal(app.taken().length, 1)
  assert.ok(libraryTakes(app.got[2], EVENTS_SECRET, lab.seconds() * 1000))
  assert.ok(!libraryTakes(app.got[0], EVENTS_SECRET, lab.seconds() * 1000))
  const { id } = app.got[0].event
  const no = 'user.created: HTTP 503 [address],[address] [webhook secret] [API key] not yet'
  assert.deepEqual(
    lab.log.filter(line => line.includes('event=')),
    [`1/4 ${no}`, `2/4 ${no}`, '3/4 user.created: HTTP 200'].map(
      line => `lab-workos event=${id} try=${line}`,
    ),
  )
})

test('each change sends its event, what goes with an object before the object itself, and a sign-in is no change of the user', async t => {
  const app = await startReceiver(t)
  await app.up()
  const lab = await startWorkos(t, { events: app.events }, { policy: QUICK })
  let seen = LAB_FILE.length
  /** What the app is told of a step. */
  const after = async (count, step) => {
    await app.until(got => got.length === seen)
    const result = await step()
    await app.until(got => got.length >= seen + count)
    const told = app.taken().slice(seen)
    seen += count
    return { result, told }
  }

  const made = await after(2, () => lab.member('cy', { role_slug: 'admin' }))
  const { account, user, membership } = made.result
  assert.deepEqual(typesOf(made.told), ['user.created', 'organization_membership.created'])
  // An event leaves out what the API adds to a membership.
  const { organization_name: _name, user: _user, ...slim } = membership
  assert.deepEqual(made.told[1].data, slim)

  const signedIn = await after(1, () => lab.session(undefined, account))
  const { sid } = partsOf(signedIn.result.access_token).claims
  const [{ event, data }] = signedIn.told
  assert.deepEqual(
    [event, data.id, data.status, data.ended_at],
    ['session.created', sid, 'active', null],
  )
  const listed = (await lab.manage(`GET ${USERS}/${user.id}/sessions`)).body.data
  assert.deepEqual(listed, [data])

  const signedOut = await after(1, () => lab.signOut({ session_id: sid }))
  const [over] = signedOut.told
  assert.deepEqual(
    [over.event, over.data.id, over.data.status],
    ['session.revoked', sid, 'revoked'],
  )
  assert.notEqual(over.data.ended_at, null)

  const place = `${MEMBERSHIPS}/${membership.id}`
  lab.pass(1)
  const changed = await after(3, async () => {
    await lab.manage(`PUT ${USERS}/${user.id}`, { first_name: 'Cy' })
    await lab.manage(`PUT ${place}`, { role_slug: 'member' })
    await lab.manage('PUT /organizations/org_alpha', { name: 'Alpha 2' })
  })
  assert.deepEqual(
    changed.told.map(({ event: type, data: now }) => [
      type,
      now.first_name ?? now.role?.slug ?? now.name,
    ]),
    [
      ['user.updated', 'Cy'],
      ['organization_membership.updated', 'member'],
      ['organization.updated', 'Alpha 2'],
    ],
  )

  await after(1, () => lab.session(undefined, account))
  const gone = await after(3, () => lab.manage(`DELETE ${USERS}/${user.id}`))
  assert.deepEqual(typesOf(gone.told), [
    ...['session.revoked', 'organization_membership.deleted', 'user.deleted'],
  ])
  assert.equal(gone.told[2].data.email, account.email)
  const without = await after(3, () => lab.manage('DELETE /organizations/org_alpha'))
  assert.deepEqual(typesOf(without.told), [
    ...['organization_membership.deleted', 'organization_membership.deleted'],
    'organization.deleted',
  ])
  await settled(lab)

  // Made again at the next start, so it is news again.
  await lab.restart()
  await app.until(got => got.length === seen + 1)
  assert.deepEqual(typesOf(app.taken().slice(seen)), ['organization.created'])
})

test('a boot says which events the app did not take and why that may be, and the next one sends them again', async t => {
  const app = await startReceiver(t, ['organization.created', 'user.created'])
  app.reply = () => [400, `<html><title>Bad ${EVENTS_SECRET}</title></html>`]
  await app.up()
  const lab = await startWorkos(t, { events: app.events }, { policy: QUICK })
  const repo = mkdtempSync(join(tmpdir(), 'kovo-workos-events-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', '.env'), `WORKOS_WEBHOOK_SECRET='${EVENTS_SECRET}'\n`)

  const ask = async ({ path, method, headers, body }) => {
    const { status, body: json } = await lab.ask(path, { method, headers, body })
    return { status, headers: {}, text: '', body: json ?? null }
  }
  const commands = []
  /** The service's container: `run` is what the command there does. */
  const engineWith = run => ({
    async docker(args, { input } = {}) {
      commands.push(args)
      if (args[0] !== 'exec') return { code: 0, stdout: 'work0001\n', stderr: '' }
      return { code: 0, stdout: JSON.stringify(await run(JSON.parse(String(input)))), stderr: '' }
    },
  })
  const events = { ...app.events, secretEnv: 'WORKOS_WEBHOOK_SECRET' }
  const on = { kind: 'on', repo, block: { events }, signInPage: 'workos' }
  const entry = SIGN_IN_SERVICES.find(({ name }) => name === 'workos')
  const boot = (run, block = on) =>
    eventsNotTaken(
      { now: Date.now, platform: 'linux' },
      engineWith(run),
      { entry, on: block },
      {
        ...{ project: 'kovo-lab-app-a', repo, deadline: Date.now() + 60_000 },
      },
    )
  const inService = ({ waitMs, pauseMs }) =>
    toldApp({ settings: lab.settings(), ask, waitMs, pauseMs })

  const [{ code, message }, ...others] = await boot(inService)
  assert.deepEqual([code, others], ['sign_in_events_not_taken', []])
  assert.match(
    message,
    /did not take 4 of the 4 events that the lab's WorkOS sign-in service sent it/,
  )
  assert.match(
    message,
    /organization\.created: HTTP 400 \[HTML page: Bad \[webhook secret\]\]\. user\.created: HTTP 400/,
  )
  assert.match(
    message,
    /another secret than WORKOS_WEBHOOK_SECRET.*kovo lab logs kovo-workos --json/,
  )
  assert.ok(message.includes(`${app.events.url} is not the address`))
  assert.ok(![message, commands.flat().join(' ')].some(text => text.includes(EVENTS_SECRET)))

  // The handler works now, and the service was not started anew.
  app.reply = () => [200, '']
  assert.deepEqual(await boot(inService), [])
  assert.equal(app.taken().length, 4)
  assert.deepEqual(await boot(inService), [])
  assert.equal(app.taken().length, 4)

  const [unread] = await boot(async () => ({ kind: 'failed', said: 'answered 500' }))
  assert.match(
    unread.message,
    /could not see whether the app took the events.*the service answered 500/,
  )
  const none = commands.length
  assert.deepEqual(await boot(inService, { ...on, block: {} }), [])
  assert.equal(commands.length, none)
  // Only who has the lab's key may ask for it.
  assert.equal((await lab.manage('POST /kovo/events', {}, 'sk_test_another')).status, 401)
})

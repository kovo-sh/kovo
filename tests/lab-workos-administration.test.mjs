/**
 * The calls of an app's server to the lab's WorkOS service (`packages/cli/assets/lab-workos/administration.mjs`): the key, the fields
 * of WorkOS's API description, pages of lists, what a change refuses, and what follows from one. Questions 25 to 31 of
 * `helpers/lab-workos-questions.mjs` are asked in `lab-workos-sign-in.test.mjs`. Loopback only.
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { administration } from '../packages/cli/assets/lab-workos/administration.mjs'
import { pageOf } from '../packages/cli/assets/lab-workos/lists.mjs'
import { partsOf } from './helpers/lab-firebase-rig.mjs'
import {
  APP,
  BEN,
  denied,
  KEY,
  MEMBERSHIPS,
  startWorkos,
  USERS,
} from './helpers/lab-workos-questions.mjs'

/** What the API description (S) says of each object: the names of its fields and their kinds; `?` for null as well. */
const DESCRIBED = {
  user: {
    ...{ object: 'string', id: 'string', email: 'string', email_verified: 'boolean' },
    ...{ first_name: 'string?', last_name: 'string?', name: 'string?', locale: 'string?' },
    ...{ profile_picture_url: 'string?', external_id: 'string?', metadata: 'object' },
    ...{ last_sign_in_at: 'time?', created_at: 'time', updated_at: 'time' },
  },
  organization: {
    ...{ object: 'string', id: 'string', name: 'string', domains: 'list', metadata: 'object' },
    ...{ external_id: 'string?', allow_profiles_outside_organization: 'boolean' },
    ...{ created_at: 'time', updated_at: 'time' },
  },
  organization_membership: {
    ...{ object: 'string', id: 'string', user_id: 'string', organization_id: 'string' },
    ...{ organization_name: 'string', status: 'string', directory_managed: 'boolean' },
    ...{ custom_attributes: 'object', role: 'object', roles: 'list', user: 'object' },
    ...{ created_at: 'time', updated_at: 'time' },
  },
  session: {
    ...{ object: 'string', id: 'string', user_id: 'string', organization_id: 'string' },
    ...{ ip_address: 'string?', user_agent: 'string?', auth_method: 'string', status: 'string' },
    ...{ expires_at: 'time', ended_at: 'time?', created_at: 'time', updated_at: 'time' },
  },
  role: {
    ...{ object: 'string', id: 'string', slug: 'string', name: 'string', description: 'string?' },
    ...{ type: 'string', resource_type_slug: 'string', permissions: 'list' },
    ...{ created_at: 'time', updated_at: 'time' },
  },
}
const isOf = {
  string: value => typeof value === 'string',
  boolean: value => typeof value === 'boolean',
  object: value => value !== null && typeof value === 'object' && !Array.isArray(value),
  list: value => Array.isArray(value),
  time: value => new Date(value).toISOString() === value,
}
function assertDescribed(given) {
  const fields = DESCRIBED[given.object]
  assert.deepEqual(Object.keys(given).sort(), Object.keys(fields).sort())
  for (const [name, kind] of Object.entries(fields)) {
    const isNull = kind.endsWith('?') && given[name] === null
    assert.ok(isNull || isOf[kind.replace('?', '')](given[name]), `${given.object}.${name}`)
  }
}
const idsOf = ({ body }) => body.data.map(({ id }) => id)

test('every call wants the key first, and answers with the fields of the API description', async t => {
  const lab = await startWorkos(t)
  const calls = administration({ settings: { roles: [] }, store: {}, now: () => 0 })
  assert.ok(calls.length > 0)
  for (const [call] of calls)
    for (const key of [null, 'sk_test_another'])
      assert.deepEqual(
        denied(await lab.manage(call.replace('*', 'x'), undefined, key)),
        [401, 'unauthorized'],
        call,
      )

  const ada = (await lab.session()).user
  const [place] = (await lab.manage(`GET ${MEMBERSHIPS}?user_id=${ada.id}&order=asc`)).body.data
  for (const path of [
    `${USERS}/${ada.id}`,
    '/organizations/org_alpha',
    `${MEMBERSHIPS}/${place.id}`,
  ]) {
    const { status, body } = await lab.manage(`GET ${path}`)
    assert.equal(status, 200)
    assertDescribed(body)
  }
  assertDescribed(place.user)
  assert.deepEqual(
    [place.organization_name, place.status, place.role, place.roles],
    ['Alpha', 'active', { slug: 'admin' }, [{ slug: 'admin' }]],
  )
  for (const path of [
    USERS,
    '/organizations',
    `${USERS}/${ada.id}/sessions`,
    `${MEMBERSHIPS}?organization_id=org_alpha`,
  ]) {
    const { body } = await lab.manage(`GET ${path}`)
    assert.deepEqual([body.object, Object.keys(body.list_metadata)], ['list', ['before', 'after']])
    assert.ok(body.data.length > 0)
    body.data.forEach(assertDescribed)
  }
  const roles = (await lab.manage('GET /authorization/roles')).body
  roles.data.forEach(assertDescribed)
  assert.deepEqual(
    roles.data.map(({ slug, permissions }) => [slug, permissions]),
    APP.roles.map(({ slug, permissions }) => [slug, permissions]),
  )
  const inAlpha = await lab.manage('GET /authorization/organizations/org_alpha/roles')
  assert.deepEqual(inAlpha.body, roles)

  const gone = [404, 'entity_not_found']
  for (const call of [
    `GET ${USERS}/user_x`,
    `GET ${USERS}/external_id/x`,
    `GET ${USERS}/external_id/%E0`,
    `GET ${USERS}/user_x/sessions`,
    `PUT ${USERS}/user_x`,
    'GET /organizations/org_x',
    'GET /organizations/external_id/x',
    'PUT /organizations/org_x',
    'DELETE /organizations/org_x',
    'GET /authorization/organizations/org_x/roles',
    `GET ${MEMBERSHIPS}/om_x`,
    `PUT ${MEMBERSHIPS}/om_x`,
    `PUT ${MEMBERSHIPS}/om_x/deactivate`,
    `DELETE ${MEMBERSHIPS}/om_x`,
  ])
    assert.deepEqual(denied(await lab.manage(call, call.startsWith('PUT') ? {} : undefined)), gone)
})

test('a page: its size, its order, what lies before and after it, and what a list refuses', async t => {
  const rows = ['a', 'b', 'c', 'd', 'e'].map(id => ({ id }))
  const page = (query, list) => {
    const { data, list_metadata: at } = pageOf(rows, new URLSearchParams(query), row => row, list)
    return [data.map(({ id }) => id).join(''), at.before, at.after]
  }
  const usual = { order: 'normal' }
  for (const [query, answer, list] of [
    ['', ['edcba', null, null]],
    ['limit=2', ['ed', null, 'd']],
    ['limit=2&after=d', ['cb', 'c', 'b']],
    ['limit=2&after=b', ['a', 'a', null]],
    ['limit=2&before=b', ['dc', 'd', 'c']],
    ['limit=2&before=d', ['e', null, 'e']],
    ['limit=2&order=asc', ['ab', null, 'b']],
    ['limit=2&order=asc&after=b', ['cd', 'c', 'd']],
    ['limit=1&after=e&before=b', ['d', 'd', 'd']],
    ['after=a', ['', null, null]],
    ['limit=2&after=gone', ['ed', null, 'd']],
    // In this order `before` leads to older ones, and `after` to newer ones.
    ['limit=2', ['ed', 'd', null], usual],
    ['limit=2&before=d', ['cb', 'b', 'c'], usual],
    ['limit=2&after=b&order=normal', ['dc', 'c', 'd']],
  ])
    assert.deepEqual(page(query, list), answer, query)

  const lab = await startWorkos(t)
  const wrong = async query => {
    const { status, body } = await lab.manage(`GET ${USERS}?${query}`)
    return [status, body.code, body.errors?.map(({ field }) => field)]
  }
  for (const query of ['limit=0', 'limit=101', 'limit=1.5', 'limit=', 'limit=x', 'limit=1&limit=2'])
    assert.deepEqual(await wrong(query), [422, undefined, ['limit']], query)
  for (const query of ['order=up', 'order[]=asc'])
    assert.deepEqual(await wrong(query), [422, undefined, ['order']], query)
  assert.deepEqual(await wrong('emial=x&limit=0'), [422, undefined, ['emial', 'limit']])
  assert.equal((await lab.manage(`GET ${USERS}?limit=100`)).status, 200)

  const { id: ada } = (await lab.session()).user
  const one = await lab.manage(`GET ${USERS}?email=ADA%40app-a.test`)
  assert.deepEqual(idsOf(one), [ada])
  assert.equal(idsOf(await lab.manage(`GET ${USERS}?organization_id=org_alpha`)).length, 2)
  assert.deepEqual(idsOf(await lab.manage(`GET ${USERS}?organization_id=org_x`)), [])
  assert.deepEqual(idsOf(await lab.manage('GET /organizations?search=ALPH')), ['org_alpha'])
  assert.deepEqual(idsOf(await lab.manage('GET /organizations?domains=app-a.test')), [])

  const ofAlpha = `GET ${MEMBERSHIPS}?organization_id=org_alpha`
  const count = async query => idsOf(await lab.manage(`${ofAlpha}${query}`)).length
  assert.deepEqual(
    [await count(''), await count('&statuses=inactive'), await count('&statuses=active,inactive')],
    [1, 1, 2],
  )
  assert.equal((await lab.manage(`${ofAlpha}&statuses=gone`)).status, 422)
  assert.deepEqual(denied(await lab.manage(`GET ${MEMBERSHIPS}`)), [
    400,
    'missing_user_id_or_organization_id',
  ])
})

test('an account is changed field by field, and its password is held to the rules of WorkOS', async t => {
  const lab = await startWorkos(t)
  const cy = { email: ' Cy@App-A.test ', password: 'made-up pass', email_verified: true }
  const about = { external_id: 'row/1', metadata: { plan: 'pro', team: 'x' } }
  const made = (await lab.manage(`POST ${USERS}`, { ...cy, ...about, ip_address: '192.0.2.1' }))
    .body
  assertDescribed(made)
  assert.deepEqual([made.email, made.email_verified, made.name], ['cy@app-a.test', true, null])
  const byRow = await lab.manage(`GET ${USERS}/external_id/${encodeURIComponent('row/1')}`)
  assert.equal(byRow.body.id, made.id)

  const update = fields => lab.manage(`PUT ${USERS}/${made.id}`, fields)
  lab.pass(1)
  const named = (await update({ first_name: 'Cy', last_name: '', locale: 'de-DE' })).body
  assert.deepEqual(
    { ...named, updated_at: made.updated_at },
    { ...made, first_name: 'Cy', last_name: '', name: 'Cy', locale: 'de-DE' },
  )
  assert.ok(named.updated_at > made.updated_at)
  const metadataOf = async metadata => (await update({ metadata })).body.metadata
  assert.deepEqual(await metadataOf({ plan: null, size: '3' }), { team: 'x', size: '3' })
  assert.deepEqual(await metadataOf(null), { team: 'x', size: '3' })
  assert.deepEqual(await metadataOf({}), {})

  const weak = 'password_strength_error'
  for (const [fields, ...answer] of [
    [{ password: 'nine char' }, 400, weak, ['password_too_short']],
    [{ password: 'ü'.repeat(37) }, 400, weak, ['password_too_long']],
    [{ password: 'my cy@app-a.test!' }, 400, weak, ['password_contains_email']],
    [{ password: 1234567890 }, 422, 'invalid_request_parameters', ['password_string_required']],
    [{ email: 'nobody' }, 400, 'invalid_email'],
    [{ email: 'ADA@app-a.test' }, 400, 'email_not_available'],
    [{ email_verified: false }, 400, 'email_already_verified'],
    [{ metadata: { a: 1 } }, 400, 'invalid_metadata'],
    [{ locale: 'no language' }, 400, 'invalid_locale'],
    [{ password_hash: 'x', password_hash_type: 'bcrypt' }, 422, 'not_in_the_lab password_hash'],
  ])
    assert.deepEqual(denied(await update(fields)), answer, JSON.stringify(fields))
  const taken = { email: 'dee@app-a.test', external_id: 'row/1' }
  assert.deepEqual(denied(await lab.manage(`POST ${USERS}`, taken)), [
    400,
    'user_creation_error',
    ['external_id_already_used'],
  ])
  assert.deepEqual(denied(await lab.manage(`POST ${USERS}`, { ...taken, password: 'short' })), [
    400,
    weak,
    ['password_too_short'],
  ])

  // The old password is good until there is another one, and a new address counts once it is verified.
  const signIn = async (email, password) =>
    (await lab.prove(await lab.begin(), { email, password })).status
  assert.equal(await signIn('CY@app-a.test', cy.password), 302)
  const next = 'ü'.repeat(36)
  assert.equal((await update({ password: next })).status, 200)
  assert.deepEqual(
    [await signIn('cy@app-a.test', cy.password), await signIn('cy@app-a.test', next)],
    [403, 302],
  )
  const moved = (await update({ email: 'New@app-a.test' })).body
  assert.deepEqual([moved.email, moved.email_verified], ['new@app-a.test', false])
  assert.equal(await signIn('new@app-a.test', next), 403)
  await update({ email_verified: true })
  assert.deepEqual(
    [await signIn('new@app-a.test', next), await signIn('cy@app-a.test', next)],
    [302, 403],
  )

  const log = lab.log.join('\n')
  for (const secret of [KEY, cy.password, next, 'app-a.test', 'row/1', 'row%2F1'])
    assert.ok(!log.includes(secret), secret)
})

test('an organization is made, changed and removed, with the places and the sessions in it alone', async t => {
  const lab = await startWorkos(t)
  const create = fields => lab.manage('POST /organizations', fields)
  const made = await create({ name: ' Gamma ', external_id: 'team-1', domain_data: [] })
  assert.equal(made.status, 201)
  assertDescribed(made.body)
  const { id } = made.body
  assert.deepEqual((await lab.manage('GET /organizations/external_id/team-1')).body, made.body)
  const update = fields => lab.manage(`PUT /organizations/${id}`, fields)
  const changed = (await update({ metadata: { plan: 'pro' }, stripe_customer_id: 'cus_1' })).body
  assert.deepEqual(
    [changed.name, changed.external_id, changed.metadata, changed.stripe_customer_id],
    ['Gamma', 'team-1', { plan: 'pro' }, 'cus_1'],
  )
  assert.deepEqual(
    [
      (await update({ external_id: null })).body.external_id,
      (await update({ name: 'G' })).body.name,
    ],
    [null, 'G'],
  )
  await update({ external_id: 'team-1' })
  const field = 'invalid_request_parameters'
  const domain = { domain: 'app-a.test', state: 'verified' }
  for (const [fields, ...answer] of [
    [{}, 422, field, ['name_string_required']],
    [{ name: '  ' }, 422, field, ['name_string_required']],
    [{ name: 'X', external_id: 'team-1' }, 400, 'external_id_already_used'],
    [{ name: 'X', external_id: 'ü' }, 422, field, ['external_id_ascii_required']],
    [{ name: 'X', domain_data: [domain] }, 422, 'not_in_the_lab domain_data'],
  ])
    assert.deepEqual(denied(await create(fields)), answer, JSON.stringify(fields))

  const { user, refresh_token: here } = await lab.session()
  await lab.manage(`POST ${MEMBERSHIPS}`, { user_id: user.id, organization_id: id })
  const { refresh_token: inside } = await lab.session({ organization_id: id })
  const open = await lab.code({ organization_id: id })
  const gone = await lab.manage(`DELETE /organizations/${id}`)
  assert.deepEqual([gone.status, gone.text], [202, ''])
  assert.equal((await lab.renew(inside)).body.error, 'invalid_grant')
  assert.equal((await lab.redeem(open)).body.error, 'invalid_grant')
  assert.equal((await lab.renew(here)).status, 200)
  const places = await lab.manage(`GET ${MEMBERSHIPS}?user_id=${user.id}`)
  assert.ok(places.body.data.every(({ organization_id }) => organization_id !== id))
})

test('a membership: made once, with one role that exists, deactivated and active again with its role', async t => {
  const lab = await startWorkos(t)
  const { user } = await lab.session()
  const { body: organization } = await lab.manage('POST /organizations', { name: 'Gamma' })
  const place = { user_id: user.id, organization_id: organization.id }
  const create = fields => lab.manage(`POST ${MEMBERSHIPS}`, { ...place, ...fields })
  for (const [fields, ...answer] of [
    [{ user_id: undefined }, 422, 'invalid_request_parameters', ['user_id_string_required']],
    [{ organization_id: 'org_x' }, 404, 'entity_not_found'],
    [{ user_id: 'user_x' }, 404, 'entities_not_found'],
    [{ role_slug: 'owner' }, 422, 'invalid_role'],
    [{ role_slugs: [] }, 422, 'invalid_role'],
    [{ role_slugs: ['admin', 'member'] }, 422, 'multiple_roles_not_enabled'],
    [
      { role_slug: 'admin', role_slugs: ['admin'] },
      ...[422, 'invalid_request_parameters', ['role_slug_not_supported']],
    ],
    [{ role_slug: null }, 422, 'invalid_request_parameters', ['role_slug_string_required']],
  ])
    assert.deepEqual(denied(await create(fields)), answer, JSON.stringify(fields))

  const first = await create({ role_slugs: ['admin', 'admin'] })
  assert.deepEqual([first.status, first.body.role.slug], [201, 'admin'])
  assertDescribed(first.body)
  const again = await create({ role_slug: 'member' })
  assert.deepEqual([again.status, again.body], [201, first.body])

  const path = `${MEMBERSHIPS}/${first.body.id}`
  const set = async (call, fields = {}) => {
    const { body } = await lab.manage(`PUT ${path}${call}`, fields)
    return [body.id, body.status, body.role?.slug]
  }
  const { id } = first.body
  const inBeta = await lab.session(undefined, BEN)
  const { refresh_token: inside } = await lab.session({ organization_id: organization.id })
  const { refresh_token: elsewhere } = await lab.session()
  assert.deepEqual(await set('/reactivate'), [id, 'active', 'admin'])
  assert.deepEqual(await set('/deactivate'), [id, 'inactive', 'admin'])
  assert.deepEqual(await set('/deactivate'), [id, 'inactive', 'admin'])
  assert.equal((await lab.renew(inside)).body.error, 'invalid_grant')
  assert.equal((await lab.renew(elsewhere)).status, 200)
  assert.equal((await lab.renew(inBeta.refresh_token)).status, 200)
  assert.deepEqual(await set('/reactivate'), [id, 'active', 'admin'])
  await set('/deactivate')
  const back = (await create({})).body
  assert.deepEqual([back.id, back.status, back.role.slug], [id, 'active', 'member'])
  assert.deepEqual(await set(''), [id, 'active', 'member'])
  assert.deepEqual(denied(await lab.manage(`PUT ${path}`, { role_slug: 'owner' })), [
    422,
    'invalid_role',
  ])

  const { refresh_token: last } = await lab.session({ organization_id: organization.id })
  const removed = await lab.manage(`DELETE ${path}`)
  assert.deepEqual([removed.status, removed.text], [200, ''])
  assert.equal((await lab.renew(last)).body.error, 'invalid_grant')
})

test('the sessions of an account are listed without their tokens, and one is ended alone', async t => {
  const lab = await startWorkos(t)
  const [ended, stays] = [await lab.session(), await lab.session()]
  const sid = ({ access_token: token }) => partsOf(token).claims.sid
  const list = () => lab.manage(`GET ${USERS}/${ended.user.id}/sessions`)
  const { text } = await list()
  assert.deepEqual(idsOf(await list()), [sid(stays), sid(ended)])
  assert.ok(![ended, stays].some(({ refresh_token: token }) => text.includes(token)))
  const revoke = fields => lab.manage('POST /user_management/sessions/revoke', fields)
  assert.equal((await revoke({ session_id: sid(ended) })).status, 200)
  assert.deepEqual(idsOf(await list()), [sid(stays)])
  assert.equal((await lab.renew(ended.refresh_token)).body.error, 'invalid_grant')
  assert.equal((await lab.renew(stays.refresh_token)).status, 200)
  assert.deepEqual(denied(await revoke({ session_id: sid(ended) })), [404, 'entity_not_found'])
  assert.deepEqual(denied(await revoke({})), [400, 'invalid_request'])
})

test('an event of an audit log is taken for an organization that exists, and not kept', async t => {
  const lab = await startWorkos(t)
  const event = {
    action: 'user.signed_in',
    occurred_at: new Date(0).toISOString(),
    actor: { id: 'user_1', type: 'user', name: 'Ada of the event' },
    targets: [{ id: 'team_1', type: 'team' }],
    context: { location: '192.0.2.1' },
  }
  const send = (changes, organization_id = 'org_alpha') =>
    lab.manage('POST /audit_logs/events', { organization_id, event: { ...event, ...changes } })
  const before = lab.state()
  const { status, body } = await send({})
  assert.deepEqual([status, body], [200, { success: true }])
  assert.equal((await send({ occurred_at: undefined })).status, 200)
  assert.deepEqual(lab.state(), before)
  assert.deepEqual(denied(await send({}, 'org_x')), [404, 'entity_not_found'])
  const wrong = { actor: { id: 1, type: 'user' }, targets: {}, occurred_at: null, version: 1.5 }
  const refused = await send({ ...wrong, context: undefined }, null)
  assert.equal(refused.status, 422)
  assert.deepEqual(
    refused.body.errors.map(({ field }) => field),
    ['organization_id', 'event.occurred_at', 'event.actor.id', 'event.targets'].concat([
      'event.context',
      'event.version',
    ]),
  )
  assert.ok(!lab.log.join('\n').includes('Ada of the event'))
})

test('a restart keeps what the app made, and completes what an older Kovo kept', async t => {
  const lab = await startWorkos(t)
  const { account, user, membership } = await lab.member('cy', { role_slug: 'admin' })
  await lab.restart()
  assert.deepEqual((await lab.manage(`GET ${USERS}/${user.id}`)).body, user)
  assert.deepEqual((await lab.manage(`GET ${MEMBERSHIPS}/${membership.id}`)).body, membership)

  const older = lab.state()
  delete older.createdAt
  const ACCOUNT = ['id', 'email', 'password', 'firstName', 'lastName', 'createdAt', 'lastSignInAt']
  const PLACE = ['id', 'userId', 'organizationId', 'role', 'status']
  const only = (rows, names) => rows.map(row => Object.fromEntries(names.map(n => [n, row[n]])))
  older.accounts = only(older.accounts, ACCOUNT)
  older.organizations = only(older.organizations, ['id', 'name'])
  older.memberships = only(older.memberships, PLACE)
  writeFileSync(join(lab.dir, 'state.json'), JSON.stringify(older))
  await lab.restart()
  assert.deepEqual((await lab.manage(`GET ${USERS}/${user.id}`)).body, user)
  assertDescribed((await lab.manage('GET /organizations/org_alpha')).body)
  assertDescribed((await lab.manage(`GET ${MEMBERSHIPS}/${membership.id}`)).body)
  assert.equal((await lab.session(undefined, account)).user.id, user.id)
})

test("the app's own forms and these calls work on one account: its session, its choice, its reset link", async t => {
  const lab = await startWorkos(t)
  const { account, user } = await lab.member('cy')
  const grant = (type, fields) =>
    lab.authenticate({ client_secret: KEY, grant_type: type, ...fields })
  const { body: mailed } = await lab.manage('POST /user_management/magic_auth', {
    email: account.email,
  })
  const byCode = 'urn:workos:oauth:grant-type:magic-auth:code'
  const signedIn = await grant(byCode, { email: account.email, code: mailed.code })
  assert.equal(signedIn.status, 200)
  const [session] = (await lab.manage(`GET ${USERS}/${user.id}/sessions`)).body.data
  assertDescribed(session)
  assert.equal(session.auth_method, 'magic_code')

  // The question which organization names them, and shows nothing else of what the lab keeps.
  const { body: gamma } = await lab.manage('POST /organizations', { name: 'Gamma' })
  await lab.manage(`POST ${MEMBERSHIPS}`, { user_id: user.id, organization_id: gamma.id })
  const { body: asked } = await grant('password', account)
  assert.deepEqual(asked.organizations, [
    { id: 'org_alpha', name: 'Alpha' },
    { id: gamma.id, name: 'Gamma' },
  ])

  // A link for a new password is dead once the address or the password is another one, and only then.
  for (const [fields, answer] of [
    [{ first_name: 'Cy' }, 200],
    [{ password: 'another made-up one' }, 404],
    [{ email: 'moved@app-a.test' }, 404],
  ]) {
    const { email } = (await lab.manage(`GET ${USERS}/${user.id}`)).body
    const reset = (await lab.manage('POST /user_management/password_reset', { email })).body
    assert.equal((await lab.manage(`PUT ${USERS}/${user.id}`, fields)).status, 200)
    const { status } = await lab.manage('POST /user_management/password_reset/confirm', {
      token: reset.password_reset_token,
      new_password: 'chosen by the link',
    })
    assert.equal(status, answer, Object.keys(fields)[0])
  }

  const { body: made } = await lab.manage('POST /user_management/magic_auth', {
    email: 'new@app-a.test',
  })
  assertDescribed((await lab.manage(`GET ${USERS}/${made.user_id}`)).body)
})

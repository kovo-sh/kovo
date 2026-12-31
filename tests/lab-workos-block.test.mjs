/**
 * The `workos` block of `.kovo/lab.json` and its entry among the lab's sign-in services (`packages/cli/src/lab-workos.mjs`): what the
 * service gets, what is refused and with which words, the key Kovo makes, and what a lab starts. Temp dirs, no engine.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { planTransparentMode } from '../packages/cli/src/lab-ca.mjs'
import { egressOverride, readOverride } from '../packages/cli/src/lab-egress.mjs'
import {
  checkServicesLab,
  makeServiceKeys,
  readSignInServices,
  recordsSignInServices,
  serviceReports,
  withServiceFiles,
  withServiceRoutes,
  withSignInServices,
} from '../packages/cli/src/lab-sign-in-services.mjs'

const ADA = {
  email: 'ada@app-a.test',
  password: 'lab-ada',
  persona: { handle: 'ada', tenant: 'org-a', privilege: 'admin' },
}
const BOB = { email: 'bob@app-b.test', password: 'lab-bob', persona: { tenant: 'org-b' } }
const BLOCK = { redirectUris: ['/callback'], accounts: [ADA, BOB] }
const ORIGIN = 'http://app-a-web:3000'
const EVENTS = {
  url: 'http://web:3000/api/webhooks/workos',
  types: ['user.created', 'organization.created'],
  secretEnv: 'WORKOS_WEBHOOK_SECRET',
}

/** A repo with this lab file. `write` replaces the block, `env` reads `.kovo/.env`. */
function repoWith(t, manifest) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-workos-block-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  const write = lab => writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(lab))
  write(manifest)
  const env = () => {
    const lines = readFileSync(join(repo, '.kovo', '.env'), 'utf8')
      .trim()
      .split('\n')
    return Object.fromEntries(
      lines.map(line => line.split('=')).map(([k, v]) => [k, v.replace(/['"]/g, '')]),
    )
  }
  return { repo, write, env, read: () => readSignInServices(repo) }
}
/** The services of a lab with this block, with their keys. */
function servicesOf(t, workos) {
  const lab = repoWith(t, { workos })
  const { kind, services, reason } = lab.read()
  assert.equal(kind, 'read', reason)
  makeServiceKeys(lab.repo, services)
  return { ...lab, services }
}

const NET = {
  subnet: '10.9.8.0/24',
  ipRange: '10.9.8.0/25',
  gateway: '10.9.8.1',
  gate: '10.9.8.254',
}
const MODEL = {
  services: { web: { image: 'app-a', networks: { default: null } } },
  networks: { default: { name: 'kovo-lab-app-a_default' } },
}
/** What a boot starts with these services. */
function started(t, services, appOrigins = [ORIGIN]) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-workos-home-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const plan = planTransparentMode(
    home,
    'kovo-lab-app-a',
    withServiceRoutes(services, []),
    Date.now(),
  )
  const names = { KOVO_HOST_WEB: 'app-a-web', KOVO_HOST_MY_API: 'app-a-my-api' }
  const around = { appHosts: ['app-a-web'], appOrigins, signIn: { kind: 'off' }, names }
  const transparent = withServiceFiles(plan, services, around)
  const aliases = withSignInServices(
    '{"services":{"kovo-ext":{"image":"x"}}}',
    MODEL,
    services,
    transparent,
  )
  const text = egressOverride(aliases, MODEL, [], { default: NET }, transparent)
  return { text, ...readOverride(text) }
}
const settingsIn = ({ configs }) =>
  JSON.parse(configs['kovo-workos-workos-settings.json'].content.replaceAll('$$', '$'))

test('a tenant is an organization, owner and admin are its admins, and a path is one on the address of the app', t => {
  const roles = [{ slug: 'admin' }, { slug: 'billing', permissions: ['invoices:read'] }]
  const block = {
    redirectUris: ['/callback', 'http://localhost:3000/callback'],
    apiHostname: 'Auth.app-a.test',
    roles,
    organizations: [{ id: 'org_seeded', name: 'org-a' }],
    accounts: [
      { ...ADA, id: 'user_ada', firstName: 'Ada' },
      { ...BOB, persona: { tenant: 'org-b', privilege: 'owner' } },
      {
        email: 'cy@app-b.test',
        password: 'lab-cy',
        persona: { tenant: 'org-b', privilege: 'editor' },
      },
      {
        email: 'di@app-a.test',
        password: 'lab-di',
        role: 'billing',
        persona: { tenant: 'org_seeded', privilege: 'admin' },
      },
      { email: 'eve@app-a.test', password: 'lab-eve', persona: { privilege: 'admin' } },
    ],
  }
  const { services, env } = servicesOf(t, block)
  const settings = settingsIn(started(t, services, [ORIGIN, 'http://app-a-api:4000']))
  assert.equal(settings.host, 'auth.app-a.test')
  assert.equal(settings.apiKey, env().KOVO_WORKOS_API_KEY)
  assert.equal(settings.clientId, env().KOVO_WORKOS_CLIENT_ID)
  assert.deepEqual(settings.redirectUris, [
    `${ORIGIN}/callback`,
    'http://app-a-api:4000/callback',
    'http://localhost:3000/callback',
  ])
  // Without `signOutUris` the front page is the one address, in both its texts.
  assert.deepEqual(settings.signOutUris.slice(0, 2), [`${ORIGIN}/`, ORIGIN])
  // Nor does it say whose pages may read the answers, so those of the app may.
  assert.deepEqual(settings.webOrigins, [ORIGIN, 'http://app-a-api:4000'])
  assert.deepEqual(settings.organizations, [{ id: 'org_seeded', name: 'org-a' }, { name: 'org-b' }])
  assert.deepEqual(settings.roles, [...roles, { slug: 'member' }])
  assert.deepEqual(
    settings.accounts.map(({ email, memberships }) => [
      email,
      ...memberships.map(m => [m.organization, m.role]),
    ]),
    [
      ['ada@app-a.test', ['org-a', 'admin']],
      ['bob@app-b.test', ['org-b', 'admin']],
      ['cy@app-b.test', ['org-b', 'member']],
      ['di@app-a.test', ['org_seeded', 'billing']],
      ['eve@app-a.test'],
    ],
  )
  assert.deepEqual([settings.accounts[0].id, settings.accounts[0].firstName], ['user_ada', 'Ada'])
})

test('a wrong block is refused with words that say what is possible, and without its passwords', t => {
  const { write, read } = repoWith(t, {})
  assert.deepEqual(read(), { kind: 'read', services: [] })
  const account = more => ({ accounts: [{ ...ADA, ...more }] })
  for (const [change, says] of [
    [
      { apiKey: 'sk_test_real' },
      /workos has "apiKey"; it takes redirectUris, signOutUris, clientId, apiHostname, roles/,
    ],
    [{ redirectUris: undefined }, /redirectUris must be a list of addresses/],
    [
      { redirectUris: [] },
      /redirectUris must have a path of the app, such as \/callback, or a whole address/,
    ],
    [{ redirectUris: ['/callback', '//app-b.test/x'] }, /redirectUris\[1\] must have a path/],
    [
      { redirectUris: ['http://*.app-a.test/callback'] },
      /setting redirectUris\[0\] must be a full address/,
    ],
    [{ signOutUris: ['bye'] }, /signOutUris\[0\] must have a path/],
    ...[['/callback'], ['*'], ['https://*.app-a.test'], '/'].map(webOrigins => [
      { webOrigins },
      /workos\.webOrigins must (be a )?list/,
    ]),
    [
      { clientId: 'app-a' },
      /clientId must be the client id in the app's code, which begins with client_/,
    ],
    [
      { apiHostname: 'https://auth.app-a.test' },
      /apiHostname must be the bare host name.*api\.workos\.com/,
    ],
    [{ apiHostname: 'localhost' }, /apiHostname must be the bare host name/],
    [
      { roles: [{ slug: 'admin', name: 'Admin' }] },
      /roles\[0\] has "name"; it takes slug, permissions/,
    ],
    [{ organizations: [{ id: 'org_a' }] }, /organizations\[0\]\.name must be a text/],
    [
      { organizations: [{ id: 'a', name: 'org-a' }] },
      /organizations\[0\]\.id must begin with org_/,
    ],
    [
      account({ claims: {} }),
      /accounts\[0\] has "claims"; it takes email, password, id, firstName, lastName, role/,
    ],
    [
      account({ password: undefined }),
      /accounts\[0\] needs an `email` and a made-up lab `password`/,
    ],
    [account({ id: 'ada' }), /accounts\[0\]\.id must begin with user_/],
    [account({ persona: { tenants: [] } }), /accounts\[0\]\.persona has "tenants"/],
    [
      account({ role: 'owner' }),
      /accounts\[0\]\.role is "owner", which `roles` does not list\. It has admin, member/,
    ],
    [
      { ...account({}), roles: [{ slug: 'boss' }] },
      /accounts\[0\] gets the role "admin" from its `persona\.privilege`, which `roles` does not list\. It has boss, member/,
    ],
    [
      account({ role: 'admin', persona: undefined }),
      /accounts\[0\]\.role is a role in an organization/,
    ],
    ...['redirectUris', 'signOutUris', 'webOrigins'].map(list => [
      { [list]: ['/', '${KOVO_APP_URL}'] },
      new RegExp(
        `workos\\.${list}\\[1\\] has \\$\\{KOVO_APP_URL\\}, .*Only \\$\\{KOVO_HOST_<SERVICE>\\} may`,
      ),
    ]),
    [
      { passwordResetUrl: 'http://${KOVO_HOST_web}/reset' },
      /workos\.passwordResetUrl has \$\{KOVO_HOST_web\}, which Kovo does not fill in/,
    ],
    [{ events: {} }, /events\.url must be the address of the app's webhook handler/],
    [{ events: { ...EVENTS, secret: 'x' } }, /events has "secret"; it takes url, types, secretEnv/],
    [
      { events: { ...EVENTS, types: ['invitation.created'] } },
      /events\.types has "invitation\.created", which the lab does not send\. List.*user\.created/,
    ],
    [{ events: { ...EVENTS, types: [] } }, /events\.types is empty/],
    [
      { events: { ...EVENTS, secretEnv: 'KOVO_WORKOS_API_KEY' } },
      /events\.secretEnv must be the name of the variable/,
    ],
    [account({ email: 'Check@kovo-lab.invalid' }), /is an account Kovo keeps for its own check/],
    [{ accounts: [ADA, ADA] }, /accounts\[1\] is there twice/],
  ]) {
    write({ workos: { ...BLOCK, ...change } })
    const result = read()
    assert.equal(result.kind, 'invalid', JSON.stringify(change))
    assert.match(result.reason, says)
    assert.match(result.reason, /^\.kovo\/lab\.json workos.*Fix it, then retry\.$/)
    for (const secret of ['lab-ada', 'sk_test_real']) assert.ok(!result.reason.includes(secret))
  }
  const externalServices = [{ name: 'WorkOS', host: 'api.workos.com', mode: 'test' }]
  write({ workos: BLOCK, externalServices })
  assert.match(read().reason, /answers for api\.workos\.com, which externalServices also lists/)
})

test('key and client id are made once, and a public client id of the block is not written to the secrets', t => {
  const { repo, env, read, services } = servicesOf(t, BLOCK)
  const made = env()
  assert.match(made.KOVO_WORKOS_API_KEY, /^sk_test_[0-9a-f]{48}$/)
  assert.match(made.KOVO_WORKOS_CLIENT_ID, /^client_[0-9A-Z]{26}$/)
  makeServiceKeys(repo, read().services)
  assert.deepEqual(env(), made)
  const [{ note }] = serviceReports(services, [])
  for (const secret of Object.values(made)) assert.ok(!note.includes(secret))

  const own = servicesOf(t, { ...BLOCK, clientId: 'client_01APPA' })
  assert.deepEqual(Object.keys(own.env()), ['KOVO_WORKOS_API_KEY'])
  assert.equal(settingsIn(started(t, own.services)).clientId, 'client_01APPA')
})

test("a service with a key or a client that is not the lab's is refused, and the key is not repeated", t => {
  const { services, env } = servicesOf(t, BLOCK)
  const { KOVO_WORKOS_API_KEY: key, KOVO_WORKOS_CLIENT_ID: client } = env()
  const fit = environment =>
    checkServicesLab(services, { services: { web: { environment }, worker: {} } })
  for (const environment of [
    {},
    { WORKOS_API_KEY: '', WORKOS_CLIENT_ID: null },
    { WORKOS_API_KEY: key, WORKOS_CLIENT_ID: client },
  ])
    assert.deepEqual(fit(environment), { kind: 'fine' })
  const real = fit({ WORKOS_API_KEY: 'sk_test_of_the_user', WORKOS_CLIENT_ID: client })
  assert.deepEqual([real.kind, real.services.map(({ name }) => name)], ['refused', ['web']])
  assert.match(
    real.hint,
    /web sets WORKOS_API_KEY to another key than the lab's.*`WORKOS_API_KEY: \$\{KOVO_WORKOS_API_KEY\}`/,
  )
  assert.ok(![key, 'sk_test_of_the_user'].some(secret => real.hint.includes(secret)))
  const other = fit({ WORKOS_API_KEY: key, WORKOS_CLIENT_ID: 'client_of_the_user' })
  assert.match(
    other.hint,
    /web sets WORKOS_CLIENT_ID to another client.*\$\{KOVO_WORKOS_CLIENT_ID\}/,
  )
})

test('the events: a secret of the lab, made once and never shown, and a receiver that is a service of the lab', t => {
  const { repo, env, read, services, write } = servicesOf(t, { ...BLOCK, events: EVENTS })
  const { WORKOS_WEBHOOK_SECRET: secret } = env()
  assert.match(secret, /^[0-9a-f]{48}$/)
  makeServiceKeys(repo, read().services)
  assert.equal(env().WORKOS_WEBHOOK_SECRET, secret)
  const { url, types } = EVENTS
  const lab = started(t, services)
  assert.deepEqual(settingsIn(lab).events, { url, types, secret })
  assert.equal(settingsIn(started(t, servicesOf(t, BLOCK).services)).events, undefined)
  const [{ note }] = serviceReports(services, [])
  assert.match(note, /signed events at http:\/\/web:3000\/.*pass \$\{WORKOS_WEBHOOK_SECRET\}/)
  assert.ok(!note.includes(secret))

  const model = { services: { web: {}, 'my-api': {} } }
  assert.deepEqual(checkServicesLab(services, model), { kind: 'fine' })
  const elsewhere = checkServicesLab(services, { services: { api: {} } })
  assert.match(
    elsewhere.hint,
    /workos\.events\.url names web, which is no service.*of the lab: api\./,
  )
  write({ workos: { ...BLOCK, events: { ...EVENTS, types: ['user.created'] } } })
  assert.equal(recordsSignInServices(lab.text, read().services).kind, 'changed')
})

test('an address of a second app service has the name that the lab file has for it', t => {
  const block = {
    ...BLOCK,
    redirectUris: ['/callback', 'http://${KOVO_HOST_MY_API}:4000/callback'],
    signOutUris: ['http://${KOVO_HOST_MY_API}:4000/bye'],
    webOrigins: ['/', 'http://${KOVO_HOST_MY_API}:4000'],
  }
  const { services } = servicesOf(t, block)
  const { redirectUris, signOutUris, webOrigins } = settingsIn(started(t, services))
  assert.deepEqual(redirectUris, [`${ORIGIN}/callback`, 'http://app-a-my-api:4000/callback'])
  assert.deepEqual(signOutUris, ['http://app-a-my-api:4000/bye'])
  assert.deepEqual(webOrigins, [ORIGIN, 'http://app-a-my-api:4000'])
  const fit = names =>
    checkServicesLab(services, { services: Object.fromEntries(names.map(name => [name, {}])) })
  assert.deepEqual(fit(['web', 'my-api']), { kind: 'fine' })
  for (const names of [['web'], ['web', 'my-api', 'my_api']])
    assert.match(
      fit(names).hint,
      /\$\{KOVO_HOST_MY_API\}, which names no one service of the lab file\. It has .*\$\{KOVO_HOST_WEB\}/,
    )
})

test('the service has no rights and no port, its files are a whole program, and no secret stands outside them', async t => {
  const { services: on, env } = servicesOf(t, BLOCK)
  const { services, volumes, configs } = started(t, on)
  const own = services['kovo-workos']
  assert.deepEqual(
    [own.user, own.read_only, own.cap_drop, own.security_opt, own.ports, own.cap_add],
    ['node', true, ['ALL'], ['no-new-privileges:true'], undefined, undefined],
  )
  assert.ok('kovo-workos-data' in volumes)
  assert.deepEqual(services.web.depends_on['kovo-workos'], { condition: 'service_healthy' })
  const gate = JSON.parse(
    services['kovo-egress'].environment.KOVO_EGRESS_GATE.replaceAll('$$', '$'),
  )
  assert.deepEqual(
    gate.fakes.map(({ name, host }) => [name, host]),
    [['api.workos.com', 'kovo-workos']],
  )
  const seen = JSON.stringify(
    Object.values(services).map(s => [s.entrypoint, s.command, s.environment, s.labels]),
  )
  for (const secret of [env().KOVO_WORKOS_API_KEY, ADA.password]) assert.ok(!seen.includes(secret))

  const dir = mkdtempSync(join(tmpdir(), 'kovo-workos-program-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const prefix = '/kovo/out/kovo-trust-kovo-workos/workos/'
  const copies = JSON.parse(
    services['kovo-trust'].environment.KOVO_TRUST_COPY.replaceAll('$$', '$'),
  )
  for (const [from, to] of copies.filter(([, to]) => to.startsWith(prefix))) {
    const file = join(dir, to.slice(prefix.length))
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, configs[from.split('/').at(-1)].content.replaceAll('$$', '$'))
  }
  const load = name => import(pathToFileURL(join(dir, 'lab-workos', name)).href)
  assert.equal(typeof (await load('server.mjs')).startLabWorkos, 'function')
  assert.equal(typeof (await load('check.mjs')).checkService, 'function')
  assert.equal(typeof (await load('events.mjs')).toldApp, 'function')
  assert.equal(
    (await load('settings.mjs')).readSettings(join(dir, 'settings.json')).accounts.length,
    2,
  )
})

test('a lab without the block starts nothing of it, and a restart knows a changed block or key, not a changed handle', t => {
  const { repo, write, read, services } = servicesOf(t, BLOCK)
  const { text } = started(t, services)
  const without = started(t, [])
  assert.ok(!/workos/i.test(without.text))
  const now = () => recordsSignInServices(text, read().services)
  assert.deepEqual(now(), { kind: 'same' })
  const renamed = { ...ADA, persona: { ...ADA.persona, handle: 'ada-2' } }
  write({ workos: { ...BLOCK, accounts: [renamed, BOB] } })
  assert.deepEqual(now(), { kind: 'same' })
  write({ workos: { accounts: [ADA, BOB], redirectUris: ['/callback'] } })
  assert.deepEqual(now(), { kind: 'same' }, 'the order of the names')
  const moved = { ...ADA, persona: { ...ADA.persona, tenant: 'org-b' } }
  for (const workos of [
    { ...BLOCK, accounts: [moved, BOB] },
    { ...BLOCK, signOutUris: ['/bye'] },
    undefined,
  ]) {
    write({ workos })
    assert.equal(now().kind, 'changed', JSON.stringify(workos))
  }
  write({ workos: BLOCK })
  assert.equal(recordsSignInServices(without.text, read().services).kind, 'changed')
  writeFileSync(join(repo, '.kovo', '.env'), 'KOVO_WORKOS_API_KEY=sk_test_another\n')
  assert.match(
    now().what,
    /^`workos` in \.kovo\/lab\.json, or its keys in \.kovo\/\.env, changed since/,
  )
})

test('the ready message says that the copy runs, names both variables, and says what is not covered', t => {
  const { services } = servicesOf(t, BLOCK)
  const [report] = serviceReports(services, [])
  assert.equal(report.vendor, 'workos')
  assert.deepEqual(report.routes, ["api.workos.com -> Kovo's WorkOS sign-in"])
  assert.match(report.note, /Kovo runs a strict copy of WorkOS's sign-in/)
  assert.match(
    report.note,
    /WORKOS_API_KEY to \$\{KOVO_WORKOS_API_KEY\}, WORKOS_CLIENT_ID to \$\{KOVO_WORKOS_CLIENT_ID\}/,
  )
  for (const what of report.untested) assert.ok(report.note.includes(what), what)
  // Kovo's own browser signs in there, with the setting.
  assert.ok(!report.untested.some(what => what.includes('authkit-react')))
  assert.match(
    report.note,
    /An app with authkit-react or authkit-js needs `"secureAddress": true` in \.kovo\/lab\.json; Kovo's own browser then signs in, a person's own browser cannot yet\./,
  )
  // The guide has the same list, each with what else there is to say of it.
  const guide = readFileSync(new URL('../docs/llms-install/workos.md', import.meta.url), 'utf8')
  const [, section] = /\n## What the lab does not have\n([^]*?)\n## /.exec(guide)
  const [, ...points] = section.split(/\n\n(?!-)/)[0].split(/\n- /)
  assert.deepEqual(
    points.map(point => point.replace(/\s+/g, ' ').split(/\.(?: |$)/)[0]),
    report.untested,
  )
  const [own] = serviceReports(servicesOf(t, { ...BLOCK, clientId: 'client_01APPA' }).services, [])
  assert.match(own.note, /and WORKOS_CLIENT_ID to `workos\.clientId`/)
})

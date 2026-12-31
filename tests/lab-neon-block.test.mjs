/**
 * The `neon` block of `.kovo/lab.json` (`packages/cli/src/lab-neon.mjs`): what it gives the lab's Neon Auth, what Kovo refuses, what
 * compose gets and in which order it starts, how its packages come, and the check at every boot
 * (`packages/cli/assets/lab-neon/check.mjs`) against a stand-in that gives the answers of the real one. No Docker, no network;
 * `lab-neon-docker.test.ts` runs the real ones.
 */
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fetchPackages } from '../packages/cli/assets/lab-neon-install/fetch-packages.mjs'
import { checkService } from '../packages/cli/assets/lab-neon/check.mjs'
import { CHECK_ACCOUNTS, parseSettings } from '../packages/cli/assets/lab-neon/settings.mjs'
import { composeErrorTeller } from '../packages/cli/src/compose-errors.mjs'
import { planTransparentMode } from '../packages/cli/src/lab-ca.mjs'
import { egressOverride, egressViolations, readOverride } from '../packages/cli/src/lab-egress.mjs'
import { readLabNeon } from '../packages/cli/src/lab-neon.mjs'
import {
  checkServicesLab,
  makeServiceKeys,
  readSignInServices,
  recordsSignInServices,
  serviceDownloads,
  serviceReports,
  serviceWarnings,
  signInContainers,
  withServiceFiles,
  withServiceRoutes,
  withSignInServices,
} from '../packages/cli/src/lab-sign-in-services.mjs'
import { withMimic } from './helpers/lab-mimic-sign-in.mjs'

const HOST = 'ep-kovo-lab.neonauth.us-east-1.aws.neon.tech'
const BASE_URL = `https://${HOST}/neondb/auth`
const DATABASE = 'postgres://app:lab-db-pw@db:5432/app'
const ADA = { email: 'ada@app-a.test', password: 'lab-ada-1' }
const BOB = { email: 'bob@app-b.test', password: 'lab-bob-1' }
const AUTH = {
  organizations: true,
  accounts: [
    { ...ADA, persona: { tenant: 'Org A', privilege: 'admin' } },
    { ...BOB, role: 'admin', persona: { tenant: 'org-b', privilege: 'editor' } },
    {
      email: 'Cleo@app-a.test',
      password: 'lab-cleo-1',
      name: 'Cleo',
      persona: { tenant: 'Org A' },
    },
  ],
}
const NEON_BLOCK = { database: DATABASE, auth: AUTH }
const SECRETS = ['lab-db-pw', ADA.password, BOB.password]
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

function repoWith(t, manifest) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-neon-block-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  return repo
}
const read = (t, manifest) => readLabNeon(repoWith(t, manifest))

test('the block gives the database, the accounts, and an organization with its roles for each tenant', t => {
  assert.deepEqual(read(t, {}), { kind: 'off' })
  const { kind, block } = read(t, { neon: NEON_BLOCK })
  assert.equal(kind, 'on')
  assert.deepEqual(block.database, {
    ...{ host: 'db', port: 5432, database: 'app', user: 'app', password: 'lab-db-pw' },
  })
  assert.deepEqual(block.accounts, [
    { name: 'ada', ...ADA },
    { name: 'bob', ...BOB, role: 'admin' },
    { name: 'Cleo', email: 'cleo@app-a.test', password: 'lab-cleo-1' },
  ])
  assert.deepEqual(block.organizations, [
    {
      ...{ name: 'Org A', slug: 'org-a' },
      members: [
        { email: ADA.email, role: 'admin' },
        { email: 'cleo@app-a.test', role: 'member' },
      ],
    },
    { name: 'org-b', slug: 'org-b', members: [{ email: BOB.email, role: 'member' }] },
  ])
  const without = read(t, { neon: { ...NEON_BLOCK, auth: { ...AUTH, organizations: false } } })
  assert.deepEqual(without.block.organizations, [])
  const escaped = read(t, { neon: { database: 'postgresql://a%40b:p%2Fw@db/app', auth: {} } })
  assert.deepEqual(
    [escaped.block.database.user, escaped.block.database.password, escaped.block.database.port],
    ['a@b', 'p/w', 5432],
  )
})

test('with `confirmAddress` every account has a confirmed address but one that says no, and that one is not added', t => {
  const accounts = [ADA, { ...BOB, emailVerified: false }]
  const manifest = confirmAddress => ({
    neon: { database: DATABASE, auth: { accounts, ...confirmAddress } },
  })
  const seen = confirmAddress => {
    const [{ entry, on }] = servicesOf(t, manifest(confirmAddress))
    const listen = { host: '0.0.0.0', port: 443, certFile: 'cert', keyFile: 'key' }
    const settings = parseSettings(entry.settings(on, { appOrigins: [], listen }))
    const added = entry.accounts(repoWith(t, manifest(confirmAddress))).accounts
    return [
      settings.confirmAddress,
      settings.accounts.map(({ emailVerified }) => emailVerified),
      added.map(({ email }) => email),
    ]
  }
  assert.deepEqual(seen({}), [false, [false, false], [ADA.email, BOB.email]])
  assert.deepEqual(seen({ confirmAddress: true }), [true, [true, false], [ADA.email]])
})

test('a wrong block is refused with words that say what is possible, and without a password', t => {
  const auth = change => ({ auth: { ...AUTH, ...change } })
  const account = change => auth({ accounts: [{ ...ADA, ...change }] })
  for (const [change, says] of [
    [{ url: 'x' }, /neon has "url"; it takes database, auth/],
    [{ database: undefined }, /database must be the address of the Postgres in the lab file/],
    [{ database: `${DATABASE}?sslmode=require` }, /and nothing after them/],
    [{ database: 'postgres://db/app' }, /with user, password and database/],
    [{ database: 'mysql://app:lab-db-pw@db/app' }, /such as postgres:\/\/app:lab@db:5432\/app/],
    [{ auth: null }, /auth must be an object/],
    [
      auth({ google: true }),
      /auth has "google"; it takes accounts, organizations, signUp, confirm/,
    ],
    [auth({ organizations: ['a'] }), /organizations must be true or false/],
    [auth({ signUp: false }), /signUp can only be true yet.*tell the user/],
    [auth({ confirmAddress: 'yes' }), /confirmAddress must be true or false/],
    [auth({ trustedOrigins: ['https://app-a.test/x'] }), /"trustedOrigins\[0\]".*without a path/],
    [auth({ trustedOrigins: 'https://app-a.test' }), /trustedOrigins must be a list/],
    [
      auth({ trustedOrigins: ['https://app-a.test', '${KOVO_APP_URL}'] }),
      /neon\.auth\.trustedOrigins\[1\] has \$\{KOVO_APP_URL\}, .*Only \$\{KOVO_HOST_<SERVICE>\} may/,
    ],
    [auth({ accounts: {} }), /accounts must be a list/],
    [
      account({ claims: {} }),
      /accounts\[0\] has "claims"; it takes email, password, id, name, role/,
    ],
    [account({ password: '' }), /accounts\[0\] needs an `email` and a made-up lab `password`/],
    [account({ email: 'ada' }), /accounts\[0\]\.email is no address/],
    [account({ email: CHECK_ACCOUNTS[1] }), /an account Kovo keeps for its own check/],
    [account({ id: 'ada' }), /"accounts\[0\]\.id".*An `id` is a UUID in small letters/],
    [account({ role: 'owner' }), /"accounts\[0\]\.role".*`role` is user or admin/],
    [account({ persona: { boss: 1 } }), /accounts\[0\]\.persona has "boss"/],
    [account({ persona: { tenant: '...' } }), /tenant cannot be the name of an organization/],
    [account({ persona: { tenant: 'Kovo Lab Check' } }), /not be kovo-lab-check/],
    [
      auth({ accounts: [ADA, { ...ADA, email: 'ADA@app-a.test' }] }),
      /account "ada@app-a.test" twice/,
    ],
  ]) {
    const result = read(t, { neon: { ...NEON_BLOCK, ...change } })
    assert.equal(result.kind, 'invalid', JSON.stringify(change))
    assert.match(result.reason, says)
    for (const secret of SECRETS) assert.ok(!result.reason.includes(secret), result.reason)
  }
  const externalServices = [{ name: 'Neon', host: HOST, mode: 'test' }]
  const both = read(t, { neon: NEON_BLOCK, externalServices })
  assert.match(both.reason, /answers for ep-kovo-lab.*which externalServices also lists/)
})

test('a trusted origin has the name of a service of the lab, and the block stays as it is written', t => {
  const trustedOrigins = ['https://*.app-a.test', 'http://${KOVO_HOST_APP}:4000']
  const [{ entry, on }] = servicesOf(t, {
    neon: { ...NEON_BLOCK, auth: { ...AUTH, trustedOrigins } },
  })
  assert.deepEqual(
    [on.block, on.written.auth].map(own => own.trustedOrigins),
    [trustedOrigins, trustedOrigins],
  )
  const listen = { host: '0.0.0.0', port: 443, certFile: 'cert', keyFile: 'key' }
  const settings = entry.settings(on, {
    appOrigins: [],
    listen,
    names: { KOVO_HOST_APP: 'app-b-app' },
  })
  assert.deepEqual(parseSettings(settings).trustedOrigins, [
    'https://*.app-a.test',
    'http://app-b-app:4000',
  ])
  assert.throws(() => entry.settings(on, { appOrigins: [], listen, names: {} }), /no KOVO_HOST_APP/)
  assert.deepEqual(checkServicesLab([{ entry, on }], MODEL), { kind: 'fine' })
  assert.match(
    checkServicesLab([{ entry, on }], { services: { db: MODEL.services.db } }).hint,
    /neon\.auth\.trustedOrigins\[1\] has \$\{KOVO_HOST_APP\}, .*It has \$\{KOVO_HOST_DB\}\. Fix it/,
  )
})

const healthcheck = { test: ['CMD', 'pg_isready'] }
const onNetwork = { networks: { default: null } }
const MODEL = {
  services: {
    app: { ...onNetwork, environment: { NEON_AUTH_BASE_URL: BASE_URL }, depends_on: { db: {} } },
    // The database waits for `files`, and that for `keys`.
    db: { ...onNetwork, healthcheck, depends_on: { files: {} } },
    files: { ...onNetwork, depends_on: { keys: {} } },
    keys: { ...onNetwork },
    seed: { ...onNetwork, depends_on: { app: {} } },
  },
  networks: { default: { name: 'kovo-lab-app-a_default' } },
}
/** The model with one service changed. */
const changed = (name, change) => ({
  ...MODEL,
  services: { ...MODEL.services, [name]: { ...MODEL.services[name], ...change } },
})
const servicesOf = (t, manifest = { neon: NEON_BLOCK }) => {
  const standing = readSignInServices(repoWith(t, manifest))
  assert.equal(standing.kind, 'read', standing.reason)
  return standing.services
}

test('Kovo refuses an app that asks another Neon Auth, a database outside the lab, and two services for one host', t => {
  const on = servicesOf(t)
  assert.deepEqual(checkServicesLab(on, MODEL), { kind: 'fine' })
  const real = 'https://ep-real-one.neonauth.us-east-2.aws.neon.tech/neondb/auth'
  const block = change => servicesOf(t, { neon: { ...NEON_BLOCK, ...change } })
  for (const [services, model, says, names] of [
    [
      on,
      changed('app', { environment: { NEON_AUTH_BASE_URL: real } }),
      /may be the user's real one/,
      ['app'],
    ],
    [
      on,
      changed('seed', { build: { args: { NEON_AUTH_BASE_URL: real } } }),
      /or a build argument/,
      ['seed'],
    ],
    [
      on,
      changed('app', { environment: { NEON_AUTH_BASE_URL: `${BASE_URL}/` } }),
      /Set it to https:\/\/ep-kovo-lab/,
      ['app'],
    ],
    [
      block({ database: 'postgres://app:lab-db-pw@ep-real-one.us-east-2.aws.neon.tech/app' }),
      ...[MODEL, /no service of the lab file.*the lab file has app, db, files, keys, seed/, []],
    ],
    [on, changed('db', { healthcheck: undefined }), /db has no `healthcheck`/, ['db']],
    [on, changed('db', { healthcheck: { disable: true } }), /db has no `healthcheck`/, ['db']],
    [on, changed('db', { healthcheck: { test: ['NONE'] } }), /db has no `healthcheck`/, ['db']],
  ]) {
    const fit = checkServicesLab(services, model)
    assert.equal(fit.kind, 'refused')
    assert.match(fit.hint, says)
    assert.deepEqual(
      fit.services.map(({ name }) => name),
      names,
    )
    for (const secret of [...SECRETS, 'ep-real-one'])
      assert.ok(!fit.hint.includes(secret), fit.hint)
  }
  withMimic(t)
  const two = readSignInServices(repoWith(t, { neon: NEON_BLOCK, mimic: { host: HOST } }))
  assert.match(two.reason, /`neon` and `mimic`, which both answer for ep-kovo-lab/)
})

test('services that wait for each other are refused by Compose, and Kovo hands on their names', () => {
  const file = '.kovo/lab.compose.yml'
  const call = {
    project: 'p',
    file,
    called: 'the lab file',
    text: 'services:\n',
    paths: [],
    command: 'docker compose config',
  }
  const said = 'dependency cycle detected: db -> app -> db'
  assert.equal(composeErrorTeller(call, [])(said), said)
})

/** What compose gets for these services. */
function started(t, on) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-neon-home-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const routes = withServiceRoutes(on, [])
  const plan = planTransparentMode(home, 'kovo-lab-app-a', routes, Date.now())
  const lab = { appHosts: ['app-a'], appOrigins: ['http://app-a:3000'], signIn: { kind: 'off' } }
  const transparent = withServiceFiles(plan, on, lab)
  const aliases = withSignInServices('{"services":{}}', MODEL, on, transparent)
  const subnet = {
    subnet: '10.9.8.0/24',
    ipRange: '10.9.8.0/25',
    gateway: '10.9.8.1',
    gate: '10.9.8.254',
  }
  const text = egressOverride(aliases, MODEL, [], { default: subnet }, transparent)
  return { text, transparent, ...readOverride(text) }
}

test('the service starts after the database, everything else after it, and not what the database waits for', t => {
  const { services, volumes, configs } = started(t, servicesOf(t))
  const waits = name => Object.hasOwn(services[name].depends_on, 'kovo-neon')
  assert.deepEqual(Object.keys(MODEL.services).filter(waits), ['app', 'seed'])
  assert.deepEqual(services.app.depends_on['kovo-neon'], { condition: 'service_healthy' })
  const own = services['kovo-neon']
  assert.deepEqual(own.depends_on, {
    db: { condition: 'service_healthy' },
    'kovo-trust': { condition: 'service_completed_successfully' },
  })
  assert.deepEqual(
    [own.user, own.read_only, own.cap_drop, own.security_opt, own.ports, own.cap_add],
    ['node', true, ['ALL'], ['no-new-privileges:true'], undefined, undefined],
  )
  assert.deepEqual(
    own.volumes.map(v => [v.source, v.target, v.read_only]),
    [
      ['kovo-neon-packages', '/node_modules', true],
      ['kovo-trust-kovo-neon', '/etc/kovo', true],
    ],
  )
  assert.match(own.volumes[0].volume.subpath, /^[0-9a-f]{64}\/node_modules$/)
  assert.deepEqual(volumes['kovo-neon-packages'], { external: true, name: 'kovo-neon-packages' })
  // The secret comes from `.kovo/.env`, the passwords in a file.
  assert.equal(own.environment.KOVO_NEON_AUTH_SECRET, '${KOVO_NEON_AUTH_SECRET}')
  const seen = JSON.stringify(
    Object.values(services).map(s => [s.entrypoint, s.environment, s.labels]),
  )
  for (const secret of SECRETS) assert.ok(!seen.includes(secret))
  const settings = parseSettings(
    JSON.parse(configs['kovo-neon-neon-settings.json'].content.replaceAll('$$', '$')),
  )
  assert.equal(`${settings.origin}/neondb/auth`, BASE_URL)
  assert.deepEqual(settings.appOrigins, ['http://app-a:3000'])
  assert.deepEqual(settings.smtp, { host: 'kovo-ext', port: 2525 })
  assert.equal(settings.accounts.length, 3)
  assert.equal(settings.postgresPort, 5432)
  const gate = JSON.parse(services['kovo-egress'].environment.KOVO_EGRESS_GATE)
  // On the gate's address in the lab, not on the network where this computer has one, and to nothing else.
  const relay = { listen: 5432, address: '10.9.8.254', host: 'kovo-neon', port: 5432 }
  assert.deepEqual(gate.relays, [relay])
})

test('a restart knows a block that the user changed, and not a setting that Kovo added', t => {
  const { text } = started(t, servicesOf(t))
  const { accounts, ...rest } = AUTH
  const other = change => servicesOf(t, { neon: { ...NEON_BLOCK, auth: { ...AUTH, ...change } } })
  const same = { kind: 'same' }
  assert.deepEqual(recordsSignInServices(text, servicesOf(t)), same)
  const reordered = servicesOf(t, { neon: { auth: { accounts, ...rest }, database: DATABASE } })
  assert.deepEqual(recordsSignInServices(text, reordered), same)
  const [{ entry, on }] = servicesOf(t)
  const newer = [{ entry, on: { ...on, block: { ...on.block, madeUp: false } } }]
  assert.deepEqual(recordsSignInServices(text, newer), same)
  for (const now of [
    other({ accounts: [{ ...ADA, password: 'lab-ada-2' }] }),
    other({ confirmAddress: true }),
    [],
  ])
    assert.deepEqual(recordsSignInServices(text, now), {
      kind: 'changed',
      what: '`neon` in .kovo/lab.json changed since this lab was booted.',
    })
})

test('a lab that an older Kovo booted is called changed only when that is sure', t => {
  const services = servicesOf(t)
  const { text } = started(t, services)
  /** As c956a7f673 recorded it: the hash of what that Kovo made of the block. */
  const recorded = block => {
    const hash = createHash('sha256').update(JSON.stringify(block)).digest('hex')
    return text.replace(
      /"sh\.kovo\.lab-neon-written":\s*"[0-9a-f]{64}"/,
      `"sh.kovo.lab-neon-block":"${hash}"`,
    )
  }
  const [{ on }] = services
  const { confirmAddress: _, ...before } = on.block
  assert.ok(!recorded(before).includes('lab-neon-written'))
  assert.deepEqual(recordsSignInServices(recorded(on.block), services), { kind: 'same' })
  const unsure = recordsSignInServices(recorded(before), services)
  assert.equal(unsure.kind, 'cannot_tell')
  assert.match(unsure.what, /^Another version of Kovo booted this lab, .*`neon` in/)
  assert.equal(recordsSignInServices(recorded(before), []).kind, 'changed')
  assert.equal(recordsSignInServices(started(t, []).text, services).kind, 'changed')
})

test('a lab without the block gets nothing of it', t => {
  const { services, volumes } = started(t, servicesOf(t, {}))
  assert.ok(!JSON.stringify([Object.keys(services), volumes]).includes('neon'))
  assert.deepEqual(JSON.parse(services['kovo-egress'].environment.KOVO_EGRESS_GATE).relays, [])
  assert.deepEqual(serviceDownloads([]), [])
  const repo = repoWith(t, {})
  makeServiceKeys(repo, [])
  assert.deepEqual(readdirSync(join(repo, '.kovo')), ['lab.json'])
})

test('Kovo makes up its two secrets once', t => {
  const repo = repoWith(t, { neon: NEON_BLOCK })
  const file = join(repo, '.kovo', '.env')
  makeServiceKeys(repo, servicesOf(t))
  const first = readFileSync(file, 'utf8')
  assert.match(first, /^KOVO_NEON_COOKIE_SECRET=["']?[0-9a-f]{64}\b/m)
  assert.match(first, /^KOVO_NEON_AUTH_SECRET=["']?[0-9a-f]{64}\b/m)
  makeServiceKeys(repo, servicesOf(t))
  assert.equal(readFileSync(file, 'utf8'), first)
})

test("the names are Kovo's, and the ready message says whose answers the request ids mark", t => {
  const model = {
    services: { 'kovo-neon': {} },
    volumes: { 'kovo-neon-packages': {} },
    networks: {},
  }
  assert.deepEqual(
    egressViolations(model, '').map(({ problem }) => problem),
    [
      'answers as kovo-neon, a name Kovo gives the Neon service it runs',
      "uses the volume name kovo-neon-packages, which Kovo gives the packages of the lab's Neon",
    ],
  )
  const [{ note, routes }] = serviceReports(servicesOf(t), [], 'secure')
  assert.match(
    note,
    /Answers with `x-neon-ret-request-id: kovo-lab-\.\.\.` come from it and not from the app/,
  )
  assert.ok(note.includes(BASE_URL) && note.includes('${KOVO_NEON_COOKIE_SECRET}'))
  assert.deepEqual(routes, [
    `${HOST} -> Kovo's Neon Auth`,
    "api.us-east-1.aws.neon.tech -> Kovo's Neon",
    "ep-kovo-lab.us-east-1.aws.neon.tech -> Kovo's Neon",
  ])
})

test('without a secure address the ready message and a warning name the line to add, and with one nothing does', t => {
  const on = servicesOf(t)
  const [{ message, ...warning }, ...more] = serviceWarnings(on, 'plain')
  assert.deepEqual([warning, more], [{ code: 'neon_needs_secure_address' }, []])
  assert.match(message, /^Kovo cannot sign in to this app yet: .*Add `"secureAddress": true` to/)
  const [plain] = serviceReports(on, [], 'plain')
  assert.ok(plain.note.startsWith(message), plain.note)

  const driver = servicesOf(t, { neon: { database: DATABASE } })
  for (const [services, form] of [
    [on, 'secure'],
    [driver, 'plain'],
  ]) {
    assert.deepEqual(serviceWarnings(services, form), [])
    assert.ok(!serviceReports(services, [], form)[0].note.includes('secureAddress'))
  }
})

test('a start that ends over the address of the database blames `neon.database`, and only that', () => {
  const { mistake } = signInContainers().find(({ name }) => name === 'kovo-neon')
  const words = { again: '', retry: 'then retry' }
  const says = (...log) => mistake(log, words)
  assert.match(
    says('lab-neon did not start: 28P01 password authentication failed for user "app"'),
    /the lab's database refused it: password authentication failed for user "app"\. Compare `neon\.database`.*then retry\.$/,
  )
  assert.match(
    says('x', 'lab-neon waits for the database at db:5433, which takes no connection'),
    /it waited for the database at db:5433/,
  )
  assert.equal(says('lab-neon did not start: XX000 something else'), null)
  assert.equal(
    says(
      'lab-neon waits for the database at db:5432, which takes no connection',
      'lab-neon ready at x',
    ),
    null,
  )
})

test('the packages appear under their name only whole, and a failure says only what npm calls it', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-neon-packages-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const packages = { name: 'abc', files: { 'package.json': '{}', 'package-lock.json': '{"a":1}' } }
  let begun = 0
  const fetch = npm => fetchPackages(packages, dir, () => begun++, npm)
  for (const [code, why] of [
    ['ENOTFOUND', 'connection'],
    ['E403', 'refused'],
    ['EINTEGRITY', 'other_file'],
    ['ENOSPC', 'folder'],
  ]) {
    const said = `npm error code ${code}\nnpm error request to http://user:proxy-pw@proxy.test failed\n`
    const failed = await fetch(async folder => {
      writeFileSync(join(folder, 'half'), '')
      return { code: 1, said }
    })
    assert.deepEqual(failed, { kind: 'failed', why, said: `npm stopped with ${code}` })
    assert.ok(!existsSync(join(dir, 'abc')))
  }
  const whole = await fetch(async (folder, cache) => {
    assert.deepEqual(readdirSync(folder).sort(), ['package-lock.json', 'package.json'])
    mkdirSync(cache)
    mkdirSync(join(folder, 'node_modules'))
    return { code: 0, said: '' }
  })
  assert.deepEqual(whole, { kind: 'downloaded' })
  assert.deepEqual(readdirSync(dir), ['abc'])
  assert.deepEqual(readdirSync(join(dir, 'abc')).sort(), [
    'node_modules',
    'package-lock.json',
    'package.json',
  ])
  assert.deepEqual(await fetch(() => assert.fail('asked npm again')), { kind: 'here' })
  assert.equal(begun, 5)
})

test('a start gets the packages in a container without rights, and a lab of other packages needs a boot', async t => {
  const { text, services } = started(t, servicesOf(t))
  const [{ what, get }] = serviceDownloads(servicesOf(t))
  assert.equal(what, "the packages of the lab's Neon")
  const calls = []
  const said = []
  const docker = async (args, options) => {
    calls.push(args)
    if (args[0] !== 'run') return ok()
    assert.ok(options.input.toString().includes('better-auth'), 'the lockfile comes on stdin')
    options.onLine('{"done":0}')
    return ok('{"done":0}\n{"kind":"downloaded"}\n')
  }
  const engine = { docker, sandbox: { sleep: async () => {} } }
  const onDownload = (label, amount) => said.push([label, amount])
  assert.deepEqual(await get(engine, text, onDownload), { kind: 'ready' })
  assert.deepEqual(said, [["downloading the packages of the lab's Neon (22 MB)", null]])
  assert.deepEqual(calls[0], [
    'volume',
    'create',
    '--label',
    'dev.kovo.shared=neon-packages',
    'kovo-neon-packages',
  ])
  const run = calls[1]
  for (const flag of ['--read-only', 'no-new-privileges', 'ALL', 'kovo-neon-packages:/home/node'])
    assert.ok(run.includes(flag), flag)
  assert.ok(!run.includes('--network'), "the engine's normal network")
  assert.ok(!run.some(arg => arg.includes('better-auth')))

  const { subpath } = services['kovo-neon'].volumes[0].volume
  const older = await get(
    engine,
    text.replace(subpath, `${'0'.repeat(64)}/node_modules`),
    onDownload,
  )
  assert.deepEqual([older.kind, older.fixBy], ['failed', 'kovo'])
  assert.match(older.reason, /Another version of Kovo booted this lab.*`kovo lab boot --json`/)
  assert.equal(calls.length, 2)
})

/** The lab's Neon Auth as far as the check asks it, with the answers that `lab-neon-auth.test.mjs` gets from the real one. */
function standIn({ confirmAddress }) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const users = new Map()
  const confirmed = new Set()
  const sessions = new Map()
  const organizations = new Map()
  const reply = (status, body, headers = {}) => ({
    status,
    headers,
    text: JSON.stringify(body),
    body,
  })
  const no = (status, code) => reply(status, { code })
  const cookieFor = email => {
    const value = `token${sessions.size}.signature`
    sessions.set(value, email)
    return {
      'set-cookie': [
        'other=1; Path=/',
        `__Secure-neon-auth.session_token=${value}; Path=/; HttpOnly`,
      ],
    }
  }
  const calls = {
    '/sign-up/email': ({ email, password }) => {
      users.set(email, password)
      return reply(200, { user: { email } }, confirmAddress ? {} : cookieFor(email))
    },
    '/sign-in/email': ({ email, password }, _, origin) => {
      if (origin === undefined) return no(403, 'MISSING_OR_NULL_ORIGIN')
      if (origin !== 'http://app-a:3000') return no(403, 'INVALID_ORIGIN')
      if (users.get(email) !== password) return no(401, 'INVALID_EMAIL_OR_PASSWORD')
      if (confirmAddress && !confirmed.has(email)) return no(403, 'EMAIL_NOT_VERIFIED')
      return reply(200, { user: { email } }, cookieFor(email))
    },
    '/get-session': (_, email) => reply(200, email === undefined ? null : { user: { email } }),
    '/token': () => {
      const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
      const signed = `${part({ alg: 'EdDSA', kid: 'k1' })}.${part({ sub: 'ada' })}`
      return reply(200, {
        token: `${signed}.${sign(null, Buffer.from(signed), privateKey).toString('base64url')}`,
      })
    },
    '/.well-known/jwks.json': () =>
      reply(200, { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1' }] }),
    '/organization/create': ({ slug }, email) => {
      organizations.set('o1', { slug, email })
      return reply(200, { id: 'o1' })
    },
    '/organization/get-full-organization': (_, email, __, id) =>
      organizations.get(id)?.email === email
        ? reply(200, { id })
        : no(403, 'USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION'),
    '/admin/list-users': () => no(403, 'YOU_ARE_NOT_ALLOWED_TO_LIST_USERS'),
    '/sign-out': (_, __, ___, ____, value) => {
      sessions.delete(value)
      return reply(200, { success: true })
    },
  }
  const ask = async ({ host, path, headers, body }) => {
    assert.equal(host, HOST)
    const url = new URL(path, 'https://x')
    const value = headers.cookie?.split('=')[1]
    const given = body === '' ? null : JSON.parse(body)
    const id = url.searchParams.get('organizationId')
    return calls[url.pathname.replace('/neondb/auth', '')](
      given,
      sessions.get(value),
      headers.origin,
      id,
      value,
    )
  }
  const confirm = async () => CHECK_ACCOUNTS.forEach(email => confirmed.add(email))
  const remove = async () => {
    confirmed.clear()
    for (const email of CHECK_ACCOUNTS) users.delete(email)
    organizations.clear()
  }
  return { ask, confirm, remove, left: () => users.size + organizations.size }
}
const settingsWith = confirmAddress => ({
  ...{ origin: `https://${HOST}`, appOrigins: ['http://app-a:3000'] },
  confirmAddress,
})

/** The check, with its question `n` answered by `answer`; `asked`: how many it put. */
async function checked(confirmAddress, n = -1, answer = undefined) {
  const settings = settingsWith(confirmAddress)
  const lab = standIn(settings)
  let asked = 0
  const ask = async question => (asked++ === n ? answer : lab.ask(question))
  const report = await checkService({ ...lab, settings, ask })
  assert.equal(lab.left(), 0, 'no account and no organization stays')
  return { report, asked }
}

test('the check passes on right answers, and each question answered wrongly once fails it', async () => {
  const right = async confirmAddress => {
    const { report, asked } = await checked(confirmAddress)
    assert.equal(report.kind, 'asked', JSON.stringify(report))
    return { asked, checks: report.checks.map(({ tried, result }) => [tried, result]) }
  }
  const unconfirmed = ['a sign-in with an address that is not confirmed', 'refused']
  const [plain, confirming] = [await right(false), await right(true)]
  assert.deepEqual(confirming.checks, [unconfirmed, ...plain.checks])
  assert.deepEqual(plain.checks, [
    ['an account with a wrong password', 'refused'],
    ['a made-up session cookie', 'refused'],
    ['an altered session cookie', 'refused'],
    ["a sign-in from an address that is not the app's", 'refused'],
    ['a sign-in that does not say from where', 'refused'],
    ["an ordinary account's call as administrator", 'refused'],
    ['an account reading an organization it is not in', 'refused'],
    ['the session of an account that signed out', 'refused'],
  ])
  assert.deepEqual([plain.asked, confirming.asked], [19, 20])
  const answers = {
    taken: { status: 200, headers: {}, text: '{"ok":true}', body: { ok: true } },
    page: { status: 200, headers: {}, text: '<html>', body: null },
    'another refusal': { status: 400, headers: {}, text: '{"code":"NO"}', body: { code: 'NO' } },
    nothing: { status: 0, headers: {}, text: '', body: null },
  }
  // The one with more questions has all of the other.
  for (let n = 0; n < confirming.asked; n++)
    for (const [what, answer] of Object.entries(answers)) {
      const { report } = await checked(true, n, answer)
      const passes =
        report.kind === 'asked' && report.checks.every(({ result }) => result === 'refused')
      assert.ok(!passes, `question ${n}, ${what}: ${JSON.stringify(report)}`)
    }
})

test('the check asks about nothing of the lab file: the app may have removed every account and organization', async () => {
  const member = { email: ADA.email, role: 'owner' }
  const settings = {
    ...settingsWith(false),
    accounts: [{ name: 'Ada', ...ADA }],
    organizations: [{ id: 'org-of-the-lab', name: 'Org A', slug: 'org-a', members: [member] }],
  }
  // The stand-in has none of them.
  const lab = standIn(settings)
  const asked = []
  const ask = question => (asked.push(JSON.stringify(question)), lab.ask(question))
  const report = await checkService({ ...lab, settings, ask })
  assert.equal(report.kind, 'asked', JSON.stringify(report))
  assert.ok(report.checks.every(({ result }) => result === 'refused'))
  assert.ok(!asked.some(text => [ADA.email, 'org-a', 'org-of-the-lab'].some(o => text.includes(o))))
})

test('accounts that cannot be removed fail the check', async () => {
  const settings = settingsWith(false)
  const { ask, confirm, remove } = standIn(settings)
  const { NotWorking } = await import('../packages/cli/assets/lab-sign-in/boot-check.mjs')
  let removals = 0
  const failing = () =>
    removals++ === 0 ? remove() : Promise.reject(new NotWorking('x', 'failed (57P01)', false))
  assert.deepEqual(await checkService({ settings, ask, confirm, remove: failing }), {
    kind: 'account_left',
    said: 'x failed (57P01)',
  })
})

/**
 * The `firebase` block of `.kovo/lab.json` (`packages/cli/src/lab-firebase-config.mjs`), and where a lab with it leads Google's
 * hosts (`packages/cli/src/lab-firebase.mjs`, an entry of `lab-sign-in-services.mjs`): with Kovo's stand-in for Google's own sign-in and without. Temp dirs, no engine.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { planTransparentMode } from '../packages/cli/src/lab-ca.mjs'
import { egressOverride, egressViolations, readOverride } from '../packages/cli/src/lab-egress.mjs'
import { FIREBASE } from '../packages/cli/src/lab-firebase.mjs'
import { readLabFirebase } from '../packages/cli/src/lab-firebase-config.mjs'
import { helperNames } from '../packages/cli/src/lab-helpers.mjs'
import { signInReports, signInRoutes } from '../packages/cli/src/lab-idp.mjs'
import {
  checkServicesLab,
  recordsSignInServices,
  serviceReports,
  withServiceFiles,
  withServiceRoutes,
  withSignInServices,
} from '../packages/cli/src/lab-sign-in-services.mjs'

const WEB_KEY = `AIza${'Ab1_-'.repeat(7)}`
const ADA = { email: 'Ada@app-a.test', password: 'lab-$ada', id: 'ada', claims: { role: 'admin' } }
/** The password as Compose has to read it. */
const DOUBLED = 'lab-$$ada'
const BLOCK = { projectId: 'app-a', webKey: WEB_KEY, accounts: [ADA] }
const GOOGLE = { kind: 'on', providers: [{ kind: 'google' }], accounts: [] }
const NO_SIGN_IN = { kind: 'off' }
/** The lab's services with this block. */
const servicesOf = firebase => (firebase.kind === 'on' ? [{ entry: FIREBASE, on: firebase }] : [])

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-firebase-block-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
/** @param {object} manifest `.kovo/lab.json` */
function read(t, manifest) {
  const repo = tempDir(t)
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  return readLabFirebase(repo)
}

test('the block gives what the service needs; what it leaves out is what a new Firebase project does', t => {
  assert.deepEqual(read(t, {}), { kind: 'off' })
  const { block, written, ...firebase } = read(t, { firebase: BLOCK })
  assert.deepEqual([block, written], [BLOCK, BLOCK])
  assert.deepEqual(firebase, {
    kind: 'on',
    projectId: 'app-a',
    webKey: WEB_KEY,
    authDomain: 'app-a.firebaseapp.com',
    signInMethods: ['password'],
    hideAddresses: true,
    accounts: [
      {
        email: 'ada@app-a.test',
        password: 'lab-$ada',
        emailVerified: true,
        disabled: false,
        localId: 'ada',
        claims: { role: 'admin' },
      },
    ],
    firestore: { kind: 'off' },
  })
})

const RULES =
  "rules_version = '2';\nservice cloud.firestore { match /databases/{d}/documents {} }\n"
const WITH_FIRESTORE = { ...BLOCK, firestore: { rules: 'config/firestore.rules' } }
/** A repo with that block and these files, read. */
function readWith(t, firestore, files = {}) {
  const repo = tempDir(t)
  mkdirSync(join(repo, '.kovo'))
  mkdirSync(join(repo, 'config'))
  for (const [name, text] of Object.entries(files)) writeFileSync(join(repo, name), text)
  const manifest = { firebase: { ...BLOCK, firestore } }
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  return readLabFirebase(repo)
}
const withFirestore = (t, rules = RULES) =>
  readWith(t, WITH_FIRESTORE.firestore, { 'config/firestore.rules': rules })

test('Firestore needs a rules file of the repo, and a mistake says what to do', t => {
  const { firestore } = withFirestore(t)
  assert.deepEqual(firestore, { kind: 'on', rulesFile: 'config/firestore.rules', rules: RULES })
  const outside = tempDir(t)
  writeFileSync(join(outside, 'secret.rules'), RULES)
  const linked = tempDir(t)
  mkdirSync(join(linked, '.kovo'))
  symlinkSync(join(outside, 'secret.rules'), join(linked, 'linked.rules'))
  const manifest = { firebase: { ...BLOCK, firestore: { rules: 'linked.rules' } } }
  writeFileSync(join(linked, '.kovo', 'lab.json'), JSON.stringify(manifest))
  const console = /Firebase console, Firestore, Rules/
  for (const [result, says, more] of [
    [readWith(t, true), /\.firestore must be an object such as/],
    [readWith(t, {}), /rules names no file/, console],
    [readWith(t, { rules: 'none.rules' }), /names none\.rules, which does not exist/, console],
    [readWith(t, { rules: 'config' }), /names config, which is no file/, console],
    [readWith(t, { rules: join(outside, 'secret.rules') }), /which does not exist/, console],
    [readLabFirebase(linked), /names linked\.rules, which is outside the repo/, console],
    [
      withFirestore(t, ' '.repeat(256 * 1024 + 1)),
      /larger than the 256 KB that Google takes/,
      console,
    ],
    [readWith(t, { rules: 'a', indexes: 'b' }), /indexes is not there yet/],
    [readWith(t, { rules: 'a', edition: 'b' }), /firestore has "edition"; it takes rules/],
  ]) {
    assert.equal(result.kind, 'invalid')
    assert.match(result.reason, says)
    if (more !== undefined) assert.match(result.reason, more)
  }
  assert.equal(withFirestore(t, ' '.repeat(256 * 1024)).kind, 'on')
  const listed = [{ name: 'Data', host: 'firestore.googleapis.com', mode: 'test' }]
  assert.equal(read(t, { firebase: BLOCK, externalServices: listed }).kind, 'on')
  const repo = tempDir(t)
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, 'r'), RULES)
  const both = { firebase: { ...BLOCK, firestore: { rules: 'r' } }, externalServices: listed }
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(both))
  assert.match(readLabFirebase(repo).reason, /answers for firestore\.googleapis\.com, which/)
})

test('a wrong block is refused with words that say what is possible, and without its key or passwords', t => {
  const account = more => ({ accounts: [{ ...ADA, ...more }] })
  for (const [change, says] of [
    [{ apiKey: 'x' }, /has "apiKey"; it takes projectId, webKey, authDomain, signInMethods/],
    [{ projectId: 'App A' }, /projectId must be/],
    [{ webKey: 'secret-of-app-a' }, /webKey must be the `apiKey` of the app's Firebase config/],
    [{ webKey: undefined }, /webKey must be/],
    [{ authDomain: 'https://app-a.test/' }, /authDomain must be a bare host name/],
    [{ authDomain: 'localhost' }, /authDomain must be a bare host name/],
    [{ authDomain: 'www.googleapis.com' }, /authDomain must be the app's own/],
    [
      { signInMethods: ['phone'] },
      /has "phone", which .* does not have. It takes password and emailLink/,
    ],
    [
      { signInMethods: ['password', 'google'] },
      /window does not open in the lab yet.* It takes password and emailLink/,
    ],
    [{ signInMethods: [] }, /signInMethods must be a list. It takes password and emailLink/],
    [{ hideAddresses: 'yes' }, /hideAddresses must be true or false/],
    [
      account({ role: 'admin' }),
      /accounts\[0\] has "role"; an account takes email, password, id, name, claims/,
    ],
    [account({ password: 'short' }), /accounts\[0\] is one that Firebase refuses \(WEAK_PASSWORD/],
    [account({ claims: { iss: 'me' } }), /accounts\[0\] .*\(FORBIDDEN_CLAIM : iss\)/],
    [
      account({ email: 'check@kovo-lab.invalid' }),
      /accounts\[0\] is an account Kovo keeps for its own check/,
    ],
    [{ accounts: [ADA, { ...ADA, id: 'other' }] }, /`email` or the `id` of accounts\[1\] twice/],
  ]) {
    const result = read(t, { firebase: { ...BLOCK, ...change } })
    assert.equal(result.kind, 'invalid', JSON.stringify(change))
    assert.match(result.reason, says)
    for (const secret of [WEB_KEY, 'secret-of-app-a', 'lab-$ada', 'short'])
      assert.ok(!result.reason.includes(secret), result.reason)
  }
  const listed = [{ name: 'Google', host: 'oauth2.googleapis.com', mode: 'test' }]
  const both = read(t, { firebase: BLOCK, externalServices: listed })
  assert.match(both.reason, /answers for oauth2.googleapis.com, which externalServices also lists/)
})

const NET = {
  subnet: '10.9.8.0/24',
  ipRange: '10.9.8.0/25',
  gateway: '10.9.8.1',
  gate: '10.9.8.254',
}
const MODEL = {
  services: {
    web: { image: 'app-a', networks: { default: null } },
    worker: { image: 'app-a', networks: { default: null } },
  },
  networks: { default: { name: 'kovo-lab-app-a_default' } },
}
const aliasOf = name => `app-a-0123abcd-${name.toLowerCase()}`
/** What a boot starts for this block. */
function started(t, firebase, signIn) {
  const on = servicesOf(firebase)
  const routes = withServiceRoutes(on, signInRoutes(signIn))
  const plan = planTransparentMode(tempDir(t), 'kovo-lab-app-a', routes, Date.now())
  const transparent = withServiceFiles(plan, on, { appHosts: ['app-a-web'], signIn })
  const aliases = withSignInServices(
    '{"services":{"kovo-ext":{"image":"x"}}}',
    MODEL,
    on,
    transparent,
    aliasOf,
  )
  const text = egressOverride(aliases, MODEL, [], { default: NET }, transparent)
  const { services, configs, volumes } = readOverride(text)
  const gate = JSON.parse(
    services['kovo-egress'].environment.KOVO_EGRESS_GATE.replaceAll('$$', '$'),
  )
  const leadsTo = Object.fromEntries(gate.fakes.map(({ name, host }) => [name, host]))
  assert.equal(Object.keys(leadsTo).length, gate.fakes.length, 'a host leads to one service')
  const file = path => {
    const { content } = configs[`kovo-firebase-firebase-${path.replaceAll('/', '-')}`]
    return content.replaceAll('$$', '$')
  }
  return { text, services, configs, volumes, leadsTo, file }
}

test("without Kovo's stand-in for Google all of the hosts lead to the Firebase service", t => {
  const { leadsTo, file } = started(t, read(t, { firebase: BLOCK }), NO_SIGN_IN)
  assert.deepEqual(leadsTo, {
    'identitytoolkit.googleapis.com': 'kovo-firebase',
    'securetoken.googleapis.com': 'kovo-firebase',
    'oauth2.googleapis.com': 'kovo-firebase',
    'www.googleapis.com': 'kovo-firebase',
    'accounts.google.com': 'kovo-firebase',
    'securetoken.google.com': 'kovo-firebase',
    'iamcredentials.googleapis.com': 'kovo-firebase',
    'app-a.firebaseapp.com': 'kovo-firebase',
  })
  assert.equal(JSON.parse(file('settings.json')).googleStandIn, null)
})

test('with it the Firebase service takes the shared hosts and knows whom to hand the rest to', t => {
  const { leadsTo, file, services } = started(t, read(t, { firebase: BLOCK }), GOOGLE)
  for (const host of [
    'www.googleapis.com',
    'oauth2.googleapis.com',
    'accounts.google.com',
    'app-a.firebaseapp.com',
  ])
    assert.equal(leadsTo[host], 'kovo-firebase', host)
  for (const host of ['openidconnect.googleapis.com', 'lh3.googleusercontent.com'])
    assert.equal(leadsTo[host], 'kovo-ext', host)
  assert.deepEqual(JSON.parse(file('settings.json')).googleStandIn, {
    host: 'kovo-ext',
    port: 8080,
  })
  assert.deepEqual(services['kovo-ext'].networks, {
    default: { aliases: ['kovo-ext', 'mock-idp', 'mock-smtp'] },
  })
})

test('a lab without the block stays as it is', t => {
  const off = { kind: 'off' }
  assert.deepEqual(withServiceRoutes([], signInRoutes(GOOGLE)), signInRoutes(GOOGLE))
  assert.equal(withSignInServices('{"a":1}', MODEL, [], { kind: 'off' }, aliasOf), '{"a":1}')
  assert.deepEqual(serviceReports([], [], 'plain', 'none'), [])
  const { services, volumes } = started(t, off, GOOGLE)
  assert.equal(services['kovo-firebase'], undefined)
  assert.ok(!Object.keys(volumes).some(name => name.includes('firebase')))
  const model = { services: { web: { environment: { FIREBASE_AUTH_EMULATOR_HOST: 'auth:9099' } } } }
  assert.deepEqual(checkServicesLab([], model, aliasOf), { kind: 'fine' })
})

test('the service has no rights and no port, and only it gets its files; the app gets the service account key', t => {
  const { services, volumes, text } = started(t, read(t, { firebase: BLOCK }), NO_SIGN_IN)
  const own = services['kovo-firebase']
  assert.deepEqual(
    [own.user, own.read_only, own.cap_drop, own.security_opt, own.ports, own.cap_add],
    ['node', true, ['ALL'], ['no-new-privileges:true'], undefined, undefined],
  )
  assert.match(own.image, /^node:22-bookworm-slim@sha256:/)
  assert.deepEqual([own.healthcheck.interval, own.healthcheck.start_interval], ['10s', '1s'])
  const mounts = own.volumes.map(v => [v.source, v.target, v.read_only === true])
  assert.deepEqual(mounts, [
    ['kovo-firebase-data', '/home/node', false],
    ['kovo-trust-kovo-firebase', '/etc/kovo', true],
  ])
  for (const name of ['web', 'worker']) {
    const service = services[name]
    assert.deepEqual(service.depends_on['kovo-firebase'], { condition: 'service_healthy' })
    assert.deepEqual(service.volumes, [
      {
        type: 'volume',
        source: 'kovo-firebase-data',
        target: '/etc/kovo-firebase',
        read_only: true,
        volume: { subpath: 'app', nocopy: true },
      },
      { type: 'volume', source: 'kovo-trust', target: '/etc/kovo', read_only: true },
    ])
  }
  assert.ok('kovo-firebase-data' in volumes)
  // Nothing of the block is on a command line or in a variable.
  const seen = JSON.stringify(
    Object.values(services).map(s => [s.entrypoint, s.command, s.environment, s.labels]),
  )
  for (const secret of [WEB_KEY, DOUBLED, ADA.password]) assert.ok(!seen.includes(secret))
  assert.ok(text.includes(DOUBLED), 'compose reads the settings as a file')
})

test('the files it gets are a whole program', async t => {
  const { services, configs } = started(t, read(t, { firebase: BLOCK }), NO_SIGN_IN)
  const dir = tempDir(t)
  const copies = JSON.parse(
    services['kovo-trust'].environment.KOVO_TRUST_COPY.replaceAll('$$', '$'),
  )
  const prefix = '/kovo/out/kovo-trust-kovo-firebase/firebase/'
  for (const [from, to] of copies.filter(([, to]) => to.startsWith(prefix))) {
    const file = join(dir, to.slice(prefix.length))
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, configs[from.split('/').at(-1)].content.replaceAll('$$', '$'))
  }
  const load = name => import(pathToFileURL(join(dir, 'lab-firebase', name)).href)
  assert.equal(typeof (await load('server.mjs')).startLabFirebase, 'function')
  assert.equal(typeof (await load('check.mjs')).checkService, 'function')
  const settings = (await load('settings.mjs')).readSettings(join(dir, 'settings.json'))
  assert.deepEqual(settings.accounts[0].password, ADA.password)
  assert.ok(settings.allowedDomains.includes('app-a-web'))
})

test("Firestore's server is hardened like the sign-in service, and only it shares a network with the emulator", async t => {
  const { services, volumes, leadsTo, configs } = started(t, withFirestore(t), NO_SIGN_IN)
  assert.equal(leadsTo['firestore.googleapis.com'], 'kovo-firestore')
  const { 'kovo-firestore': server, 'kovo-firestore-emulator': emulator } = services
  for (const service of [server, emulator]) {
    assert.deepEqual(
      [service.read_only, service.cap_drop, service.security_opt, service.ports, service.cap_add],
      [true, ['ALL'], ['no-new-privileges:true'], undefined, undefined],
    )
    assert.ok(!['root', '0', '0:0', undefined].includes(service.user))
    assert.equal(service.mem_limit, undefined)
  }
  assert.equal(emulator.network_mode, 'service:kovo-firestore')
  assert.equal(emulator.networks, undefined)
  assert.equal(emulator.entrypoint[emulator.entrypoint.indexOf('--host') + 1], '127.0.0.1')
  assert.match(emulator.image, /^eclipse-temurin:25\.0\.5_8-jre-noble@sha256:[0-9a-f]{64}$/)
  assert.deepEqual(Object.keys(server.networks), ['default'])
  // Only the emulator's container has the folder with the saved data, and the server has nothing it can write.
  const writes = Object.entries(services).flatMap(([name, { volumes: mounts = [] }]) =>
    mounts.filter(({ source }) => source === 'kovo-firestore-data').map(() => name),
  )
  assert.deepEqual(writes, ['kovo-firestore-emulator'])
  assert.deepEqual(volumes['kovo-firestore-data'], {}, "the lab's own, so `kovo lab down` finds it")
  assert.deepEqual(
    emulator.volumes.filter(volume => !volume.read_only).map(({ source }) => source),
    ['kovo-firestore-data'],
  )
  assert.ok(server.volumes.every(volume => volume.read_only))
  assert.deepEqual(volumes['kovo-firestore-emulator'], {
    external: true,
    name: 'kovo-firestore-emulator',
  })
  assert.deepEqual(services.web.depends_on['kovo-firestore'], { condition: 'service_healthy' })
  // Under a name that no other lab has, for whoever asks from outside this one.
  assert.deepEqual(server.networks, { default: { aliases: ['app-a-0123abcd-firestore'] } })
  // So the app stops before the emulator saves.
  assert.ok('kovo-firestore-emulator' in services.web.depends_on)

  const dir = tempDir(t)
  const copies = JSON.parse(
    services['kovo-trust'].environment.KOVO_TRUST_COPY.replaceAll('$$', '$'),
  )
  const prefix = '/kovo/out/kovo-trust-kovo-firestore/firestore/'
  for (const [from, to] of copies.filter(([, to]) => to.startsWith(prefix))) {
    const file = join(dir, to.slice(prefix.length))
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, configs[from.split('/').at(-1)].content.replaceAll('$$', '$'))
  }
  const program = await import(pathToFileURL(join(dir, 'lab-firestore', 'server.mjs')).href)
  assert.equal(typeof program.startLabFirestore, 'function')
  assert.equal(readFileSync(join(dir, 'app.rules'), 'utf8'), RULES)
})

test('a restart knows a block that changed since the boot, was added or was taken out', t => {
  const firebase = read(t, { firebase: BLOCK })
  const { text } = started(t, firebase, NO_SIGN_IN)
  const without = started(t, { kind: 'off' }, NO_SIGN_IN).text
  assert.deepEqual(recordsSignInServices(text, servicesOf(firebase)), { kind: 'same' })
  assert.deepEqual(recordsSignInServices(without, []), { kind: 'same' })
  const other = read(t, { firebase: { ...BLOCK, hideAddresses: false } })
  for (const [recorded, now] of [
    [text, other],
    [text, { kind: 'off' }],
    [without, firebase],
    [text, withFirestore(t)],
  ])
    assert.equal(recordsSignInServices(recorded, servicesOf(now)).kind, 'changed')
  const data = started(t, withFirestore(t), NO_SIGN_IN).text
  assert.deepEqual(recordsSignInServices(data, servicesOf(withFirestore(t))), { kind: 'same' })
  const edited = recordsSignInServices(data, servicesOf(withFirestore(t, `${RULES}// a new line`)))
  assert.match(edited.what, /or its rules file config\/firestore\.rules, changed since/)
  // An older Kovo made its hash of the block as written too, so another one proves a change.
  const older = text.replace(
    /"sh\.kovo\.lab-firebase-written":\s*"[0-9a-f]{64}"/g,
    `"sh.kovo.lab-firebase-block":"${'0'.repeat(64)}"`,
  )
  assert.notEqual(older, text)
  assert.equal(recordsSignInServices(older, servicesOf(firebase)).kind, 'changed')
})

test('no lab file may take a name of its services and volumes', t => {
  const refusals = model => egressViolations({ networks: {}, ...model }, '')
  const says = model => refusals(model).map(({ problem, fix }) => `${problem}. ${fix}`)
  const signIn =
    'answers as kovo-firebase, a name Kovo gives the Firebase sign-in service it runs. Remove the service and turn on `firebase` ' +
    'in .kovo/lab.json if the app signs in with Firebase, or rename it.'
  const firestore = name =>
    `answers as ${name}, a name Kovo gives the Firestore it runs. Remove the service and turn on \`firebase.firestore\` in ` +
    '.kovo/lab.json if the app needs Firestore, or rename it.'
  const names = ['kovo-firebase', 'kovo-firestore', 'kovo-firestore-emulator']
  const services = Object.fromEntries(names.map(name => [name, {}]))
  assert.deepEqual(says({ services }), [signIn, ...names.slice(1).map(firestore)])
  assert.deepEqual(helperNames().slice(2, 5), names)
  const alias = { web: { networks: { default: { aliases: ['Kovo-Firebase'] } } } }
  assert.deepEqual(says({ services: alias }), [signIn])
  const volumes = {
    'kovo-firebase-data': 'the accounts of its Firebase sign-in service',
    'kovo-firestore-emulator': "Google's Firestore emulator",
    'kovo-firestore-data': 'the saved data of its Firestore',
  }
  assert.deepEqual(
    says({ services: {}, volumes }),
    Object.entries(volumes).map(
      ([name, what]) =>
        `uses the volume name ${name}, which Kovo gives ${what}. Rename the volume.`,
    ),
  )

  // Whatever Kovo adds to such a lab has a name that is refused.
  const lab = started(t, withFirestore(t), NO_SIGN_IN)
  for (const name of Object.keys(lab.services).filter(name => !Object.hasOwn(MODEL.services, name)))
    assert.notDeepEqual(refusals({ services: { [name]: {} } }), [], name)
  for (const name of Object.keys(lab.volumes))
    assert.notDeepEqual(refusals({ services: {}, volumes: { [name]: {} } }), [], name)
})

test("a service that points Google's library at an emulator is refused, an empty setting is not", t => {
  const firebase = read(t, { firebase: BLOCK })
  const lab = value => ({
    services: { api: { environment: { FIREBASE_AUTH_EMULATOR_HOST: value } }, web: {} },
  })
  const refused = FIREBASE.refuses(firebase, lab('kovo-firebase:9443'), aliasOf)
  assert.equal(refused.kind, 'refused')
  assert.deepEqual(refused.services, [{ name: 'api', healthy: false, logTail: [] }])
  assert.match(refused.hint, /api sets FIREBASE_AUTH_EMULATOR_HOST.* nobody signed/)
  for (const value of ['', null])
    assert.deepEqual(FIREBASE.refuses(firebase, lab(value), aliasOf), { kind: 'fine' })

  const data = { services: { api: { environment: { FIRESTORE_EMULATOR_HOST: 'db:8080' } } } }
  const wrong = FIREBASE.refuses(withFirestore(t), data, aliasOf)
  assert.deepEqual(wrong.services, [{ name: 'api', healthy: false, logTail: [] }])
  assert.match(wrong.hint, /api sets FIRESTORE_EMULATOR_HOST.* sends the word `owner`/)
  // Without Kovo's Firestore the lab file may run an emulator of its own.
  assert.deepEqual(FIREBASE.refuses(firebase, data, aliasOf), { kind: 'fine' })

  // Nothing of the lab file may answer where the accounts' tokens go.
  const named = networks => ({ services: { web: {}, ...networks } })
  const alias = 'app-a-0123abcd-firestore'
  for (const [name, service] of [
    ['firestore', {}],
    ['Firestore', {}],
    ['db', { networks: { default: { aliases: [alias] } } }],
    ['db', { hostname: alias }],
  ]) {
    const model = named({ [name]: service })
    const taken = FIREBASE.refuses(withFirestore(t), model, aliasOf)
    assert.deepEqual(taken.services, [{ name, healthy: false, logTail: [] }])
    assert.ok(taken.hint.startsWith(`${name} would answer as ${alias}, where Kovo's own Firestore`))
    assert.deepEqual(FIREBASE.refuses(firebase, model, aliasOf), { kind: 'fine' })
  }
  assert.deepEqual(FIREBASE.refuses(withFirestore(t), named({ db: {} }), aliasOf), { kind: 'fine' })
})

test('the ready message names the hosts, the path of the key and what is not covered, and no key', t => {
  const firebase = read(t, { firebase: BLOCK })
  const [report] = serviceReports(servicesOf(firebase), signInRoutes(NO_SIGN_IN), 'plain', 'none')
  assert.equal(report.vendor, 'firebase')
  assert.ok(report.note.includes('/etc/kovo-firebase/service-account.json'))
  assert.deepEqual(report.untested, [
    'sign-in with Google through Firebase',
    'phone sign-in',
    'other sign-in providers',
    'multi-factor sign-in',
    'App Check',
    'Firestore',
    'Realtime Database',
    'Storage',
    'Functions',
  ])
  assert.equal(report.routes.length, 8)
  // Beside the stand-in for Google, whose own entry names its hosts, no host is named twice.
  const both = [
    ...signInReports(GOOGLE),
    ...serviceReports(servicesOf(firebase), signInRoutes(GOOGLE), 'plain', 'none'),
  ]
  const hosts = both.flatMap(({ routes }) => routes.map(route => route.split(' ')[0]))
  assert.deepEqual(hosts, [...new Set(hosts)])
  assert.equal(hosts.length, 10)
  assert.ok(!JSON.stringify(report).includes(WEB_KEY))

  const reportBeside = gatewayOf =>
    serviceReports(servicesOf(withFirestore(t)), signInRoutes(NO_SIGN_IN), 'plain', gatewayOf)[0]
  const beside = reportBeside('supabase')
  assert.match(beside.note, /Firestore is not tested by requests: .* here that is Supabase$/)
  assert.ok(beside.untested.includes('Firestore: by requests of a scan'))
  const older = reportBeside('server_too_old')
  assert.match(older.note, /Firestore is not tested by requests until Kovo's server is updated$/)
  assert.ok(older.untested.includes('Firestore: by requests of a scan'))
  const data = reportBeside('none')
  assert.match(data.note, /A scan tests it by requests, as each test account$/)
  assert.ok(!data.untested.some(what => /by requests/.test(what)))
  assert.ok(!data.untested.includes('Firestore'))
  assert.ok(data.untested.includes('Realtime Database'))
  for (const says of [/BulkWriter on a server/, /indexes/])
    assert.ok(data.untested.some(what => says.test(what)) && says.test(data.note), String(says))
  // The pages that a scan opens save there.
  assert.ok(![data.note, ...data.untested].some(what => /pages that a scan opens/.test(what)))
  assert.ok(!data.untested.some(what => /listen/.test(what)))
  assert.match(
    data.note,
    /app's pages \(firebase\/firestore\), in a browser or built on the server/,
  )
  assert.match(data.note, /Listening \(onSnapshot\) works in a browser and on a server/)
  assert.match(data.note, /saves its data when a boot is done and when the lab stops/)
  assert.ok(data.routes.includes("firestore.googleapis.com -> Kovo's Firestore"))
})

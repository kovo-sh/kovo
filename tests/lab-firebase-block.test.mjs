/**
 * The `firebase` block of `.kovo/lab.json` (`packages/cli/src/lab-firebase-config.mjs`), and where a lab with it leads Google's
 * hosts (`packages/cli/src/lab-firebase.mjs`): with Kovo's stand-in for Google's own sign-in and without. Temp dirs, no engine.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { planTransparentMode } from '../packages/cli/src/lab-ca.mjs'
import { egressOverride, egressViolations, readOverride } from '../packages/cli/src/lab-egress.mjs'
import {
  checkFirebaseLab,
  firebaseReports,
  recordsFirebase,
  withFirebaseFiles,
  withFirebaseRoutes,
  withLabFirebase,
} from '../packages/cli/src/lab-firebase.mjs'
import { readLabFirebase } from '../packages/cli/src/lab-firebase-config.mjs'
import { signInReports, signInRoutes } from '../packages/cli/src/lab-idp.mjs'

const WEB_KEY = `AIza${'Ab1_-'.repeat(7)}`
const ADA = { email: 'Ada@app-a.test', password: 'lab-$ada', id: 'ada', claims: { role: 'admin' } }
/** The password as Compose has to read it. */
const DOUBLED = 'lab-$$ada'
const BLOCK = { projectId: 'app-a', webKey: WEB_KEY, accounts: [ADA] }
const GOOGLE = { kind: 'on', providers: [{ kind: 'google' }], accounts: [] }
const NO_SIGN_IN = { kind: 'off' }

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
  const { block, ...firebase } = read(t, { firebase: BLOCK })
  assert.deepEqual(block, BLOCK)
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
  })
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
/** What a boot starts for this block. */
function started(t, firebase, signIn) {
  const routes = withFirebaseRoutes(firebase, signInRoutes(signIn))
  const plan = planTransparentMode(tempDir(t), 'kovo-lab-app-a', routes, Date.now())
  const transparent = withFirebaseFiles(plan, firebase, { appHosts: ['app-a-web'], signIn })
  const aliases = withLabFirebase(
    '{"services":{"kovo-ext":{"image":"x"}}}',
    MODEL,
    firebase,
    transparent,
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
  assert.deepEqual(withFirebaseRoutes(off, signInRoutes(GOOGLE)), signInRoutes(GOOGLE))
  assert.equal(withLabFirebase('{"a":1}', MODEL, off, { kind: 'off' }), '{"a":1}')
  assert.deepEqual(firebaseReports(off, []), [])
  const { services, volumes } = started(t, off, GOOGLE)
  assert.equal(services['kovo-firebase'], undefined)
  assert.ok(!Object.keys(volumes).some(name => name.includes('firebase')))
  const model = { services: { web: { environment: { FIREBASE_AUTH_EMULATOR_HOST: 'auth:9099' } } } }
  assert.deepEqual(checkFirebaseLab(off, model), { kind: 'fine' })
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

test('a restart knows a block that changed since the boot, was added or was taken out', t => {
  const firebase = read(t, { firebase: BLOCK })
  const { text } = started(t, firebase, NO_SIGN_IN)
  const without = started(t, { kind: 'off' }, NO_SIGN_IN).text
  assert.deepEqual(recordsFirebase(text, firebase), { kind: 'same' })
  assert.deepEqual(recordsFirebase(without, { kind: 'off' }), { kind: 'same' })
  const other = read(t, { firebase: { ...BLOCK, hideAddresses: false } })
  for (const [recorded, now] of [
    [text, other],
    [text, { kind: 'off' }],
    [without, firebase],
  ])
    assert.equal(recordsFirebase(recorded, now).kind, 'changed')
})

test("no lab file may take the service's name or the name of its volume", () => {
  const problems = model => egressViolations({ networks: {}, ...model }, '').map(v => v.problem)
  assert.match(problems({ services: { 'kovo-firebase': {} } })[0], /answers as kovo-firebase/)
  const alias = { web: { networks: { default: { aliases: ['Kovo-Firebase'] } } } }
  assert.match(problems({ services: alias })[0], /answers as kovo-firebase/)
  const volumes = { 'kovo-firebase-data': {} }
  assert.match(problems({ services: {}, volumes })[0], /uses the volume name kovo-firebase-data/)
})

test("a service that points Google's library at an emulator is refused, an empty setting is not", t => {
  const firebase = read(t, { firebase: BLOCK })
  const lab = value => ({
    services: { api: { environment: { FIREBASE_AUTH_EMULATOR_HOST: value } }, web: {} },
  })
  const refused = checkFirebaseLab(firebase, lab('kovo-firebase:9443'))
  assert.equal(refused.kind, 'refused')
  assert.deepEqual(refused.services, [{ name: 'api', healthy: false, logTail: [] }])
  assert.match(refused.hint, /api sets FIREBASE_AUTH_EMULATOR_HOST.* nobody signed/)
  for (const value of ['', null])
    assert.deepEqual(checkFirebaseLab(firebase, lab(value)), { kind: 'fine' })
})

test('the ready message names the hosts, the path of the key and what is not covered, and no key', t => {
  const firebase = read(t, { firebase: BLOCK })
  const [report] = firebaseReports(firebase, signInRoutes(NO_SIGN_IN))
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
  const both = [...signInReports(GOOGLE), ...firebaseReports(firebase, signInRoutes(GOOGLE))]
  const hosts = both.flatMap(({ routes }) => routes.map(route => route.split(' ')[0]))
  assert.deepEqual(hosts, [...new Set(hosts)])
  assert.equal(hosts.length, 10)
  assert.ok(!JSON.stringify(report).includes(WEB_KEY))
})

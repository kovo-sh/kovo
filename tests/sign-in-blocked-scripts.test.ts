/**
 * Real Chromium: a sign-in page whose scripts come from an outside host. Kovo's sign-in browser blocks them, and says so
 * first; a lab whose `.kovo/lab.json` lists the host gets the page's own scripts, styles and fonts from it, and no script of
 * the page can send that host anything.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { registerLabVendorRoutesSchema } from '../src/domain.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { personaSignIn } from '../src/server/boundary/custody/lab-sign-in-providers.ts'
import { registerLabVendorRoutes } from '../src/server/boundary/custody/lab-vendor-routes.ts'
import { Store } from '../src/server/store.ts'
import { ACCOUNT, FORM, signInAt, type DriveOptions } from './helpers/form-login-driver.ts'
import { outsideHost, type OutsideHost } from './helpers/outside-host.ts'
import { chromiumGap, SESSION_COOKIE, signedInAs } from './helpers/real-sign-in-browser.ts'
import { signInFlowApp } from './helpers/sign-in-flow-app.ts'
import { withEnv } from './helpers/with-env.ts'

const SKIP = await chromiumGap()
const CDN = 'https://cdn.example.test'
const cli: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/persona-sign-in-observed.mjs'))
    .href
)

/** What the outside scripts give the page: the button works only with them. */
const SDK = `window.sdk = { form: ${JSON.stringify(FORM)} }`
const WIRE = `document.getElementById('in').onclick = () => {
  if (window.sdk) document.getElementById('app').innerHTML = window.sdk.form
}`
const JS = 'text/javascript'
const FILES = {
  '/v8/sdk.js': { type: JS, body: SDK },
  '/latest.js': { to: '/v8/sdk.js' },
  '/dep.js': { type: JS, body: `${SDK}; export {}` },
  '/mod.js': { type: JS, body: "import './dep.js'" },
  '/site.css': {
    type: 'text/css',
    body: '@import "/more.css"; @font-face{font-family:F;src:url(/f.woff2)} body{font-family:F}',
  },
  '/more.css': { type: 'text/css', body: '' },
}
const page = (head: string, script = '') =>
  `${head}<button id="in" type="button">Sign in</button><div id="app"></div><script>${WIRE};${script}</script>`

async function signIn(
  t: TestContext,
  body: string,
  drive: DriveOptions = {},
): Promise<{ ended: Awaited<ReturnType<typeof signInAt>>; cdn: OutsideHost; seen: string[] }> {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const cdn = await outsideHost(t, new URL(CDN).hostname, FILES)
  const app = await signInFlowApp(t, {
    'GET /login': { body },
    'POST /login': { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } },
  })
  const ended = await signInAt(app.origin, { timeoutMs: 8_000, ...cdn.drive, ...drive })
  return { ended, cdn, seen: app.seen }
}

function failure(ended: Awaited<ReturnType<typeof signInAt>>): PersonaAuthError {
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  return ended
}

const LISTED = { listedOrigins: [CDN] }

test('a page that needs a script from a host the lab does not list fails with that host first', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, cdn } = await signIn(t, page(`<script src="${CDN}/v8/sdk.js?key=q-1"></script>`))
  const { message, observation } = failure(ended)
  assert.match(
    message,
    /^Kovo's sign-in browser blocked scripts of the page from cdn\.example\.test,/,
  )
  assert.match(message, /`externalServices` in \.kovo\/lab\.json/)
  assert.match(message, /Could not locate an email\/username or password input/)
  assert.doesNotMatch(message, /q-1/)
  assert.deepEqual(cdn.asked, [])
  const fixes = cli.signInObservationFix(
    cli.parseSignInObservation(JSON.parse(JSON.stringify(observation))),
    ...[['ada'], 'project-1', null],
  )
  assert.match(fixes[0].text, /cdn\.example\.test.*`externalServices`/)
  assert.equal(fixes[0].command, 'kovo lab boot --json')
  assert.match(fixes[1].text, /--login-url/, 'the page may still be the wrong one')
})

for (const [what, head] of [
  ['a script', `<script src="${CDN}/v8/sdk.js"></script>`],
  ['a script that moved', `<script src="${CDN}/latest.js"></script>`],
  ['a module and what it imports', `<script type="module" src="${CDN}/mod.js"></script>`],
  ['an inline module import', `<script type="module">import '${CDN}/dep.js'</script>`],
] as const)
  test(`a page that needs ${what} from a listed host signs in, and no cookie goes there`, async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const styles = `<link rel="stylesheet" href="${CDN}/site.css?a=1&amp;b=2">`
    const { ended, cdn } = await signIn(t, page(styles + head), LISTED)
    signedInAs(ended)
    assert.ok(cdn.asked.includes('GET /site.css?a=1&b=2'), String(cdn.asked))
    for (const named of ['/f.woff2', '/more.css'])
      assert.ok(cdn.asked.includes(`GET ${named}`), `its style sheet names ${named}`)
    assert.deepEqual(cdn.cookies, [])
  })

test('a long page that is still arriving gets its first script from a listed host', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const head = `<script src="${CDN}/v8/sdk.js"></script><!--${'x'.repeat(4_000_000)}-->`
  signedInAs((await signIn(t, page(head), LISTED)).ended)
})

test('no script of the page can send data to a listed host', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const out = (path: string) => `${CDN}/${path}?d=' + data`
  const { ended, cdn, seen } = await signIn(
    t,
    page(
      `<script src="${CDN}/v8/sdk.js"></script>`,
      `const data = 'data-' + 1
      const add = (tag, given) => document.body.append(Object.assign(document.createElement(tag), given))
      add('script', { src: '${out('tag.js')} })
      add('script', { type: 'module', textContent: "import '" + '${out('inline.js')} + "'" })
      add('link', { rel: 'stylesheet', href: '${out('link.css')} })
      add('link', { rel: 'preload', as: 'script', href: '${out('preload.js')} })
      add('style', { textContent: "@import '" + '${out('import.css')} + "';" })
      add('style', { textContent: "@font-face{font-family:G;src:url(" + '${out('font.woff2')} + ")} button{font-family:G}" })
      const spelt = '${CDN}/' + [...data].join('/')
      add('style', { textContent: "@font-face{font-family:H;src:url(" + spelt + ")} #app{font-family:H}" })
      document.getElementById('app').textContent = 'shown in that font'
      add('img', { src: '${out('pixel.gif')} })
      add('iframe', { src: '${out('frame.html')} })
      add('iframe', { srcdoc: '<script src="' + '${out('srcdoc.js')} + '"></' + 'script>' })
      document.write('<script src="' + '${out('written.js')} + '"></' + 'script>')
      import('${out('dynamic.js')}).catch(() => undefined)
      navigator.sendBeacon('${out('beacon')}, data)
      new WebSocket('wss://cdn.example.test/socket?d=' + data)
      const say = (name, sent) => sent.then(() => 'sent', () => 'refused').then(how => fetch('/seen?' + name + '=' + how))
      say('get', fetch('${out('get')}, { mode: 'no-cors' }))
      say('post', fetch('${out('post')}, { method: 'POST', mode: 'no-cors', body: data }))`,
    ),
    LISTED,
  )
  signedInAs(ended)
  assert.ok(cdn.asked.includes('GET /v8/sdk.js'))
  assert.deepEqual(
    cdn.asked.filter(line => line.includes('data-1') || line.includes('/d/a/t/a')),
    [],
  )
  assert.ok(seen.includes('get=refused') && seen.includes('post=refused'), String(seen))
})

test('a listed host that is also the sign-in provider of the lab keeps the rule of a provider', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  // As a vendor's widget does: its script asks the provider, and the form comes only with the answer.
  const widget = `const at = '${CDN}/v8/client'
    fetch(at).then(() => fetch(at, { method: 'POST', body: 'start=1' })).then(() => {
      document.getElementById('app').innerHTML = ${JSON.stringify(FORM)}
    })`
  const { ended, cdn } = await signIn(t, page('', widget), { ...LISTED, idpOrigins: [CDN] })
  signedInAs(ended)
  assert.deepEqual(cdn.asked, ['GET /v8/client', 'POST /v8/client'])
})

test('a script that asks a listed host for a script fails with that host and the reason', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const insert = `document.head.append(Object.assign(document.createElement('script'), { src: '${CDN}/v8/sdk.js' }))`
  const { ended, cdn } = await signIn(t, page('', insert), LISTED)
  const { message } = failure(ended)
  assert.match(
    message,
    /^Kovo blocked a script from cdn\.example\.test, although the lab lists that/,
  )
  assert.match(message, /a script of the page asked for it/)
  assert.deepEqual(cdn.asked, [])
})

test('a listed host that no sign-in may load from is named with the reason, never with the advice to list it', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  for (const host of ['10.20.30.40', 'cdn.app-a.internal', 'cdn.app-a.local']) {
    const own = `https://${host}`
    const { ended } = await signIn(t, page(`<script src="${own}/v8/sdk.js"></script>`), {
      listedOrigins: [own, CDN],
    })
    const { message, observation } = failure(ended)
    assert.ok(
      message.startsWith(`Kovo blocked a script from ${host}, although the lab lists that host (`),
      message,
    )
    assert.match(message, /private address or a local name.*serve that file from the app/)
    assert.doesNotMatch(message, /externalServices/)
    const fixes = cli.signInObservationFix(
      cli.parseSignInObservation(JSON.parse(JSON.stringify(observation))),
      ...[['ada'], 'project-1', null],
    )
    assert.doesNotMatch(JSON.stringify(fixes), /externalServices/)
  }
})

test('an account the app refuses is still told as that; the blocked host comes last', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const body = `${FORM}<script src="${CDN}/stats.js"></script>`
  const app = await signInFlowApp(t, { 'GET /login': { body }, 'POST /login': { body } })
  const refused = failure(await signInAt(app.origin))
  assert.equal(refused.code, 'INVALID_CREDENTIALS')
  assert.match(refused.message, /^Browser login on .*blocked scripts of the page from cdn\.example/)
})

test('a boot registers the hosts its lab lists, for a local lab alone, and the next boot replaces them', t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-listed-hosts-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(dir)
  const create = (environment: 'local-lab' | 'public', seed: string) =>
    store.createProject({ requestId: randomUUID(), name: environment, seeds: [seed], environment })
  const lab = create('local-lab', 'http://app-a:3000')
  const boot = (more: object, projectId = lab.id) =>
    registerLabVendorRoutes(
      store,
      registerLabVendorRoutesSchema.parse({
        ...{ requestId: randomUUID(), projectId, routes: { kind: 'none' } },
        ...more,
      }),
    )
  const listed = (projectId: string) =>
    personaSignIn(
      ...([store, projectId, { adapter: 'browser_session', email: ACCOUNT.email }] as const),
      ACCOUNT.email,
    ).listedOrigins
  boot({ listedHosts: ['cdn.example.test'] })
  assert.deepEqual(listed(lab.id), [CDN])
  boot({})
  assert.deepEqual(listed(lab.id), [], 'an older CLI, or a lab that lists none')
  for (const host of [
    'cdn.example.test/x',
    'cdn.example.test:8443',
    'CDN.example.test',
    'a@b.test',
  ])
    assert.throws(() => boot({ listedHosts: [host] }), /bare lowercase host name/)
  const site = create('public', 'https://app-a.example')
  assert.throws(() => boot({ listedHosts: ['cdn.example.test'] }, site.id), /Only a local-lab/)
  assert.deepEqual(listed(site.id), [])
})

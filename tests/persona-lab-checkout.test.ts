/**
 * The server half of `kovo persona subscribe` (hermetic: temp store, a fake sign-in browser page, no network):
 *   - `recordPersonaEntitlement` stores a lab persona's billing state, the project's personas show it, and a project that
 *     is not a lab refuses it;
 *   - `payPersonaCheckout` pays only on the project's own faked Stripe host: a project without one, a persona no browser
 *     signs in, a page that is not the fake Checkout and a failed sign-in each end in their own outcome, unpaid.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { elementOf, inFormField } from './helpers/auth-browser-driver-fake.ts'
import { issuedHeaderLab } from './helpers/issued-header-lab.ts'
import { err, ok } from '../src/server/core/fx/result.ts'

const DATA = mkdtempSync(join(tmpdir(), 'kovo-lab-checkout-'))
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const { payPersonaCheckoutSchema, recordPersonaEntitlementSchema, registerLabVendorRoutesSchema } =
  await import('../src/domain.ts')
const { payLabCheckout, payPersonaCheckout } =
  await import('../src/server/boundary/auth/persona-checkout.ts')
const { recordPersonaEntitlement } =
  await import('../src/server/boundary/custody/persona-entitlement.ts')
const { registerLabVendorRoutes } =
  await import('../src/server/boundary/custody/lab-vendor-routes.ts')
const { createProjectPersona, listProjectPersonas } =
  await import('../src/server/boundary/custody/vault.ts')
const { Store } = await import('../src/server/store.ts')
const labCa = await import(
  pathToFileURL(resolve(import.meta.dirname, '..', 'packages/cli/src/lab-ca.mjs')).href
)
type AuthBrowserPage = import('../src/server/boundary/auth/auth-browser-driver.ts').AuthBrowserPage
type AuthBrowserLocator =
  import('../src/server/boundary/auth/auth-browser-driver.ts').AuthBrowserLocator
type PersonaAuthManager = import('../src/server/boundary/auth/persona-auth.ts').PersonaAuthManager
type LabVendorRoutes = import('../src/domain.ts').LabVendorRoutes

const store = new Store(DATA)
after(() => {
  store.close()
  rmSync(DATA, { recursive: true, force: true })
})

const APP = 'http://app-a-web:3000'
const EMAIL = 'ada@app-a.test'
const PASSWORD = 'lab-password-5c21'
const CHECKOUT_URL = 'https://checkout.stripe.com/checkout/cs_abc123'
const ROUTES: LabVendorRoutes = {
  kind: 'gate',
  proxy: { host: '127.0.0.1', port: 3128 },
  caPem: labCa.createLabCa('app-a', Date.now()).cert,
  hosts: [
    { host: 'checkout.stripe.com', vendor: 'stripe', label: 'Stripe' },
    { host: 'github.com', vendor: 'github', label: 'GitHub' },
  ],
}

function project(environment: 'local-lab' | 'public', routes: LabVendorRoutes | null) {
  const seed = environment === 'local-lab' ? APP : 'https://app-a.example'
  const { id } = store.createProject({
    requestId: randomUUID(),
    name: 'Checkout',
    seeds: [seed],
    environment,
  })
  if (routes !== null) {
    const input = { requestId: randomUUID(), projectId: id, routes }
    registerLabVendorRoutes(store, registerLabVendorRoutesSchema.parse(input))
  }
  return id
}

function addPersona(projectId: string, adapter: 'browser_session' | 'json', origin = APP) {
  return createProjectPersona(store, {
    requestId: randomUUID(),
    projectId,
    handle: 'ada',
    roleLabel: 'ada',
    originAllowlist: [origin],
    authKind: 'login',
    loginConfig: { adapter, email: EMAIL },
    secret: PASSWORD,
    canaryMarkers: [],
  }).id
}

/** A signed-in page: `opens` is where the checkout path lands, `pays` where submitting the Checkout form does. */
function fakePage(opens: string, pays: string, opts: { card: boolean; emptyEmail: boolean }) {
  const actions: string[] = []
  let url = `${APP}/home`
  let listener: (response: unknown) => void = () => {}
  const visit = (next: string, status: number) => {
    url = next
    listener({ url: () => next, status: () => status })
  }
  const locator = (selector: string): AuthBrowserLocator => ({
    count: async () => (selector.includes('email') ? Number(opts.emptyEmail) : Number(opts.card)),
    first: () => locator(selector),
    and: () => locator(selector),
    filter: () => locator(selector),
    waitFor: async ({ state }) => {
      if (state === 'visible' && !opts.card)
        throw new Error('locator.waitFor: Timeout exceeded.\nCall log: secret')
    },
    evaluateAll: inFormField.evaluateAll,
    elementHandle: async () =>
      elementOf({
        fill: async value => void actions.push(`fill ${selector.split('name=')[1]} ${value}`),
        click: async () => {
          actions.push('pay')
          visit(pays, 200)
        },
        press: async () => assert.fail('nothing is pressed'),
      }),
  })
  const page: AuthBrowserPage = {
    goto: async to => {
      actions.push(`open ${to}`)
      visit(opens, 200)
    },
    waitForTimeout: async () => {},
    url: () => url,
    locator,
    getByRole: () => fakeRoleButtons(),
    on: (_event, fn) => (listener = fn),
    evaluate: async () => assert.fail('nothing is evaluated'),
    close: async () => {},
  }
  return { page, actions }
}

const signsIn = (page: AuthBrowserPage) => {
  const authenticatePersona: PersonaAuthManager['authenticatePersona'] = async (...args) => {
    const step = args[5]?.afterSignIn
    assert.equal(step?.kind, 'use_page')
    if (step?.kind === 'use_page') await step.run(page)
    return ok({
      personaId: 'p',
      handle: 'ada',
      adapterUsed: 'browser_session',
      headerType: 'cookie',
      pageGets: [],
      accountAnswers: [],
      heldBack: [],
      unopenedPage: null,
    })
  }
  return { authenticatePersona }
}
const neverSignsIn = {
  authenticatePersona: async () => assert.fail('no sign-in is attempted'),
} as unknown as PersonaAuthManager

test('a lab persona keeps its recorded plan; a public project refuses one', () => {
  const projectId = project('local-lab', null)
  const personaId = addPersona(projectId, 'browser_session')
  assert.equal(listProjectPersonas(store, projectId)[0]?.entitlement, null)
  const entitlement = {
    price: 'price_pro',
    status: 'active',
    customer: 'cus_1',
    subscription: 'sub_1',
    webhooks: 'delivered',
  }
  const record = (id: string) =>
    recordPersonaEntitlement(
      store,
      recordPersonaEntitlementSchema.parse({
        requestId: randomUUID(),
        projectId: id,
        personaId,
        entitlement,
      }),
    )
  record(projectId)
  assert.deepEqual(listProjectPersonas(store, projectId)[0]?.entitlement, entitlement)
  assert.throws(() => record(project('public', null)), /Only an account of a local-lab project/)
  assert.throws(() => record(project('local-lab', null)), /Persona not found/)
})

test('the signed-in persona pays with the test card in the fake Checkout and comes back to the app', async () => {
  const projectId = project('local-lab', ROUTES)
  const personaId = addPersona(projectId, 'browser_session')
  const { page, actions } = fakePage(CHECKOUT_URL, `${APP}/welcome?session=cs_abc123`, {
    card: true,
    emptyEmail: true,
  })
  const input = payPersonaCheckoutSchema.parse({
    projectId,
    personaId,
    path: '/api/checkout?plan=pro',
  })
  assert.deepEqual(await payPersonaCheckout(store, signsIn(page), input), {
    kind: 'submitted',
    checkoutSession: 'cs_abc123',
    landedOn: `${APP}/welcome`,
    httpStatus: 200,
  })
  assert.equal(actions[0], `open ${APP}/api/checkout?plan=pro`)
  assert.ok(actions.some(a => a.endsWith(EMAIL)))
  assert.ok(actions.some(a => a.endsWith('4242 4242 4242 4242')))
  assert.equal(actions.at(-1), 'pay')
})

test('an account that signs in by username leaves the optional Checkout address empty', async () => {
  const { page, actions } = fakePage('https://checkout.stripe.com/checkout/cs_1', APP, {
    card: true,
    emptyEmail: true,
  })
  const out = await payLabCheckout(page, { startUrl: `${APP}/buy`, routes: ROUTES, email: null })
  assert.equal(out.kind, 'submitted')
  assert.ok(!actions.some(a => a.includes('email')), actions.join('\n'))
  assert.equal(actions.at(-1), 'pay')
})

test('only the project faked Stripe host is ever paid', async () => {
  for (const url of [
    'https://checkout.stripe.example/checkout/cs_1',
    'https://github.com/checkout/cs_1',
    `${APP}/checkout/cs_1`,
    'https://checkout.stripe.com/pay/cs_1',
  ]) {
    const { page, actions } = fakePage(url, APP, { card: true, emptyEmail: false })
    const out = await payLabCheckout(page, {
      startUrl: `${APP}/buy`,
      routes: ROUTES,
      email: EMAIL,
    })
    assert.equal(out.kind, 'no_checkout', url)
    assert.deepEqual(actions, [`open ${APP}/buy`], 'nothing is typed or pressed')
  }
})

test('a path that shows no Checkout says where the browser ended, without the browser call log', async () => {
  const { page } = fakePage(`${APP}/pricing?tab=1`, APP, { card: false, emptyEmail: false })
  const out = await payLabCheckout(page, {
    startUrl: `${APP}/pricing`,
    routes: ROUTES,
    email: EMAIL,
  })
  assert.deepEqual(out, {
    kind: 'no_checkout',
    landedOn: `${APP}/pricing`,
    httpStatus: 200,
    reason: 'locator.waitFor: Timeout exceeded.',
  })
})

test('no fake Stripe, or a persona no browser signs in: refused before any sign-in', async () => {
  const bare = project('local-lab', null)
  const noFake = await payPersonaCheckout(store, neverSignsIn, {
    projectId: bare,
    personaId: addPersona(bare, 'browser_session'),
    path: '/buy',
  })
  assert.equal(noFake.kind, 'refused')
  const lab = project('local-lab', ROUTES)
  const json = await payPersonaCheckout(store, neverSignsIn, {
    projectId: lab,
    personaId: addPersona(lab, 'json'),
    path: '/buy',
  })
  assert.equal(json.kind, 'refused')
  for (const path of ['//evil.example/x', 'https://evil.example/x', '/\\evil.example'])
    assert.equal(
      payPersonaCheckoutSchema.safeParse({ projectId: lab, personaId: lab, path }).success,
      false,
      path,
    )
})

test('a failed sign-in is its own outcome, with the password scrubbed', async () => {
  const projectId = project('local-lab', ROUTES)
  const personaId = addPersona(projectId, 'browser_session')
  const failing = {
    authenticatePersona: async () =>
      err({
        ...{ kind: 'credentials_refused' as const, message: `refused ${PASSWORD}` },
        observation: null,
      }),
  }
  const out = await payPersonaCheckout(store, failing, { projectId, personaId, path: '/buy' })
  assert.equal(out.kind, 'sign_in_failed')
  assert.ok(!JSON.stringify(out).includes(PASSWORD))
})

test('the step after a sign-in runs once, on the page of the sign-in that finishes', async t => {
  const lab = await issuedHeaderLab(t, {
    issue: n => ({ 'x-session': `Sx7Lm2Rz9Wb4YcQv${n}` }),
    answer: headers => ({ status: headers['x-session'] ? 200 : 401 }),
  })
  const real = await issuedHeaderLab(t, {
    issue: n => ({ 'x-session': `Sx7Lm2Rz9Wb4YcQv${n}` }),
    answer: ({ 'x-session': sent }) => ({
      status: /^Sx7Lm2Rz9Wb4YcQv\d$/.test(String(sent)) ? 200 : 401,
    }),
  })
  const seen: number[] = []
  const run = async () => void seen.push(real.signIns())
  await real.signIn('ada', { afterSignIn: { kind: 'use_page', run } })
  assert.deepEqual(seen, [2])
  await real.signIn('ada', { afterSignIn: { kind: 'use_page', run } })
  assert.deepEqual(seen, [2, 3])
  // An app that checks no value signs nobody in, so its page is never used.
  const unused = async () => assert.fail('no session, no step')
  await assert.rejects(lab.signIn('ada', { afterSignIn: { kind: 'use_page', run: unused } }))
})

/**
 * `kovo persona subscribe`: a lab test account gets a paid plan in Kovo's fake Stripe, in api mode (Kovo creates the
 * customer and subscription with the agent's linking fields) and checkout mode (the app's own checkout is paid), once per
 * account and price, with every webhook the app refused reported. Only the fake: a lab on the user's real Stripe test
 * account is refused before anything is called.
 *
 * The fake is the real one (the compatibility layer's Stripe over a loopback stand-in for Emulate, with a receiver that
 * checks webhook signatures); `docker exec` runs the command's own `node -e` script on this machine, the first time in a
 * Node of its own and then in one helper process (`cheap-starts-node-e.mjs`). The Kovo server is a loopback fake speaking
 * the CLI's wire format. No Docker, real Stripe, network or real home directory.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { after } from 'node:test'
import { pathToFileURL } from 'node:url'
import { nodeEvalRunner } from './helpers/cheap-starts-node-e.mjs'
import { KEY, SECRET, lab as stripeLab } from './helpers/stripe-lab.mjs'

const ROOT = resolve(import.meta.dirname, '..')
const load = rel => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', rel)).href)
const { runCli } = await load('cli.mjs')
const wire = await load('wire.mjs')
const { labProjectName } = await load('lab-boot.mjs')
const { personaCoverage, personaViews } = await load('persona-scan.mjs')

const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const LAB_ORIGIN = 'http://app-a-web:3000'
const PRICE = 'price_pro_monthly'
const EMAIL = 'ada@app-a.test'
const CONTAINER = 'e1e1e1e1e1e1'
const PRO = {
  id: PRICE,
  product_name: 'Pro Plan',
  currency: 'usd',
  unit_amount: 3000,
  recurring: { interval: 'month' },
}

const nodeEval = nodeEvalRunner(ROOT)
after(() => nodeEval.stop())

const persona = (handle, n, loginConfig) => ({
  id: `33333333-3333-4333-8333-33333333333${n}`,
  projectId: PROJECT_ID,
  handle,
  roleLabel: handle,
  tenantRef: 'app',
  privilege: null,
  entitlement: null,
  originAllowlist: [LAB_ORIGIN],
  authKind: loginConfig === null ? 'cookie' : 'login',
  headerName: null,
  loginConfig,
  canaryMarkers: [],
  createdAt: n,
  signInCheck: { outcome: 'ok', path: '/', checkedAt: 1, accountKeys: [] },
})

/** The Kovo server: stores entitlements, and hands `payPersonaCheckout` to the test. */
async function fakeKovo(t, pay) {
  const personas = [
    persona('ada', 1, { adapter: 'browser_session', email: EMAIL }),
    persona('bob', 2, { adapter: 'browser_session', email: 'bob@app-a.test' }),
    persona('cookie', 3, null),
    persona('uma', 4, { adapter: 'browser_session', email: 'uma', signInWith: 'username' }),
  ]
  const calls = []
  const handlers = {
    projectData: () => ({ assets: [], personas }),
    recordPersonaEntitlement: data => {
      const row = personas.find(p => p.id === data.personaId)
      row.entitlement = data.entitlement
      return { id: row.id, handle: row.handle }
    },
    payPersonaCheckout: pay,
  }
  const byId = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const server = createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const url = new URL(req.url, 'http://x')
    const name = byId.get(url.pathname.split('/').at(-1))
    const raw =
      req.method === 'GET' ? url.searchParams.get('payload') : String(Buffer.concat(chunks))
    const { data } = wire.decodePayload(JSON.parse(raw))
    calls.push(name)
    const result = await handlers[name](data)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result }).t))
  })
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  t.after(async () => {
    server.closeAllConnections()
    await new Promise(r => server.close(r))
  })
  return { url: `http://127.0.0.1:${server.address().port}`, calls, personas }
}

/**
 * A booted lab in a temp repo whose Emulate container is the loopback fake, and `subscribe(...args)` running the CLI.
 * @param {{ vendor?: object, answer?: (event: any) => number, pay?: (data: any, stripe: any) => Promise<any> }} [opts]
 */
async function setup(t, { vendor = { use: 'fake', decidedBy: 'kovo' }, answer, pay } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-subscribe-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const home = join(root, 'home')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(join(home, 'labs'), { recursive: true })
  const stripe = await stripeLab(t, { prices: [PRO], customers: [], ...(answer ? { answer } : {}) })
  const write = (rel, value) => writeFileSync(join(repo, '.kovo', rel), value)
  const vendors = { stripe: { uses: ['subscriptions', 'webhooks'], ...vendor } }
  write('lab.json', JSON.stringify({ vendors }))
  write('.env', `STRIPE_WEBHOOK_SECRET=${SECRET}\n`)
  const seed = { port: Number(new URL(stripe.origin).port), strict_scopes: true, api_keys: [KEY] }
  write('emulate.config.json', JSON.stringify({ stripe: seed }))
  writeFileSync(
    join(home, 'labs', `${labProjectName(repo)}.json`),
    JSON.stringify({ projectId: PROJECT_ID, origin: LAB_ORIGIN, restore: null, hostPorts: [] }),
  )
  const kovo = await fakeKovo(t, data => pay(data, stripe))
  const docker = []
  const runner = async (_command, argv, options = {}) => {
    docker.push(argv)
    const at = argv.indexOf('exec')
    if (argv.includes('ps')) return { code: 0, stdout: `${CONTAINER}\n`, stderr: '' }
    if (argv.includes('inspect'))
      return {
        code: 0,
        stdout: JSON.stringify(['start', '--service', 'github,stripe']),
        stderr: '',
      }
    assert.deepEqual(argv.slice(at, at + 5), ['exec', '-i', CONTAINER, 'node', '-e'])
    const { status, stdout, stderr } = await nodeEval.run(t, argv.slice(at + 5), {
      cwd: root,
      input: options.input,
    })
    return { code: status, stdout, stderr }
  }
  const run = async argv => {
    let stdout = ''
    let stderr = ''
    const code = await runCli([...argv, '--url', kovo.url, '--token', 'c'.repeat(64), '--json'], {
      env: { KOVO_HOME: home, KOVO_DISABLE_UPDATE_CHECK: '1' },
      homedir: home,
      cwd: repo,
      platform: 'linux',
      sleep: () => new Promise(r => setTimeout(r, 10)),
      runner,
      stdout: s => (stdout += s),
      stderr: s => (stderr += s),
    })
    for (const secret of [KEY, SECRET])
      assert.ok(!`${stdout}${stderr}`.includes(secret), `no secret in the output: ${stdout}`)
    return { code, ...JSON.parse(stdout) }
  }
  const subscribe = (handle, ...args) => run(['persona', 'subscribe', handle, ...args])
  return { stripe, kovo, docker, run, subscribe }
}

/** Run the fake's webhook retry schedule 100 times faster (real timers, scaled). */
function fastTimers(t) {
  const real = globalThis.setTimeout
  t.mock.method(globalThis, 'setTimeout', (fn, ms, ...args) => real(fn, ms / 100, ...args))
}

const subscriptions = async stripe =>
  (await stripe.ok('GET', '/v1/subscriptions', { price: PRICE, limit: 100 })).data

test('api mode links the customer and subscription with the given fields, pays by test card and reports the app answers', async t => {
  const { stripe, kovo, docker, subscribe, run } = await setup(t)
  const r = await subscribe(
    'ada',
    '--price',
    PRICE,
    '--customer-metadata',
    'userId=user=1',
    '--customer-metadata',
    'org=o 1',
    '--subscription-metadata',
    'plan=pro',
  )
  assert.equal(r.code, 0, JSON.stringify(r))
  assert.equal(r.status, 'ok')
  const [sub] = await subscriptions(stripe)
  assert.equal(sub.status, 'active')
  assert.deepEqual(sub.metadata, { plan: 'pro' })
  const customer = await stripe.ok('GET', `/v1/customers/${sub.customer}`)
  assert.equal(customer.email, EMAIL)
  assert.deepEqual(customer.metadata, { userId: 'user=1', org: 'o 1' })
  assert.equal(r.data.created, true)
  assert.deepEqual(r.data.persona.entitlement, {
    price: PRICE,
    status: 'active',
    customer: customer.id,
    subscription: sub.id,
    webhooks: 'delivered',
  })
  const { webhooks } = r.data
  assert.equal(webhooks.state, 'delivered')
  const types = webhooks.deliveries.map(d => d.type)
  for (const type of ['customer.created', 'customer.subscription.created', 'invoice.paid'])
    assert.ok(types.includes(type), `${type} in ${types}`)
  assert.ok(webhooks.deliveries.every(d => d.answer.status === 200 && d.answer.body === '{}'))
  assert.ok(
    stripe.events.some(e => e.type === 'customer.subscription.created'),
    'the app got it',
  )
  assert.ok(!JSON.stringify(docker).includes(KEY), 'the key is never an argument')
  assert.ok(!r.data.message.includes(EMAIL))

  assert.equal(kovo.personas[0].entitlement.price, PRICE)
  const list = await run(['persona', 'list'])
  assert.equal(list.data.personas[0].entitlement.status, 'active')
  assert.match(
    list.data.message,
    /ada \(login, tenant app, subscribed to price_pro_monthly \(active\)\)/,
  )
})

test('the report lists every webhook the app received, in both modes', async t => {
  const { stripe, subscribe } = await setup(t, { pay: appCheckout(PRICE) })
  const key = d => `${d.type} ${d.event ?? d.id}`
  const api = await subscribe('ada', '--price', PRICE)
  assert.ok(stripe.attempts.some(a => a.type === 'invoice_payment.paid'))
  assert.deepEqual(api.data.webhooks.deliveries.map(key), stripe.attempts.map(key))

  // An event whose object no longer names the customer is still about them.
  const { customer } = api.data.persona.entitlement
  const [card] = (await stripe.ok('GET', '/v1/payment_methods', { customer, type: 'card' })).data
  await stripe.ok('POST', `/v1/payment_methods/${card.id}/detach`)
  await stripe.delivered('payment_method.detached')
  const { data } = await stripe.ok('GET', '/kovo/webhook_deliveries', { customer })
  assert.deepEqual(data.map(key), stripe.attempts.map(key))

  const before = stripe.attempts.length
  const paid = await subscribe('bob', ...CHECKOUT)
  assert.equal(paid.status, 'ok', JSON.stringify(paid))
  assert.deepEqual(paid.data.webhooks.deliveries.map(key), stripe.attempts.slice(before).map(key))
})

test('--trial-days starts the plan as a trial', async t => {
  const { stripe, subscribe } = await setup(t)
  const r = await subscribe('ada', '--price', PRICE, '--trial-days', '14')
  assert.equal(r.status, 'ok', JSON.stringify(r))
  assert.equal(r.data.persona.entitlement.status, 'trialing')
  const [sub] = await subscriptions(stripe)
  assert.equal(sub.trial_end - sub.trial_start, 14 * 86_400)
})

test('a second run creates nothing; new linking fields are added and the webhooks go out again', async t => {
  const { stripe, kovo, subscribe } = await setup(t)
  await subscribe('ada', '--price', PRICE, '--customer-metadata', 'a=1')
  const sent = stripe.attempts.length
  const again = await subscribe('ada', '--price', PRICE, '--customer-metadata', 'a=1')
  assert.equal(again.status, 'ok')
  assert.equal(again.data.created, false)
  assert.match(again.data.message, /was already subscribed/)
  assert.equal(stripe.attempts.length, sent, 'accepted webhooks are not repeated')

  // Also without Kovo's record (a persona added again): the customer is found by the account's email.
  kovo.personas[0].entitlement = null
  const relinked = await subscribe('ada', '--price', PRICE, '--customer-metadata', 'userId=u1')
  assert.equal(relinked.data.created, false)
  const subs = await subscriptions(stripe)
  assert.equal(subs.length, 1)
  assert.equal((await stripe.ok('GET', '/v1/customers', { limit: 100 })).data.length, 1)
  const customer = await stripe.ok('GET', `/v1/customers/${subs[0].customer}`)
  assert.deepEqual(customer.metadata, { a: '1', userId: 'u1' })
  const created = stripe.attempts.filter(a => a.type === 'customer.subscription.created')
  assert.equal(created.length, 2, 'the app hears of the subscription again once the link is there')
  assert.equal(created[0].id, created[1].id, 'as the same event')
})

test('two customers with the account email are never guessed between; the linking field picks one', async t => {
  const { stripe, subscribe } = await setup(t)
  await stripe.ok('POST', '/v1/customers', { email: EMAIL })
  const own = await stripe.ok('POST', '/v1/customers', { email: EMAIL, metadata: { userId: 'u1' } })
  const vague = await subscribe('ada', '--price', PRICE)
  assert.equal(vague.code, 8)
  assert.match(vague.data.message, /has 2 customers with this account's email/)
  assert.deepEqual(await subscriptions(stripe), [])
  const picked = await subscribe('ada', '--price', PRICE, '--customer-metadata', 'userId=u1')
  assert.equal(picked.status, 'ok')
  assert.equal(picked.data.persona.entitlement.customer, own.id)
})

test('webhooks the app refuses are reported with its answer, do not count as paid, and go out again on the next run', async t => {
  fastTimers(t)
  let broken = true
  const { stripe, kovo, subscribe } = await setup(t, {
    answer: event => (broken && event.type === 'customer.subscription.created' ? 500 : 200),
  })
  const r = await subscribe('ada', '--price', PRICE)
  assert.equal(r.code, 1)
  assert.equal(r.status, 'error')
  assert.match(r.data.message, /did not accept 1 of \d+ webhooks/)
  assert.match(r.data.message, /customer\.subscription\.created: HTTP 500 \{\}/)
  const failed = r.data.webhooks.deliveries.filter(d => d.state === 'failed')
  assert.deepEqual(
    failed.map(d => [d.type, d.attempts, d.answer.status]),
    [['customer.subscription.created', 4, 500]],
  )
  assert.equal(r.data.persona.entitlement.webhooks, 'failed')
  const views = personaViews({ personas: kovo.personas })
  assert.ok(!personaCoverage(views).pairs.includes('entitlement'))
  assert.match(
    r.remediation[0].command,
    /^kovo persona subscribe ada .*--price price_pro_monthly --json$/,
  )

  broken = false
  const fixed = await subscribe('ada', '--price', PRICE)
  assert.equal(fixed.status, 'ok', JSON.stringify(fixed.data))
  assert.equal(fixed.data.created, false)
  assert.equal(kovo.personas[0].entitlement.webhooks, 'delivered')
  assert.equal((await subscriptions(stripe)).length, 1)
  assert.ok(
    personaCoverage(personaViews({ personas: kovo.personas })).pairs.includes('entitlement'),
  )
})

/** The app and Kovo's sign-in browser: the app creates its Checkout session, the browser pays on the fake page. */
const appCheckout =
  (price, session = {}) =>
  async (data, stripe) => {
    assert.equal(data.path, '/api/checkout?plan=pro')
    const created = await stripe.ok('POST', '/v1/checkout/sessions', {
      mode: 'subscription',
      line_items: [{ price, quantity: 1 }],
      client_reference_id: 'user-1',
      customer_email: EMAIL,
      success_url: `${LAB_ORIGIN}/welcome`,
      ...session,
    })
    const res = await stripe.page(`/checkout/${created.id}/complete`, {
      method: 'POST',
      body: new URLSearchParams({ card: '4242 4242 4242 4242' }),
    })
    assert.equal(res.status, 303)
    return {
      kind: 'submitted',
      checkoutSession: created.id,
      landedOn: `${LAB_ORIGIN}/welcome`,
      httpStatus: 200,
    }
  }
const CHECKOUT = ['--price', PRICE, '--checkout-path', '/api/checkout?plan=pro']

test("checkout mode pays in the app's own checkout once and reports the session, ids and webhook answers", async t => {
  const { stripe, kovo, subscribe } = await setup(t, { pay: appCheckout(PRICE) })
  const r = await subscribe('ada', ...CHECKOUT)
  assert.equal(r.status, 'ok', JSON.stringify(r))
  assert.equal(r.data.mode, 'checkout')
  const [sub] = await subscriptions(stripe)
  assert.equal(r.data.persona.entitlement.subscription, sub.id)
  assert.equal(r.data.checkout.landedOn, `${LAB_ORIGIN}/welcome`)
  const done = r.data.webhooks.deliveries.find(d => d.type === 'checkout.session.completed')
  assert.equal(done.answer.status, 200)
  const event = stripe.events.find(e => e.type === 'checkout.session.completed')
  assert.equal(event.data.object.client_reference_id, 'user-1', 'the app linked the user itself')

  const again = await subscribe('ada', ...CHECKOUT)
  assert.equal(again.data.created, false)
  assert.equal(kovo.calls.filter(c => c === 'payPersonaCheckout').length, 1)
  assert.equal((await subscriptions(stripe)).length, 1)
})

test('checkout mode says what went wrong: no Checkout, no sign-in, an app error after paying, another price', async t => {
  const outcomes = [
    [
      async () => ({
        kind: 'no_checkout',
        landedOn: `${LAB_ORIGIN}/pricing`,
        httpStatus: 405,
        reason: 'Timeout.',
      }),
      /did not lead to the lab's fake Stripe Checkout: the browser ended on http:\/\/app-a-web:3000\/pricing \(HTTP 405\)\. .*not a page the app serves to a plain GET/,
    ],
    [
      async () => ({ kind: 'no_checkout', landedOn: null, httpStatus: 401, reason: 'Timeout.' }),
      /Likely cause: \/api\/checkout\?plan=pro needs a signed-in session the browser did not send\..*Or use the api mode/,
      `kovo persona subscribe ada --project ${PROJECT_ID} --price ${PRICE} --customer-metadata '<field>=<value>' --json`,
    ],
    [async () => ({ kind: 'sign_in_failed', reason: 'rejected' }), /ada did not sign in/],
    [
      async (data, stripe) => ({ ...(await appCheckout(PRICE)(data, stripe)), httpStatus: 500 }),
      /After the payment the app answered HTTP 500/,
    ],
    [
      async (data, stripe) => await appCheckout(stripe.monthly.id)(data, stripe),
      /sold price_\w+, not price_pro_monthly/,
    ],
  ]
  for (const [pay, message, command] of outcomes) {
    const { subscribe } = await setup(t, { pay })
    const r = await subscribe('ada', ...CHECKOUT)
    assert.equal(r.status, 'error')
    assert.match(r.data.message, message)
    if (command !== undefined) assert.equal(r.remediation[0].command, command)
  }
})

test("a lab on the user's real Stripe test account is refused, with the reason, before anything is called", async t => {
  const { kovo, docker, subscribe } = await setup(t, { vendor: { use: 'test', decidedBy: 'user' } })
  for (const args of [['--price', PRICE], CHECKOUT]) {
    const r = await subscribe('ada', ...args)
    assert.equal(r.code, 1)
    assert.match(r.data.message, /user's own Stripe test account .*only in its fake Stripe/)
    assert.match(r.remediation[0].message, /Only if the user prefers/)
  }
  assert.deepEqual(kovo.calls, [])
  assert.deepEqual(docker, [])
})

test('usage errors name the fix: unknown price, mixed modes, a malformed field, an account without an email', async t => {
  const { subscribe } = await setup(t)
  for (const [args, message] of [
    [['ada', '--price', 'price_nope'], /has no price price_nope. Its prices: .*price_pro_monthly/],
    [['ada'], /--price must be/],
    [['ada', ...CHECKOUT, '--customer-metadata', 'a=1'], /does not apply with --checkout-path/],
    [
      ['ada', '--price', PRICE, '--customer-metadata', 'userId'],
      /takes one field as <name>=<value>/,
    ],
    [['ada', '--price', PRICE, '--checkout-path', 'https://x.test/'], /must be a path/],
    [['cookie', '--price', PRICE], /has no sign-in email: pass --email/],
    [['uma', '--price', PRICE], /has no sign-in email: pass --email/],
    [['nobody', '--price', PRICE], /No persona "nobody"/],
  ]) {
    const r = await subscribe(...args)
    assert.equal(r.code, 8, JSON.stringify(r))
    assert.match(r.data.message, message)
  }
  const cookie = await subscribe('cookie', '--price', PRICE, '--email', 'cookie@app-a.test')
  assert.equal(cookie.status, 'ok')
  const uma = await subscribe('uma', '--price', PRICE, '--email', 'uma@app-a.test')
  assert.equal(uma.status, 'ok', 'a username is never sent to Stripe as an address')
})

test('coverage: a paid and a free account in one tenant cover the plan pair; all paid asks for a free one', () => {
  const paid = {
    price: PRICE,
    status: 'active',
    customer: 'cus_1',
    subscription: 'sub_1',
    webhooks: 'delivered',
  }
  const view = (handle, tenantRef, entitlement) => ({
    ...personaViews({
      personas: [persona(handle, 1, { adapter: 'json', email: `${handle}@a.test` })],
    })[0],
    id: handle,
    tenantRef,
    entitlement,
  })
  const one = personaCoverage([view('ada', 'app', paid), view('bob', 'app', null)])
  assert.deepEqual(
    [one.kind, one.pairs, one.notApplicable],
    ['covered', ['entitlement'], ['cross_tenant']],
  )
  // Plans that belong to a whole tenant: the free account can only be in another one.
  const two = personaCoverage([view('ada', 'org-a', paid), view('bob', 'org-b', null)])
  assert.deepEqual([two.kind, two.pairs], ['covered', ['cross_tenant', 'entitlement']])
  const all = personaCoverage([
    view('ada', 'org-a', paid),
    view('bob', 'org-b', { ...paid, status: 'trialing' }),
  ])
  assert.deepEqual([all.kind, all.missing], ['thin', ['entitlement']])
  assert.match(all.hint, /add one you do not subscribe/)
  const ended = personaCoverage([
    view('ada', 'app', { ...paid, status: 'past_due' }),
    view('bob', 'app', null),
  ])
  assert.ok(!ended.pairs.includes('entitlement'))
})

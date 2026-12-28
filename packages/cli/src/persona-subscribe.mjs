// `kovo persona subscribe <handle> --price <price id>`: give one lab test account a paid plan in Kovo's fake Stripe, so a
// scan has a paying and a free account. How an app links a Stripe customer to its user differs per app, so Kovo never
// guesses it: the agent reads the app's code and picks one of two modes.
//
//   api       Kovo creates (or reuses) the Stripe customer with the account's email plus the linking fields the agent gives
//             (`--customer-metadata`, `--subscription-metadata`), attaches the test card and creates the subscription.
//   checkout  `--checkout-path /...`: Kovo's sign-in browser signs in as the account, opens the app's own checkout path and
//             pays in the fake hosted Checkout, so the app writes the link itself.
//
// Either way the fake sends its signed webhooks to the app, and the command waits for them and reports what the app
// answered. A second run for the same account and price finds the subscription, sends the webhooks the app refused again,
// and creates nothing. Only for a lab whose Stripe is Kovo's fake. The fake is called from inside its own container
// (`docker exec`, the request on stdin), so its key is never an argument, and no key or webhook secret is printed.
import { randomUUID } from 'node:crypto'
import { redactText } from './fix-prompt.mjs'
import { labEngine } from './lab-boot.mjs'
import { runningEmulate } from './lab-emulate.mjs'
import { lastLine } from './lab-network.mjs'
import { labSecretsToHide } from './lab-repo-config.mjs'
import { labSecretScrub } from './lab-secret-scrub.mjs'
import { labVendorDecision } from './lab-vendors.mjs'
import { connect, personaLab, personaProject, personaRef, pickPersona, textEmit, usage } from './persona-context.mjs'
import { resolveHome, rpcCall } from './rpc.mjs'
import { agentCommand } from './runs.mjs'
import { checkPrintable } from './persona-verify-request.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError, parseIntOption } from './util.mjs'

/**
 * @typedef {import('./persona-scan.mjs').PersonaEntitlement} PersonaEntitlement
 * @typedef {Record<string, string>} Metadata
 * @typedef {{ kind: 'api', customerMetadata: Metadata, subscriptionMetadata: Metadata, trialDays: number | null }
 *   | { kind: 'checkout', path: string }} SubscribeMode
 * @typedef {{ status: number, body: any }} FakeAnswer
 * @typedef {{ call: (method: 'GET' | 'POST', path: string, params?: Record<string, string>) => Promise<FakeAnswer>,
 *   ok: (method: 'GET' | 'POST', path: string, params?: Record<string, string>) => Promise<any>,
 *   scrub: (text: string) => string }} FakeStripe `call` answers as is; `ok` throws the fake's own error message on a
 *   non-2xx answer; `scrub` removes the lab's keys and secrets from text
 * @typedef {{ customer: string, subscription: any, created: boolean, checkout: CheckoutReport | null }} Subscribed
 * @typedef {{ session: string, landedOn: string | null, httpStatus: number | null }} CheckoutReport the app page the
 *   browser ended on after paying, and its HTTP status
 * @typedef {{ event: string, type: string, url: string, state: 'pending' | 'delivered' | 'failed', attempts: number,
 *   answer: { kind: 'none' } | { kind: 'http', status: number, body: string, bodyChars: number }
 *     | { kind: 'error', reason: string } }} Delivery
 * @typedef {{ state: PersonaEntitlement['webhooks'], endpoints: number, deliveries: Delivery[] }} WebhookReport
 */

/** Stripe's test payment method that always succeeds. */
const TEST_CARD = 'pm_card_visa'
/** The subscription statuses a second run reuses. */
const LIVE_STATUSES = Object.freeze(['active', 'trialing'])
/** Pause between looks at the webhook deliveries. */
const DELIVERY_POLL_MS = 500
/** The fake gives up on a delivery after about 70 s (`webhooks.mjs` `DELIVERY`); one endpoint takes events in order. */
const DELIVERY_WAIT_MS = 180_000
/** One request to the fake, which answers from memory. */
const FAKE_CALL_TIMEOUT_MS = 30_000
/** Sign-in, the app's checkout page, paying and the way back, all in one server call. */
const CHECKOUT_RPC_TIMEOUT_MS = 180_000
const EXAMPLE = 'kovo persona subscribe ada --price price_pro --customer-metadata userId=<id>'
const DELIVERIES = '/kovo/webhook_deliveries'

/** `node -e` inside the Emulate container: sends the one request described on stdin, prints `{ status, body }`. */
const CALL_SCRIPT =
  'let s="";process.stdin.setEncoding("utf8");process.stdin.on("data",d=>{s+=d});process.stdin.on("end",()=>{' +
  'const q=JSON.parse(s);fetch(q.url,{method:q.method,headers:q.headers,body:q.body??undefined,redirect:"manual",' +
  'signal:AbortSignal.timeout(q.timeoutMs)}).then(async r=>console.log(JSON.stringify({status:r.status,body:await r.text()})))' +
  '.catch(e=>{console.error(String(e?.cause?.code??e?.name??e));process.exit(1)})})'

/** `--customer-metadata k=v ...` as an object. @param {string} flag @param {string[] | undefined} entries @returns {Metadata} */
function metadataFlag(flag, entries = []) {
  /** @type {Metadata} */
  const out = {}
  for (const entry of entries) {
    const eq = entry.indexOf('=')
    const key = entry.slice(0, Math.max(eq, 0))
    if (key === '' || /[[\]]/.test(key) || eq === entry.length - 1)
      throw usage(`--${flag} takes one field as <name>=<value>, for example --${flag} userId=42 (got "${entry}").`, EXAMPLE)
    if (Object.hasOwn(out, key)) throw usage(`--${flag} names ${key} twice.`, EXAMPLE)
    out[key] = entry.slice(eq + 1)
  }
  return out
}

/** The mode the flags ask for; the linking fields and the trial belong to `api` (in `checkout` the app sets its own). */
function subscribeMode(flags) {
  const path = flags['checkout-path']
  if (path === undefined) {
    return /** @type {SubscribeMode} */ ({
      kind: 'api',
      customerMetadata: metadataFlag('customer-metadata', flags['customer-metadata']),
      subscriptionMetadata: metadataFlag('subscription-metadata', flags['subscription-metadata']),
      trialDays: flags['trial-days'] === undefined ? null : parseIntOption('trial-days', flags['trial-days'], { min: 1, max: 730 }),
    })
  }
  for (const name of ['customer-metadata', 'subscription-metadata', 'trial-days', 'email']) {
    if (flags[name] !== undefined)
      throw usage(`--${name} does not apply with --checkout-path: there the app itself creates the Checkout session.`, EXAMPLE)
  }
  if (!path.startsWith('/') || path.startsWith('//'))
    throw usage('--checkout-path must be a path on the app that starts with "/" (for example /api/checkout?plan=pro).', EXAMPLE)
  checkPrintable('--checkout-path', path, EXAMPLE)
  return /** @type {SubscribeMode} */ ({ kind: 'checkout', path })
}

/**
 * Whether the lab's Stripe is Kovo's fake. Anything else is refused: a real Stripe test account is the user's own.
 * @param {string} repo
 * @returns {Promise<{ kind: 'fake' } | { kind: 'refused', reason: string, fixes: { text: string, command: string | null }[] }>}
 */
async function fakeStripeOnly(repo) {
  const decision = await labVendorDecision(repo, 'stripe')
  const boot = { text: 'Boot the lab', command: 'kovo lab boot --json' }
  const refused = (reason, ...fixes) => ({ kind: /** @type {const} */ ('refused'), reason, fixes })
  switch (decision.kind) {
    case 'invalid':
      return refused(decision.reason, boot)
    case 'unlisted':
      return refused('.kovo/lab.json lists no vendors.stripe, so this lab has no fake Stripe to subscribe the account in. '
        + 'If the app uses Stripe, add vendors.stripe with its `uses`, then boot the lab again.', boot)
    case 'undecided':
      return refused('The lab has not settled how it runs Stripe yet: boot it first.', boot)
    case 'decided':
      break
    default:
      throw new CliError('Unexpected vendor decision.')
  }
  switch (decision.use) {
    case 'fake':
      return { kind: 'fake' }
    case 'test':
      return refused("This lab uses the user's own Stripe test account (vendors.stripe use \"test\"). Kovo subscribes accounts "
        + 'only in its fake Stripe: here it would create customers and subscriptions in that real account, and real Stripe '
        + "cannot send its webhooks into the lab, so the app would never learn about them. The user can subscribe the "
        + "account in the app's own checkout with a Stripe test card instead.",
      { text: "Only if the user prefers Kovo's fake Stripe for this lab, then boot it again", command: 'kovo lab vendor stripe --use fake' })
    case 'off':
      return refused('Stripe is off in this lab (vendors.stripe use "off"), so there is nothing to subscribe the account in.',
        { text: "If the user wants Kovo's fake Stripe, then boot the lab again", command: 'kovo lab vendor stripe --use fake' })
    default:
      throw new CliError('Unexpected vendor use.')
  }
}

/**
 * The lab's running fake Stripe.
 * @param {import('./lab-network.mjs').LabEngine} engine @param {{ repo: string, name: string }} lab
 * @returns {Promise<FakeStripe>}
 */
async function fakeStripe(engine, lab) {
  const running = await runningEmulate(engine, { repo: lab.repo, project: lab.name, service: 'stripe' })
  if (running.kind === 'failed')
    throw new CliError(`${running.reason} Boot the lab, then run this again.`, { hint: 'kovo lab boot --json' })
  const { container, seed } = running
  const keys = (Array.isArray(seed.api_keys) ? seed.api_keys : []).filter(k => typeof k === 'string' && k !== '')
  if (keys.length === 0)
    throw new CliError('.kovo/emulate.config.json lists no stripe api_keys, so Kovo cannot call the fake.', { hint: 'kovo lab boot --json' })
  const secrets = [
    ...keys.map(value => ({ name: 'Stripe key', value })),
    ...(Array.isArray(seed.webhooks) ? seed.webhooks : [])
      .filter(h => typeof h?.secret === 'string' && h.secret !== '')
      .map(h => ({ name: 'webhook secret', value: h.secret })),
    ...labSecretsToHide(lab.repo),
  ].map(secret => ({ ...secret, from: 'the lab' }))
  const hide = labSecretScrub(secrets, ({ name }) => `[${name}]`)
  const scrub = text => redactText(hide(String(text)))
  /** @type {FakeStripe['call']} */
  const call = async (method, path, params = {}) => {
    const form = new URLSearchParams(params).toString()
    const query = method === 'GET' && form !== '' ? `?${form}` : ''
    const request = {
      url: `http://127.0.0.1:${seed.port}${path}${query}`,
      method,
      headers: {
        authorization: `Bearer ${keys[0]}`,
        ...(method === 'POST' ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
      },
      body: method === 'POST' ? form : null,
      timeoutMs: FAKE_CALL_TIMEOUT_MS,
    }
    const res = await engine.docker(['exec', '-i', container, 'node', '-e', CALL_SCRIPT], {
      input: Buffer.from(JSON.stringify(request)),
      timeoutMs: 2 * FAKE_CALL_TIMEOUT_MS,
    })
    if (res.code !== 0) throw new CliError(`Kovo could not reach the lab's fake Stripe (${scrub(lastLine(res))}).`, { hint: 'kovo lab boot --json' })
    const answer = JSON.parse(res.stdout)
    let body = null
    try {
      body = JSON.parse(answer.body)
    } catch {
      // Emulate answers an unknown route with plain text: the status is all a caller needs.
    }
    return { status: answer.status, body }
  }
  return {
    call,
    scrub,
    async ok(method, path, params) {
      const { status, body } = await call(method, path, params)
      if (status >= 200 && status < 300 && body !== null) return body
      const why = typeof body?.error?.message === 'string' ? body.error.message : `HTTP ${status}`
      throw new CliError(`The lab's fake Stripe refused ${method} ${path}: ${scrub(why)}`)
    },
  }
}

const formMetadata = metadata => Object.fromEntries(Object.entries(metadata).map(([k, v]) => [`metadata[${k}]`, v]))
/** Whether an object already carries every linking field. */
const carries = (object, metadata) => Object.entries(metadata).every(([k, v]) => object?.metadata?.[k] === v)
const priceOf = subscription => String(subscription?.items?.data?.[0]?.price?.id ?? '')
const enc = encodeURIComponent

/** Every customer of the fake with this email. @param {FakeStripe} stripe @param {string | null} email @returns {Promise<any[]>} */
async function customersByEmail(stripe, email) {
  if (email === null) return []
  const query = `email:'${email.replaceAll("'", "\\'")}'`
  return (await stripe.ok('GET', '/v1/customers/search', { query, limit: '100' })).data
}

/**
 * The live subscription to `price` the account already has: the recorded one while the fake still knows it (a restarted
 * fake forgets everything), else one of a customer with the account's email.
 * @param {FakeStripe} stripe @param {PersonaEntitlement | null} recorded @param {any[]} customers @param {string} price
 */
async function liveSubscription(stripe, recorded, customers, price) {
  if (recorded !== null) {
    const { status, body } = await stripe.call('GET', `/v1/subscriptions/${enc(recorded.subscription)}`)
    if (status === 200 && LIVE_STATUSES.includes(body?.status) && priceOf(body) === price) return body
  }
  for (const customer of customers) {
    const { data } = await stripe.ok('GET', '/v1/subscriptions', { customer: customer.id, price })
    const live = data.find(s => LIVE_STATUSES.includes(s.status))
    if (live !== undefined) return live
  }
  return null
}

/**
 * The one customer to subscribe: the only one with the account's email, or of several the only one that carries the
 * given linking fields; null when there is none yet. Several candidates are an error, never a guess.
 * @param {any[]} customers @param {Metadata} metadata
 */
function pickCustomer(customers, metadata) {
  if (customers.length <= 1) return customers[0] ?? null
  const linked = Object.keys(metadata).length === 0 ? [] : customers.filter(c => carries(c, metadata))
  if (linked.length === 1) return linked[0]
  throw new CliError(`The fake Stripe has ${customers.length} customers with this account's email (${customers.map(c => c.id).join(', ')}), and `
    + `${linked.length} of them carry the given --customer-metadata. Give the --customer-metadata that names the app's own `
    + 'customer for this account.', { exitCode: 8, hint: EXAMPLE })
}

/**
 * api mode. When the subscription is already there, only missing linking fields are written, and every webhook about the
 * customer goes out again so the app sees them.
 * @param {FakeStripe} stripe @param {{ mode: Extract<SubscribeMode, { kind: 'api' }>, email: string, price: string,
 *   recorded: PersonaEntitlement | null }} input @returns {Promise<Subscribed>}
 */
async function subscribeByApi(stripe, { mode, email, price, recorded }) {
  const customers = await customersByEmail(stripe, email)
  const live = await liveSubscription(stripe, recorded, customers, price)
  const { customerMetadata, subscriptionMetadata } = mode
  let customer = live === null ? pickCustomer(customers, customerMetadata) : await stripe.ok('GET', `/v1/customers/${enc(live.customer)}`)
  const relinks = customer !== null && !carries(customer, customerMetadata)
  if (customer === null) customer = await stripe.ok('POST', '/v1/customers', { email, ...formMetadata(customerMetadata) })
  else if (relinks) {
    const metadata = formMetadata({ ...customer.metadata, ...customerMetadata })
    customer = await stripe.ok('POST', `/v1/customers/${enc(customer.id)}`, metadata)
  }
  if (live !== null) {
    const missing = !carries(live, subscriptionMetadata)
    const subscription = missing
      ? await stripe.ok('POST', `/v1/subscriptions/${enc(live.id)}`, formMetadata(subscriptionMetadata))
      : live
    if (relinks || missing) await stripe.ok('POST', `${DELIVERIES}/resend`, { customer: customer.id, which: 'all' })
    return { customer: customer.id, subscription, created: false, checkout: null }
  }
  const cards = await stripe.ok('GET', '/v1/payment_methods', { customer: customer.id, type: 'card' })
  const card = cards.data[0] ?? (await stripe.ok('POST', `/v1/payment_methods/${TEST_CARD}/attach`, { customer: customer.id }))
  await stripe.ok('POST', `/v1/customers/${enc(customer.id)}`, { 'invoice_settings[default_payment_method]': card.id })
  const subscription = await stripe.ok('POST', '/v1/subscriptions', {
    customer: customer.id, 'items[0][price]': price, default_payment_method: card.id, ...formMetadata(subscriptionMetadata),
    ...(mode.trialDays === null ? {} : { trial_period_days: String(mode.trialDays) }),
  })
  return { customer: customer.id, subscription, created: true, checkout: null }
}

/**
 * Why a checkout path most likely led to no Checkout, from the HTTP status of the page the browser ended on (null when
 * it saw none). @param {string} path @param {string} handle @param {number | null} status
 */
function noCheckoutCause(path, handle, status) {
  if (status === 401 || status === 403)
    return `Likely cause: ${path} needs a signed-in session the browser did not send. Kovo had signed ${handle} in, but a page visit `
      + "carries only cookies, so an app whose own scripts send a token refuses it; or this account may not open that path. Use a "
      + 'path a signed-in user opens in the address bar, if the app has one.'
  if (status === 404 || status === 405)
    return `Likely cause: ${path} is not a page the app serves to a plain GET (a wrong path, or an endpoint its button calls with POST).`
  if (status !== null && status >= 500)
    return `Likely cause: the app failed while starting the checkout. Read its log for ${path}, for example for a missing Stripe setting.`
  if (status !== null && status < 400)
    return `Likely cause: ${path} is not the path that starts the checkout: it showed a page instead of redirecting to Checkout.`
  return `Likely cause: ${path} is not the path that starts the checkout.`
}

/**
 * checkout mode: the server's sign-in browser pays; what came of it is read from the fake.
 * @param {FakeStripe} stripe @param {{ path: string, email: string | null, price: string, handle: string,
 *   recorded: PersonaEntitlement | null, pay: (path: string) => Promise<any>, apiMode: string }} input `apiMode`: the
 *   api-mode command for the same account and price @returns {Promise<Subscribed>}
 */
async function subscribeByCheckout(stripe, { path, email, price, handle, recorded, pay, apiMode }) {
  const live = await liveSubscription(stripe, recorded, await customersByEmail(stripe, email), price)
  if (live !== null) return { customer: live.customer, subscription: live, created: false, checkout: null }
  const paid = await pay(path)
  const where = `${paid?.landedOn ?? 'no page'}${paid?.httpStatus ? ` (HTTP ${paid.httpStatus})` : ''}`
  switch (paid?.kind) {
    case 'refused':
      throw new CliError(`${stripe.scrub(paid.reason)} Use the api mode (without --checkout-path) instead.`, { hint: apiMode })
    case 'sign_in_failed':
      throw new CliError(`Persona ${handle} did not sign in, so Kovo did not open the checkout: ${stripe.scrub(paid.reason)}`,
        { hint: kovoCommand(['persona', 'test', handle, '--json']) })
    case 'no_checkout':
      throw new CliError(`Opening ${path} as ${handle} did not lead to the lab's fake Stripe Checkout: the browser ended on ${where}. `
        + `${stripe.scrub(paid.reason)} ${noCheckoutCause(path, handle, paid.httpStatus ?? null)} Kovo opens the path with a plain `
        + 'GET and follows redirects; it presses no button. Or use the api mode, which needs no checkout page: replace <field>=<value> '
        + 'with what the app links a Stripe customer to its user by (read its webhook handler).', { hint: apiMode })
    case 'submitted':
      break
    default:
      throw new CliError('The Kovo server returned no checkout result.')
  }
  const session = await stripe.ok('GET', `/v1/checkout/sessions/${enc(paid.checkoutSession)}`)
  if (session.status !== 'complete')
    throw new CliError(`The payment did not go through: Checkout session ${session.id} is still ${session.status}, and the browser ended on ${where}.`)
  if (typeof session.subscription !== 'string')
    throw new CliError(`The app's checkout at ${path} is a one-time payment (mode ${session.mode}), not a subscription: Kovo paid it, `
      + 'but records only subscriptions as a plan. Pick the path that starts the subscription checkout.')
  const subscription = await stripe.ok('GET', `/v1/subscriptions/${enc(session.subscription)}`)
  const checkout = { session: session.id, landedOn: paid.landedOn ?? null, httpStatus: paid.httpStatus ?? null }
  return { customer: subscription.customer, subscription, created: true, checkout }
}

/**
 * Wait until the fake has nothing left to deliver about the customer, then report every delivery and the app's answer.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {FakeStripe} stripe @param {string} customer
 * @returns {Promise<WebhookReport>}
 */
async function settledWebhooks(ctx, stripe, customer) {
  const deadline = ctx.now() + DELIVERY_WAIT_MS
  let answer = await stripe.ok('GET', DELIVERIES, { customer })
  while (answer.data.some(d => d.state === 'pending') && ctx.now() < deadline) {
    await ctx.sleep(DELIVERY_POLL_MS)
    answer = await stripe.ok('GET', DELIVERIES, { customer })
  }
  /** @type {Delivery[]} */
  const deliveries = answer.data.map(({ event, type, url, state, attempts, answer: got }) => ({
    event, type, url, state, attempts, answer: got.kind === 'http' ? { ...got, body: stripe.scrub(got.body) } : got,
  }))
  const has = state => deliveries.some(d => d.state === state)
  const state = deliveries.length === 0 ? 'none' : has('failed') ? 'failed' : has('pending') ? 'pending' : 'delivered'
  return { state, endpoints: answer.endpoints, deliveries }
}

/** One undelivered webhook as the message names it. @param {Delivery} d */
function deliveryLine(d) {
  const { answer } = d
  switch (answer.kind) {
    case 'http':
      return `${d.type}: HTTP ${answer.status}${answer.body.trim() === '' ? '' : ` ${answer.body.trim()}`}`
    case 'error':
      return `${d.type}: no answer (${answer.reason})`
    case 'none':
      return `${d.type}: not answered yet`
    default:
      throw new CliError('Unexpected webhook answer.')
  }
}

/**
 * What the webhooks say about the app, as the envelope's status, message and next step.
 * @param {WebhookReport} webhooks @param {CheckoutReport | null} checkout @param {{ handle: string, again: string, test: string }} say
 * @returns {{ status: 'ok' | 'error' | 'inconclusive', message: string, fixes: { text: string, command: string | null }[] }}
 */
function verdict(webhooks, checkout, { handle, again, test }) {
  const { state, endpoints, deliveries } = webhooks
  const retry = { text: 'After fixing the cause, send the webhooks again (nothing is created twice)', command: again }
  const first = deliveries.find(d => d.state === state)
  switch (state) {
    case 'failed': {
      const failed = deliveries.filter(d => d.state === 'failed').length
      return {
        status: 'error',
        message: `The app did not accept ${failed} of ${deliveries.length} webhooks, so it may not have given ${handle} the plan. First: `
          + `${first === undefined ? '' : deliveryLine(first)}. Every answer is in data.webhooks.deliveries. Common causes: the seed's `
          + 'webhooks[].url is not the app\'s handler, the app and the fake read different webhook secrets, or the app cannot link '
          + 'this customer to a user.',
        fixes: [retry],
      }
    }
    case 'pending':
      return {
        status: 'inconclusive',
        message: `The app has not accepted every webhook yet, and the fake is still retrying (${first === undefined ? '' : deliveryLine(first)}).`,
        fixes: [{ text: 'Look again', command: again }],
      }
    case 'none':
    case 'delivered':
      break
    default:
      throw new CliError('Unexpected webhook state.')
  }
  if (checkout !== null && checkout.httpStatus !== null && checkout.httpStatus >= 400) {
    return {
      status: 'error',
      message: `After the payment the app answered HTTP ${checkout.httpStatus} on ${checkout.landedOn ?? 'its return page'}, so it may not `
        + `have given ${handle} the plan.`,
      fixes: [{ text: 'Check the app log for that page, then check the account in the app', command: test }],
    }
  }
  const noHandler = endpoints === 0
    ? 'The fake has no webhook endpoint, so nothing told the app: if the app learns about plans from webhooks, list its '
      + 'handler in the seed (stripe.webhooks), boot the lab and run this again.'
    : 'None of these events is one the app\'s webhook endpoint listens to (webhooks[].events in the seed).'
  const told = state === 'none' ? noHandler : `The app answered 2xx to all ${deliveries.length} webhooks.`
  return {
    status: 'ok',
    message: `${told} Check on a page only paying users can open that the app gives ${handle} the plan, and keep one account free.`,
    fixes: [{ text: 'Check that the account still signs in', command: test }],
  }
}

/** The account's sign-in email, or `--email` for an account that has none (a username, cookie or token). */
function accountEmail(detail, persona, flags) {
  const stored = persona.signInWith === 'email' ? detail.personas.find(p => p?.id === persona.id)?.loginConfig?.email : null
  const known = typeof stored === 'string' && stored !== '' ? stored : null
  if (known !== null && flags.email !== undefined && flags.email !== known)
    throw usage(`Persona ${persona.handle} signs in with another email: drop --email.`, EXAMPLE)
  return known ?? flags.email ?? null
}

/** The command that repeats this call. */
function againCommand(ctx, flags, mode, handle, projectId) {
  const args = ['persona', 'subscribe', handle, '--project', projectId, '--price', flags.price]
  if (mode.kind === 'checkout') args.push('--checkout-path', mode.path)
  else {
    for (const name of ['customer-metadata', 'subscription-metadata'])
      for (const entry of flags[name] ?? []) args.push(`--${name}`, entry)
    for (const name of ['trial-days', 'email']) if (flags[name] !== undefined) args.push(`--${name}`, String(flags[name]))
  }
  return kovoCommand(args, ctx)
}

/** `kovo persona subscribe <handle|id> --price <price id> [--checkout-path /... | linking fields]`. */
export function cmdPersonaSubscribe(ctx, flags, positionals) {
  return agentCommand(ctx, flags, 'persona subscribe', async agentEmit => {
    const emit = agentEmit ?? textEmit(ctx)
    const ref = personaRef(positionals, 'subscribe')
    const { price } = flags
    if (!price || !/^[\w-]+$/.test(price)) throw usage('--price must be the Stripe price id the app sells the plan as.', EXAMPLE)
    const mode = subscribeMode(flags)
    const project = await personaProject(ctx, flags)
    const home = resolveHome(ctx, flags.dir)
    const lab = await personaLab(ctx, home, project)
    if (lab === null) throw usage("Run this in the repo of the lab Kovo booted for this project: Kovo subscribes accounts only in that lab's fake Stripe.",
      'kovo lab boot --json')
    const { projectId } = project
    const allowed = await fakeStripeOnly(lab.repo)
    if (allowed.kind === 'refused') return emit('error', allowed.reason, { projectId }, allowed.fixes)

    const conn = connect(ctx, flags)
    const detail = await rpcCall(ctx, conn, 'projectData', { projectId })
    const persona = pickPersona(detail, project, ref)
    const email = accountEmail(detail, persona, flags)
    const stripe = await fakeStripe(labEngine(ctx, home), lab)
    // Before anything is created: this lab's fake reports webhook answers, and it sells this price.
    if ((await stripe.call('GET', DELIVERIES, { customer: 'cus_none' })).status !== 200)
      throw new CliError("The lab still runs an older Kovo fake Stripe that does not report the app's webhook answers: boot the lab again.",
        { hint: 'kovo lab boot --json' })
    if ((await stripe.call('GET', `/v1/prices/${enc(price)}`)).status !== 200) {
      const { data } = await stripe.ok('GET', '/v1/prices', { limit: '100' })
      throw usage(`The lab's fake Stripe has no price ${price}. Its prices: ${data.map(p => p.id).join(', ') || 'none (seed stripe.prices)'}.`, EXAMPLE)
    }

    /** @type {Subscribed} */
    let done
    switch (mode.kind) {
      case 'api':
        if (email === null) throw usage(`Persona ${persona.handle} has no sign-in email: pass --email <the account's email in the app>.`, EXAMPLE)
        done = await subscribeByApi(stripe, { mode, email, price, recorded: persona.entitlement })
        break
      case 'checkout':
        done = await subscribeByCheckout(stripe, {
          path: mode.path, email, price, handle: persona.handle, recorded: persona.entitlement,
          apiMode: kovoCommand(['persona', 'subscribe', persona.handle, '--project', projectId, '--price', price,
            ...(email === null ? ['--email', '<email>'] : []), '--customer-metadata', '<field>=<value>'], ctx),
          pay: path => rpcCall(ctx, conn, 'payPersonaCheckout', { projectId, personaId: persona.id, path }, { timeoutMs: CHECKOUT_RPC_TIMEOUT_MS }),
        })
        break
      default:
        throw new CliError('Unexpected subscribe mode.')
    }
    if (!done.created) await stripe.ok('POST', `${DELIVERIES}/resend`, { customer: done.customer, which: 'failed' })
    const webhooks = await settledWebhooks(ctx, stripe, done.customer)
    /** @type {PersonaEntitlement} */
    const entitlement = {
      price: priceOf(done.subscription), status: String(done.subscription.status), customer: done.customer,
      subscription: done.subscription.id, webhooks: webhooks.state,
    }
    await rpcCall(ctx, conn, 'recordPersonaEntitlement', { requestId: randomUUID(), projectId, personaId: persona.id, entitlement })

    const data = {
      projectId, mode: mode.kind, created: done.created, persona: { ...persona, entitlement }, checkout: done.checkout, webhooks,
    }
    const again = againCommand(ctx, flags, mode, persona.handle, projectId)
    if (entitlement.price !== price) {
      return emit('error', `The app's checkout at ${mode.kind === 'checkout' ? mode.path : ''} sold ${entitlement.price}, not ${price}: ${persona.handle} `
        + 'now has that plan. Pick the checkout path of the plan you want, or pass that price.', data, [])
    }
    if (!LIVE_STATUSES.includes(entitlement.status)) {
      return emit('error', `The subscription ${entitlement.subscription} is ${entitlement.status}, so ${persona.handle} has no paid plan yet.`,
        data, [])
    }
    const result = verdict(webhooks, done.checkout, {
      handle: persona.handle, again, test: kovoCommand(['persona', 'test', persona.handle, '--project', projectId], ctx),
    })
    const head = `${persona.handle} ${done.created ? 'is now' : 'was already'} subscribed to ${price} (${entitlement.status}) in the lab's fake Stripe.`
    return emit(result.status, `${head} ${result.message}`, data, result.fixes)
  })
}

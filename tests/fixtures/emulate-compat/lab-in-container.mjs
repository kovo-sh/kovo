// Runs inside a container of the pinned probe image: Kovo's layer over the real Emulate on loopback, a webhook receiver,
// and Stripe's own library.
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { writeFileSync } from 'node:fs'
import http from 'node:http'
import { createRequire } from 'node:module'

const require = createRequire('/opt/probe/')
const Stripe = require('stripe')

export const KEY = 'sk_test_kovo_inline_seeded'
const SECRET = 'whsec_kovo_inline_lab'
const RECEIVER_PORT = 18_080
const STRIPE_PORT = 14_009
export const ORIGIN = `http://127.0.0.1:${STRIPE_PORT}`

export const stripeSeed = () => ({
  port: STRIPE_PORT,
  baseUrl: ORIGIN,
  strict_scopes: true,
  api_keys: [KEY],
  customers: [{ email: 'seeded@example.com', name: 'Seeded' }],
  products: [{ name: 'Pro Plan' }],
  prices: [{ id: 'price_pro', product_name: 'Pro Plan', currency: 'usd', unit_amount: 2000 }],
  webhooks: [{ url: `http://127.0.0.1:${RECEIVER_PORT}/stripe`, secret: SECRET }],
})

/** Stripe's library with `key`, pointed at the stand-in, without its own retries. */
export const stripeClient = (key = KEY) =>
  new Stripe(key, {
    host: '127.0.0.1',
    port: STRIPE_PORT,
    protocol: 'http',
    maxNetworkRetries: 0,
    telemetry: false,
  })

/** What Stripe's library throws, as data; the answer itself when it does not. @param {Promise<unknown>} call */
export const refusal = call =>
  call.then(
    value => ({ kind: 'accepted', value }),
    error => ({
      kind: 'refused',
      type: error.type,
      status: error.statusCode,
      param: error.param ?? null,
      message: error.message,
    }),
  )

/** A receiver that keeps only events whose signature Stripe's library accepts. */
export async function receiver() {
  const events = []
  const server = http.createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const signature = req.headers['stripe-signature']
    events.push(Stripe.webhooks.constructEvent(Buffer.concat(chunks), signature, SECRET))
    res.writeHead(200).end('{}')
  })
  await once(server.listen(RECEIVER_PORT, '127.0.0.1'), 'listening')
  /** The first event of `type` that `wanted` accepts. */
  const got = async (type, wanted = () => true) => {
    for (;;) {
      const found = events.find(e => e.type === type && wanted(e.data.object))
      if (found !== undefined) return found
      await new Promise(r => setTimeout(r, 20))
    }
  }
  return { events, got }
}

/** Start the layer for `seed` and wait until every service listens. `stop` ends it as `docker stop` does. */
export async function startLab(seed, env = {}) {
  const seedPath = '/tmp/seed.json'
  writeFileSync(seedPath, JSON.stringify(seed))
  const services = Object.keys(seed).filter(name => name !== 'tokens')
  const child = spawn(
    process.execPath,
    [
      ...['/opt/kovo-compat/layer.mjs', 'start', '--host', '127.0.0.1'],
      ...['--seed', seedPath, '--service', services.join(',')],
    ],
    { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, ...env } },
  )
  let log = ''
  child.stderr.on('data', text => (log += text))
  const exited = once(child, 'close')
  while (!services.every(name => log.includes(`kovo-compat service=${name} listening=`))) {
    if (child.exitCode !== null) throw new Error(`the layer exited: ${log}`)
    await new Promise(r => setTimeout(r, 25))
  }
  const end = async signal => {
    child.kill(signal)
    await exited
  }
  return { log: () => log, stop: () => end('SIGTERM'), kill: () => end('SIGKILL') }
}

/** Print the result as the last line and leave. @param {unknown} value */
export function finish(value) {
  process.stdout.write(`\n${JSON.stringify(value)}\n`, () => process.exit(0))
}

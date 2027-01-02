// What an app stores at each stand-in, seen through the vendors' own libraries before and after a stop of the lab. Each
// phase runs in a container of its own, so all they share is the volume: `fill` stores and stops as named by its second
// argument, `read` looks at what is there, `reseed` starts with another Stripe seed.
import { createRequire } from 'node:module'
import net from 'node:net'
import {
  ORIGIN,
  finish,
  script,
  receiver,
  refusal,
  startLab,
  stripeClient,
  stripeSeed,
} from './lab-in-container.mjs'

const require = createRequire('/opt/probe/')
const {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  ListObjectsV2Command,
} = require('@aws-sdk/client-s3')
const load = name => import(require.resolve(name))
const [, , phase, given] = process.argv

const PORT = { github: 14_001, slack: 14_003, aws: 14_007, resend: 14_008, clerk: 14_011 }
const at = service => `http://127.0.0.1:${PORT[service]}`
const base = service => ({ port: PORT[service], baseUrl: at(service) })
const TOKEN = {
  github: 'ghp_kovokeepseeded',
  clerk: 'sk_test_kovo_keep_clerk',
  slack: 'xoxb-kovokeepseeded',
}
const ENV = {
  KOVO_S3_ACCESS_KEY_ID: 'KOVOFAKEKEEP',
  KOVO_S3_SECRET_ACCESS_KEY: 'kovofakekeep',
  KOVO_RESEND_API_KEY: 're_kovokeep',
}
const seed = () => ({
  tokens: {
    [TOKEN.github]: { login: 'ada', scopes: ['repo', 'user'] },
    [TOKEN.clerk]: { login: 'ada', scopes: [] },
  },
  stripe: stripeSeed(),
  github: {
    ...base('github'),
    strict_scopes: true,
    users: [{ login: 'ada', name: 'Ada', email: 'ada@app-a.test' }],
    repos: [{ owner: 'ada', name: 'app-a', auto_init: true }],
  },
  slack: {
    ...base('slack'),
    strict_scopes: true,
    team: { name: 'App A', domain: 'app-a' },
    users: [{ name: 'ada', real_name: 'Ada', email: 'ada@app-a.test' }],
    channels: [{ name: 'general' }],
    tokens: [
      {
        token: TOKEN.slack,
        user: 'ada',
        scopes: ['chat:write', 'channels:read', 'channels:history'],
      },
    ],
  },
  clerk: { ...base('clerk'), users: [{ first_name: 'Ada', email_addresses: ['ada@app-a.test'] }] },
  aws: { ...base('aws'), region: 'us-east-1', s3: { buckets: [{ name: 'app-a-files' }] } },
  resend: { ...base('resend'), domains: [{ name: 'app-a.test' }] },
})

/** The lab's mail catcher, which is not part of the stand-ins: it counts the messages it takes. */
async function mailCatcher() {
  let taken = 0
  const sockets = new Set()
  const server = net.createServer(socket => {
    sockets.add(socket.once('close', () => sockets.delete(socket)))
    let inData = false
    let rest = ''
    socket.write('220 mock-smtp\r\n')
    socket.on('data', chunk => {
      const lines = (rest + chunk).split('\r\n')
      rest = lines.pop()
      for (const line of lines) {
        if (inData && line !== '.') continue
        if (inData) taken++
        inData = line === 'DATA'
        socket.write(inData ? '354 go on\r\n' : '250 ok\r\n')
      }
    })
  })
  // `net` has no such method of its own.
  server.closeAllConnections = () => sockets.forEach(socket => socket.destroy())
  script.after(() => {
    server.close()
    server.closeAllConnections()
  })
  await new Promise(resolve => server.listen(2525, '0.0.0.0', resolve))
  return () => taken
}

const s3Client = (secretAccessKey = ENV.KOVO_S3_SECRET_ACCESS_KEY) =>
  new S3Client({
    endpoint: at('aws'),
    region: 'us-east-1',
    forcePathStyle: true,
    credentials: { accessKeyId: ENV.KOVO_S3_ACCESS_KEY_ID, secretAccessKey },
    maxAttempts: 1,
  })
const { Octokit } = await load('@octokit/rest')
const { WebClient } = await load('@slack/web-api')
const { createClerkClient } = await load('@clerk/backend')
process.env.RESEND_BASE_URL = at('resend')
const { Resend } = await load('resend')
const githubClient = (auth = TOKEN.github) =>
  new Octokit({ auth, baseUrl: at('github'), request: { retries: 0 } })
const slackClient = (token = TOKEN.slack) =>
  new WebClient(token, { slackApiUrl: `${at('slack')}/api/`, retryConfig: { retries: 0 } })
const clerkClient = (secretKey = TOKEN.clerk) =>
  createClerkClient({ secretKey, apiUrl: at('clerk') })
const mail = {
  from: 'shop@app-a.test',
  to: 'buyer@example.com',
  subject: 'Receipt',
  text: 'Thanks',
}
const sendMail = () =>
  new Resend(ENV.KOVO_RESEND_API_KEY).emails.send(mail, { idempotencyKey: 'receipt-1' })
const repo = { owner: 'ada', repo: 'app-a' }

const hooks = await receiver()
const mails = await mailCatcher()
const stripe = stripeClient()
const s3 = s3Client()
const channelId = async () =>
  (await slackClient().conversations.list()).channels.find(c => c.name === 'general').id

async function fill() {
  const customer = await stripe.customers.create({
    email: 'buyer@example.com',
    metadata: { userId: '7' },
  })
  const session = await stripe.checkout.sessions.create({
    mode: 'subscription',
    customer: customer.id,
    line_items: [
      {
        price_data: {
          currency: 'usd',
          unit_amount: 1200,
          recurring: { interval: 'month' },
          product_data: { name: 'Team plan' },
        },
        quantity: 1,
      },
    ],
    success_url: 'http://app-a.test/ok',
    cancel_url: 'http://app-a.test/no',
  })
  await fetch(`${ORIGIN}/checkout/${session.id}/complete`, {
    method: 'POST',
    body: new URLSearchParams({
      email: 'buyer@example.com',
      method: 'card',
      card: '4242424242424242',
    }),
    redirect: 'manual',
  })
  await hooks.got('checkout.session.completed', s => s.id === session.id)
  const { subscription } = await stripe.checkout.sessions.retrieve(session.id)
  await s3.send(
    new PutObjectCommand({
      Bucket: 'app-a-files',
      Key: 'a/photo.bin',
      Body: Buffer.alloc(300_000, 7),
    }),
  )
  const { data: issue } = await githubClient().issues.create({ ...repo, title: 'Kept issue' })
  const { ts } = await slackClient().chat.postMessage({
    channel: await channelId(),
    text: 'kept message',
  })
  const user = await clerkClient().users.createUser({
    emailAddress: ['new@app-a.test'],
    firstName: 'New',
  })
  const { data: sent } = await sendMail()
  return {
    customer: customer.id,
    session: session.id,
    subscription,
    issue: issue.number,
    ts,
    user: user.id,
    mail: sent.id,
    mails: mails(),
  }
}

async function read(ids) {
  const object = await s3.send(new GetObjectCommand({ Bucket: 'app-a-files', Key: 'a/photo.bin' }))
  const bytes = await object.Body.transformToByteArray()
  const history = await slackClient().conversations.history({ channel: await channelId() })
  // An event after the restart: the endpoint, its secret and the ledger all have to be there for it.
  await stripe.subscriptions.update(ids.subscription, { cancel_at_period_end: true })
  const hook = await hooks.got(
    'customer.subscription.updated',
    s => s.id === ids.subscription && s.cancel_at_period_end,
  )
  const again = await stripe.customers.create({ email: 'second@example.com' })
  const next = await slackClient().chat.postMessage({ channel: await channelId(), text: 'after' })
  return {
    customer: (await stripe.customers.retrieve(ids.customer)).metadata.userId,
    session: (await stripe.checkout.sessions.retrieve(ids.session)).payment_status,
    subscription: (await stripe.subscriptions.retrieve(ids.subscription)).status,
    hook: hook.data.object.cancel_at_period_end,
    newCustomer: again.id,
    object: [bytes.length, bytes.every(b => b === 7)],
    issue: (await githubClient().issues.get({ ...repo, issue_number: ids.issue })).data.title,
    messages: history.messages.map(m => [m.ts, m.text]),
    nextTs: next.ts,
    user: (await clerkClient().users.getUser(ids.user)).firstName,
    mail: (await sendMail()).data.id,
    mails: mails(),
  }
}

const statusOf = call =>
  call.then(
    () => 'accepted',
    e => e.status ?? e.statusCode ?? e.$metadata?.httpStatusCode ?? e.data?.error ?? String(e),
  )
/** One made-up credential for every service. */
const forged = async () => ({
  stripe: (await refusal(stripeClient('sk_test_forged').customers.list())).status,
  github: await statusOf(githubClient('ghp_forged').users.getAuthenticated()),
  slack: await statusOf(slackClient('xoxb-forged').auth.test()),
  clerk: await statusOf(clerkClient('sk_test_forged').users.getUserList()),
  aws: await statusOf(s3Client('forged').send(new ListObjectsV2Command({ Bucket: 'app-a-files' }))),
  resend: (await new Resend('re_forged').emails.send(mail)).error?.statusCode ?? 'accepted',
})

const now = seed()
if (phase === 'reseed') now.stripe.customers.push({ email: 'third@example.com', name: 'Third' })
const lab = await startLab(now, ENV)
const out = {
  rows: lab
    .log()
    .split('\n')
    .filter(line => line.includes(' data=')),
  forged: await forged(),
}
switch (phase) {
  case 'fill':
    out.ids = await fill()
    // `kill`: the power went. Everything answered so far has to be on the disk already.
    await lab[given]()
    break
  case 'read':
    out.seen = await read(JSON.parse(given))
    await lab.stop()
    break
  case 'reseed':
    out.customers = (await stripe.customers.list()).data.map(c => c.email).sort()
    out.object = (await s3.send(new ListObjectsV2Command({ Bucket: 'app-a-files' }))).KeyCount
    await lab.stop()
    break
  default:
    throw new Error(`no phase ${phase}`)
}
finish({ ...out, log: lab.log() })

/**
 * What a real app's lab run needed from Kovo's fakes and its egress gate (hermetic: loopback servers, temp dirs, no Docker
 * or outside network):
 *   - `kovo lab mail` lists the email the app sent, with its links, from the lab's own `kovo-ext` records;
 *   - a client that ignores NO_PROXY (BusyBox `wget`) reaches loopback, and no loopback or same-lab address is ever a
 *     blocked host to allow;
 *   - a Stripe webhook endpoint without a secret boots, and its deliveries are signed;
 *   - the boot data lists every credential check, the mail catcher and the sign-in provider;
 *   - token accounts whose check page wraps the user's record are told apart by their user ids;
 * What a failed checkout says is in `persona-subscribe.test.mjs`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { createProjectPersona, listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { readLabMail } from '../src/server/runtime/lab/lab-mail.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { PROJECT_ID, startIdpLab } from './helpers/lab-idp-lab.ts'
import { withEnv } from './helpers/with-env.ts'

const CLI = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = rel => import(pathToFileURL(join(CLI, rel)).href)
const { runCli } = await load('src/cli.mjs')
const wire = await load('src/wire.mjs')
const { labProjectName } = await load('src/lab-boot.mjs')
const { egressOverride } = await load('src/lab-egress.mjs')
const { insideLab, startGate } = await load('assets/lab-egress/gate.mjs')
const { signInReports } = await load('src/lab-idp.mjs')
const { LAB_MAIL_REPORT } = await load('src/lab-ext.mjs')
const { labData } = await load('src/setup-jobs.mjs')
const { personaCoverage, personaViews } = await load('src/persona-scan.mjs')
const { seedEndpoints, createWebhooks } = await load('assets/emulate-compat/stripe/webhooks.mjs')

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fakes-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** One mail over a real SMTP conversation, as an app's mailer sends it. */
async function sendMail(port, to, content) {
  const socket = net.connect(port, '127.0.0.1')
  const replies = socket[Symbol.asyncIterator]()
  const expect = async code => {
    const { value } = await replies.next()
    assert.ok(String(value).startsWith(code), `expected ${code}, got ${value}`)
  }
  await expect('220')
  for (const [line, code] of [
    ['EHLO app-a', '250'],
    ['MAIL FROM:<app@app-a.test>', '250'],
    [`RCPT TO:<${to}>`, '250'],
    ['DATA', '354'],
    [`${content}\r\n.`, '250'],
    ['QUIT', '221'],
  ]) {
    socket.write(`${line}\r\n`)
    await expect(code)
  }
  socket.destroy()
}

const RESET_LINK = 'http://app-a-web:3000/reset?token=abc123&u=1'
const RESET_MAIL = [
  'Subject: Reset your password',
  'Content-Type: multipart/alternative; boundary="b1"',
  '',
  '--b1',
  'Content-Type: text/plain; charset=utf-8',
  '',
  `Your code is 4711. Open ${RESET_LINK}`,
  '--b1',
  'Content-Type: text/html; charset=utf-8',
  '',
  `<a href="${RESET_LINK.replace('&', '&amp;')}">Reset</a>`,
  '--b1--',
].join('\r\n')

/** A booted lab whose Kovo server reads mail with the real `readLabMail`, and `mail(...args)` running the CLI. */
async function mailLab(t) {
  const signIn = {
    oidc: { redirectUris: ['/callback'] },
    accounts: [{ email: 'ada@app-a.test', password: 'lab-ada-1' }],
  }
  const lab = await startIdpLab(t, signIn, ['http://web:3000'])
  const root = tempDir(t)
  const [repo, home] = [join(root, 'repo'), join(root, 'home')]
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.json'), '{}')
  const record = { projectId: PROJECT_ID, origin: 'http://web:3000', restore: null, hostPorts: [] }
  const bootLab = () =>
    writeFileSync(join(home, 'labs', `${labProjectName(repo)}.json`), JSON.stringify(record))
  const { port } = await listenDisposable(t, async (req, res) => {
    const url = new URL(req.url, 'http://x')
    assert.equal(url.pathname.split('/').at(-1), wire.serverFnId('readLabMail'))
    const { data } = wire.decodePayload(JSON.parse(url.searchParams.get('payload')))
    const result = await readLabMail({ ...data, dataDir: lab.dataDir })
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result }).t))
  })
  const run = async args => {
    let stdout = ''
    const env = {
      KOVO_HOME: home,
      KOVO_URL: `http://127.0.0.1:${port}`,
      KOVO_TOKEN: 'c'.repeat(64),
      KOVO_DISABLE_UPDATE_CHECK: '1',
    }
    const io = { stdout: s => (stdout += s), stderr: s => (stdout += s) }
    const code = await runCli(['lab', 'mail', ...args], {
      env,
      homedir: home,
      cwd: repo,
      platform: 'linux',
      ...io,
    })
    return { code, stdout }
  }
  const mail = async (...args) => {
    const { code, stdout } = await run([...args, '--json'])
    return { code, ...JSON.parse(stdout) }
  }
  return { lab, bootLab, run, mail, smtp: lab.ports[2] }
}

/** The service saves the records right after it answers: wait until `count` messages are on disk. */
async function saved(lab, count) {
  for (;;) {
    const read = await readLabMail({
      dataDir: lab.dataDir,
      projectId: PROJECT_ID,
      to: null,
      latest: false,
    })
    if (read.messages.length === count) return
    await new Promise(r => setTimeout(r, 5))
  }
}

test('kovo lab mail lists the captured mail with its links, and --latest prints one message as text', async t => {
  const { lab, bootLab, run, mail, smtp } = await mailLab(t)
  const early = await mail()
  assert.deepEqual([early.code, early.status], [1, 'error'], 'no booted lab, no mail')
  assert.match(early.remediation[0].command, /^kovo lab boot --repo \S+ --json$/)
  bootLab()
  const empty = await mail()
  assert.equal(empty.status, 'ok')
  assert.match(empty.data.message, /sent no message yet\. .*mock-smtp, port 2525/)

  await sendMail(smtp, 'ada@app-a.test', RESET_MAIL)
  await sendMail(smtp, 'bob@app-a.test', 'Subject: Welcome\r\n\r\nHello Bob, no link here.')
  await saved(lab, 2)

  const all = await mail()
  assert.equal(all.status, 'ok', JSON.stringify(all))
  assert.equal(all.command, 'lab mail')
  assert.deepEqual(
    all.data.messages.map(m => [m.from, m.to, m.subject, m.links]),
    [
      ['app@app-a.test', ['bob@app-a.test'], 'Welcome', []],
      ['app@app-a.test', ['ada@app-a.test'], 'Reset your password', [RESET_LINK]],
    ],
    'newest first; the plain and the HTML link are one',
  )
  assert.ok(Date.parse(all.data.messages[0].receivedAt) > 0)

  const ada = await mail('--to', 'ADA@app-a.test', '--latest')
  assert.deepEqual(
    ada.data.messages.map(m => m.subject),
    ['Reset your password'],
  )
  assert.equal(ada.data.textType, 'text/plain')
  assert.match(
    ada.data.text,
    /Your code is 4711\. Open http:\/\/app-a-web:3000\/reset\?token=abc123/,
  )
  assert.deepEqual((await mail('--to', 'nobody@app-a.test')).data.messages, [])

  const text = await run(['--latest'])
  assert.equal(text.code, 0)
  assert.match(text.stdout, /Hello Bob, no link here\./)
})

/** What BusyBox `wget` does: it sends every plain HTTP request to a non-empty `http_proxy` and knows no `no_proxy`. */
function busyboxGet(env, url) {
  const target = new URL(url)
  const proxy = env.http_proxy ? new URL(env.http_proxy) : null
  const to = proxy ?? target
  return new Promise((done, fail) => {
    const options = {
      host: to.hostname,
      port: to.port,
      path: proxy === null ? target.pathname : url,
      headers: { host: target.host },
    }
    http.get(options, res => done(res.resume().statusCode)).on('error', fail)
  })
}

test('a client that ignores no_proxy reaches loopback: lab services get no proxy variables', async t => {
  const model = {
    services: {
      web: { networks: { default: null } },
      own: { networks: { default: null }, environment: { HTTP_PROXY: 'http://squid:3128' } },
    },
    networks: { default: {} },
  }
  const nets = {
    default: {
      subnet: '10.9.8.0/24',
      ipRange: '10.9.8.0/25',
      gateway: '10.9.8.1',
      gate: '10.9.8.254',
    },
  }
  const override = egressOverride('{"services":{}}', model, [], nets, { kind: 'off' })
  const { services } = JSON.parse(override.replace(/!override (\[[^\]]*\])/g, '$1'))
  const { port } = await listenDisposable(t, (_req, res) => res.end('healthy'))
  assert.equal(await busyboxGet(services.web.environment, `http://127.0.0.1:${port}/health`), 200)
  for (const name of ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY'])
    assert.equal(
      services.web.environment[name],
      null,
      `${name} is removed, with one from the engine client's config`,
    )
  assert.deepEqual(services.web.dns, ['10.9.8.254'], 'outside names still go through the gate')
  assert.equal('HTTP_PROXY' in services.own.environment, false, "the lab file's own proxy stays")
})

test('the gate never reports a loopback or same-lab address as a blocked host', async t => {
  const lines = []
  const gate = await startGate(
    {
      phase: 'runtime',
      port: 0,
      allow: ['web'],
      resolve: [],
      dns: [{ address: '127.0.0.1', port: 0 }],
      tls: null,
      http: null,
      relays: [],
      fakes: [],
      beyond: { kind: 'refuse' },
    },
    line => lines.push(JSON.parse(line)),
  )
  t.after(() => gate.close())
  const env = { http_proxy: `http://127.0.0.1:${gate.proxy.address().port}` }
  for (const host of ['127.0.0.1', '127.9.9.9', 'localhost', 'app.localhost', '0.0.0.0', '[::1]'])
    assert.equal(await busyboxGet(env, `http://${host}:2021/health`), 403, host)
  assert.equal(await busyboxGet(env, 'http://10.1.2.3:2021/'), 403)
  assert.equal(await busyboxGet(env, 'http://api.vendor.example/'), 403)
  assert.deepEqual(
    lines.filter(l => l.kovoEgress === 'blocked').map(l => l.host),
    ['10.1.2.3', 'api.vendor.example'],
  )
  // On a lab network whose gate is 10.1.2.254, that address is a lab service's.
  const lab = { dns: [{ address: '10.1.2.254', port: 53 }] }
  assert.equal(insideLab(lab, '10.1.2.3'), true)
  assert.equal(insideLab(lab, '10.1.3.3'), false)
})

test('a Stripe webhook endpoint without a secret gets a made-up one, and its deliveries are signed', async t => {
  const got = []
  const { port } = await listenDisposable(t, (req, res) => {
    got.push(req.headers['stripe-signature'])
    res.end('{}')
  })
  const url = `http://127.0.0.1:${port}/hook`
  const seeded = seedEndpoints([{ url }, { url: `${url}2` }], {})
  for (const { secret } of seeded) assert.match(secret, /^whsec_[0-9a-f]{48}$/)
  assert.notEqual(seeded[0].secret, seeded[1].secret)
  const webhooks = createWebhooks({
    seeded,
    now: () => 1_700_000_000,
    log: () => {},
    outward: text => text,
    delivery: { retryDelaysMs: [], timeoutMs: 5_000 },
  })
  webhooks.publish('customer.created', { id: 'cus_1', object: 'customer' }, null, 'cus_1')
  await webhooks.idle()
  assert.equal(got.length, 2)
  for (const signature of got) assert.match(signature, /^t=1700000000,v1=[0-9a-f]{64}$/)
  assert.throws(
    () => seedEndpoints([{ url, secret: 'whsec_a', secret_env: 'B' }], { B: 'whsec_b' }),
    /takes one of secret or secret_env/,
  )
})

test('the boot data lists each credential check, the mail catcher and the sign-in provider', () => {
  const vendors = [LAB_MAIL_REPORT, ...signInReports({ kind: 'off' })]
  assert.deepEqual(
    vendors.map(v => [v.vendor, v.use]),
    [
      ['mail', 'fake'],
      ['oidc', 'fake'],
    ],
  )
  assert.match(vendors[0].note, /mock-smtp:2525.*kovo lab mail --json/)
  assert.match(vendors[1].note, /http:\/\/mock-idp:8080, off until `signIn`/)
  const credentialChecks = [
    {
      service: 'stripe',
      tried: 'a made-up key: GET /v1/customers on port 4009',
      result: 'refused',
    },
  ]
  const shared = { services: [], blockedHosts: [], baseImageRegistries: [], credentialChecks }
  const ready = { kind: 'ready', ...shared, externalServices: [], warnings: [], vendors }
  assert.deepEqual(labData(ready).credentialChecks, credentialChecks)
  assert.deepEqual(labData(ready).vendors, vendors)
  const failed = { kind: 'failed', ...shared, stage: 'health', fixBy: 'compose_file', hint: '' }
  assert.deepEqual(labData(failed).credentialChecks, credentialChecks)
})

test('token accounts are confirmed by distinct user ids, also when the API wraps the user record', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const storage = new Store(tempDir(t))
  t.after(() => storage.close())
  const origin = 'http://127.0.0.1:4496'
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Tokens',
    seeds: [origin],
    environment: 'local-lab',
  })
  const users = { 'token-ada-1': 1, 'token-ada-2': 1, 'token-bob-1': 2 }
  const broker = new RequestBroker({
    transport: async (url, _addr, _signal, opts) => {
      const sent = JSON.stringify(opts?.headers ?? {})
      const id = Object.entries(users).find(([token]) => sent.includes(token))?.[1]
      const user = { id, name: `user ${id}` }
      const wrapped =
        new URL(url).pathname === '/api/profile' ? { res: user } : { ok: 1, team: { id: 7 } }
      return {
        status: id === undefined ? 401 : 200,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(id === undefined ? { error: 'unauthorized' } : wrapped),
      }
    },
  })
  const coverageAt = async (path, tokens) => {
    for (const [handle, secret] of Object.entries(tokens)) {
      const { id: personaId } = createProjectPersona(storage, {
        requestId: randomUUID(),
        projectId,
        handle,
        roleLabel: 'Member',
        tenantRef: `org-${handle}`,
        originAllowlist: [origin],
        authKind: 'header',
        headerName: 'secretkey',
        secret,
        canaryMarkers: [],
      })
      const { outcome } = await testPersonaAuth(storage, broker, { projectId, personaId, path })
      assert.equal(outcome, 'ok')
    }
    const personas = listProjectPersonas(storage, projectId).filter(p => p.handle in tokens)
    return personaCoverage(personaViews({ personas })).accounts
  }

  const distinct = await coverageAt('/api/profile', { ada: 'token-ada-1', bob: 'token-bob-1' })
  assert.deepEqual([distinct.unconfirmed, distinct.duplicates], [[], []])
  const repeated = await coverageAt('/api/profile', { ada2: 'token-ada-1', ada3: 'token-ada-2' })
  assert.deepEqual(repeated.duplicates.flat().sort(), ['ada2', 'ada3'])
  // An inner object beside other members (the users' shared team) is nobody's identity.
  const team = await coverageAt('/api/home', { cy: 'token-ada-1', dee: 'token-bob-1' })
  assert.deepEqual([team.unconfirmed.sort(), team.duplicates], [['cy', 'dee'], []])
})

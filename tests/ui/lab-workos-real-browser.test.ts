/**
 * The lab's WorkOS sign-in service on a real engine (`packages/cli/src/lab-workos.mjs`), without the Kovo server: a small Next.js app
 * with the unchanged `@workos-inc/authkit-nextjs` (`tests/fixtures/lab-workos-app/`) on the sealed lab network, behind the real egress
 * gate. It has the address and the key of the lab file and knows nothing else of the lab. In a real browser, whose sign-in page
 * Kovo's own code answers:
 *
 * - three accounts of two organizations sign in, and each sees its own organization;
 * - the page for admins is refused to a member;
 * - the boot's own check passes and leaves nothing behind;
 * - after a stop and a start the session is still there, and is renewed;
 * - after the sign-out the page asks again;
 * - on the app's own form an account signs in with its password, and with a code by mail, by Kovo's own sign-in from the page to the
 *   mail; and `@workos-inc/node` makes of each refusal the class of its own that it has for it.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine or no browser. It builds a small image from
 * the public npm registry, by a lockfile and without install scripts.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { chromium } from 'playwright'
import type { LabVendorRoutes } from '../../src/domain.ts'
import { answerLabIdp } from '../../src/server/boundary/auth/lab-idp-sign-in.ts'
import { LAB_IDP_SIGN_IN_PATH } from '../../src/server/core/auth/lab-idp-challenge.ts'
import type { LabMail, LabMailbox } from '../../src/server/core/ports/lab-mail.ts'
import {
  listenDisposableStream,
  spawnDisposable,
} from '../../src/server/runtime/disposable-handles.ts'
import { MockSmtpInbox } from '../../src/server/runtime/lab/ext-mock-smtp.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../../src/server/runtime/lab/physical-sensor-envelope.ts'
import { fromTest } from '../helpers/disposable.ts'
import { ACCOUNT, signInResultAt } from '../helpers/form-login-driver.ts'
import { idleSandbox } from '../helpers/idle-sandbox.ts'

const ROOT = resolve(import.meta.dirname, '..', '..')
const cli = (file: string) =>
  import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', file)).href) as Promise<any>
const services = await cli('lab-sign-in-services.mjs')
const { probeSignInService } = await cli('lab-sign-in-checks.mjs')
const egress = await cli('lab-egress.mjs')
const { planTransparentMode } = await cli('lab-ca.mjs')
const { LAB_UP_ARGS, labDown } = await cli('lab-boot.mjs')

const REQUIRE_DOCKER = process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1'
/** How long a page may take on a busy machine; nothing is measured by it. */
const PAGE_MS = 60_000

const account = (email: string, tenant: string, privilege: string) => ({
  ...{ email, password: `lab ${email}`, persona: { tenant, privilege } },
})
const ADA = account('ada@app-a.test', 'org-a', 'admin')
const BOB = account('bob@app-a.test', 'org-a', 'member')
const CY = account('cy@app-b.test', 'org-b', 'owner')
/** Whom the driver of Kovo's sign-in on a form knows. */
const ALICE = { ...account(ACCOUNT.email, 'org-b', 'member'), password: ACCOUNT.password }
/** Whose address nobody confirmed. */
const DAN = { ...account('dan@app-b.test', 'org-b', 'member'), emailVerified: false }
const BLOCK = {
  redirectUris: ['/callback'],
  roles: [{ slug: 'admin', permissions: ['members:manage'] }, { slug: 'member' }],
  organizations: [
    { id: 'org_alpha', name: 'org-a' },
    { id: 'org_beta', name: 'org-b' },
  ],
  accounts: [ADA, BOB, CY, ALICE, DAN],
  signInPage: 'app',
}

/** In place of `kovo-ext`, whose image is the Kovo server's: a mail catcher that prints every message as it came. */
const KOVO_EXT = `
process.getBuiltinModule('node:net').createServer(socket => {
  let text = ''
  let data = false
  socket.on('error', () => {})
  socket.write('220 mail\\r\\n')
  socket.on('data', chunk => {
    text += chunk
    for (;;) {
      const end = data ? '\\r\\n.\\r\\n' : '\\r\\n'
      const at = text.indexOf(end)
      if (at < 0) return
      const part = text.slice(0, at)
      text = text.slice(at + end.length)
      if (data) console.log(JSON.stringify({ mail: part }))
      data = !data && part === 'DATA'
      socket.write(data ? '354 go on\\r\\n' : part === 'QUIT' ? '221 bye\\r\\n' : '250 ok\\r\\n')
    }
  })
}).listen(2525)
`

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
function run(args: string[], { input }: { input?: Buffer } = {}) {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.end(input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({
      code: Number(error.code) || 1,
      stdout: String(error.stdout),
      stderr: String(error.stderr),
    }),
  )
}

async function startLab(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-workos-'))
  const home = join(repo, 'home')
  const tag = randomBytes(4).toString('hex')
  const project = `kovo-lab-workos-${tag}`
  const alias = `app-a-${tag}-web`
  const app = `http://${alias}:3000`
  const web = {
    build: {
      context: join(ROOT, 'tests', 'fixtures', 'lab-workos-app'),
      args: { NODE_IMAGE: egress.GATE_IMAGE },
    },
    cap_drop: ['ALL'],
    security_opt: ['no-new-privileges:true'],
    networks: { default: { aliases: [alias] } },
    environment: {
      APP_URL: app,
      NEXT_PUBLIC_WORKOS_REDIRECT_URI: `${app}/callback`,
      WORKOS_API_KEY: '${KOVO_WORKOS_API_KEY}',
      WORKOS_CLIENT_ID: '${KOVO_WORKOS_CLIENT_ID}',
      WORKOS_COOKIE_PASSWORD: 'a made-up lab password of the cookie',
    },
  }
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify({ workos: BLOCK }))
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), JSON.stringify({ services: { web } }))
  const files = [join(repo, '.kovo', 'lab.compose.yml'), join(repo, '.kovo', '.env')] as const
  const lab = (args: string[], input?: string) =>
    run(
      ['compose', '-p', project, '-f', files[0], '--env-file', files[1], ...args],
      input === undefined ? {} : { input: Buffer.from(input) },
    )
  const engine = {
    // No such compose project: this test has no Kovo server.
    kovoProject: `kovo-none-${tag}`,
    sandbox: idleSandbox(home),
    docker: run,
    compose: (args: string[], options?: { input?: Buffer }) => run(['compose', ...args], options),
  }
  t.after(async () => {
    const down = await labDown(engine, home, project, 'remove')
    await run(['image', 'rm', '--force', `${project}-web`])
    rmSync(repo, { recursive: true, force: true })
    assert.equal(down.kind, 'down', JSON.stringify(down))
    const left = await run(['volume', 'ls', '-q', '--filter', `name=${project}`])
    assert.equal(left.stdout, '', 'no volume of the lab is left')
  })

  const read = services.readSignInServices(repo)
  assert.equal(read.kind, 'read', read.reason)
  const on = read.services
  services.makeServiceKeys(repo, on)
  const normalized = await lab(['config', '--format', 'json'])
  assert.equal(normalized.code, 0, normalized.stderr)
  const model = JSON.parse(normalized.stdout)
  assert.deepEqual(services.checkServicesLab(on, model), { kind: 'fine' })
  const hosts = services.withServiceRoutes(on, [])
  const transparent = services.withServiceFiles(
    planTransparentMode(home, project, hosts, Date.now()),
    on,
    { appHosts: [alias], appOrigins: [app], signIn: { kind: 'off' } },
  )
  const ext = {
    image: egress.GATE_IMAGE,
    init: true,
    entrypoint: ['node', '-e', egress.composeLiteral(KOVO_EXT)],
  }
  const aliases = services.withSignInServices(
    JSON.stringify({ services: { 'kovo-ext': ext } }),
    model,
    on,
    transparent,
  )
  const slot = `10.215.${randomBytes(1)[0]}`
  const subnet = {
    subnet: `${slot}.0/24`,
    gateway: `${slot}.1`,
    gate: `${slot}.2`,
    ipRange: `${slot}.128/25`,
  }
  const override = egress.egressOverride(aliases, model, [], { default: subnet }, transparent)
  const built = await lab(['build'])
  assert.equal(built.code, 0, built.stderr)
  const up = async () => {
    const started = await lab(['-f', '-', ...LAB_UP_ARGS], override)
    const logs = await lab(['-f', '-', 'logs', '--no-color', '--tail', '60'], override)
    assert.equal(started.code, 0, `${started.stderr}\n${logs.stdout}`)
  }
  await up()
  const idOf = async (service: string) =>
    (await lab(['-f', '-', 'ps', '-q', service], override)).stdout.trim()
  const routes: LabVendorRoutes = {
    kind: 'gate',
    proxy: { host: subnet.gate, port: 3128 },
    caPem: null,
    hosts: hosts.map(({ host, vendor, label }: any) => ({ host, vendor, label })),
  }
  return {
    app,
    up,
    idOf,
    routes,
    stop: () => lab(['-f', '-', 'stop'], override),
    logs: async (...service: string[]) =>
      (await lab(['-f', '-', 'logs', '--no-color', '--no-log-prefix', ...service], override))
        .stdout,
    /** A program in the app's container, and what it prints. */
    inApp: async (program: string) => {
      const ended = await run(
        ['exec', '-i', await idOf('web'), 'node', '--input-type=module', '-'],
        { input: Buffer.from(program) },
      )
      assert.equal(ended.code, 0, ended.stderr)
      return JSON.parse(ended.stdout)
    },
    /** What the service keeps, which nothing else in the lab can read. */
    kept: async () => {
      const show = "console.log(require('fs').readFileSync('/home/node/data/state.json','utf8'))"
      return JSON.parse((await run(['exec', await idOf('kovo-workos'), 'node', '-e', show])).stdout)
    },
    prove: () =>
      probeSignInService({ now: Date.now, sleep: delay }, engine, on[0].entry, {
        project,
        deadline: Date.now() + 30_000,
      }),
  }
}
type Lab = Awaited<ReturnType<typeof startLab>>

/** A port on this computer that leads to one of a host in the lab, over `docker exec`. */
async function portTo(t: TestContext, lab: Lab, name: string, inside: number) {
  const pipe = `const s=process.getBuiltinModule('node:net').connect(${inside},'${name}');process.stdin.pipe(s).pipe(process.stdout)`
  const host = fromTest(t)
  const tunnel = await listenDisposableStream(
    host,
    async socket => {
      socket.on('error', () => {})
      socket.pause()
      const args = ['exec', '-i', await lab.idOf('web'), 'node', '-e', pipe]
      const way = spawnDisposable(host, 'docker', args, { stdio: ['pipe', 'pipe', 'ignore'] })
      const { stdin, stdout } = way.child
      assert.ok(stdin && stdout)
      stdin.on('error', () => {})
      socket.on('close', () => void way.killGroup())
      socket.pipe(stdin)
      stdout.pipe(socket)
    },
    { host: '127.0.0.1' },
  )
  assert.equal(tunnel.kind, 'tcp')
  return (tunnel as { port: number }).port
}

/** Browsers on this computer that reach the lab as Kovo's do: through the gate's proxy. */
async function browserOf(t: TestContext, lab: Lab) {
  const port = await portTo(t, lab, 'kovo-egress', 3128)
  const browser = await chromium.launch({ proxy: { server: `http://127.0.0.1:${port}` } })
  t.after(async () => {
    for (const context of browser.contexts()) await context.unrouteAll({ behavior: 'ignoreErrors' })
    await browser.close()
  })
  /** A new visitor. */
  return async () => {
    const context = await browser.newContext({ ignoreHTTPSErrors: true })
    context.setDefaultTimeout(PAGE_MS)
    // Chromium drops what is under way when a network interface of this computer comes or goes, as when any container starts
    // (`net::ERR_NETWORK_CHANGED`). Playwright's own client does not, so it carries every request, through the same proxy, once.
    await context.route('**/*', async route => {
      const answer = await route.fetch({ maxRedirects: 0 })
      const to = answer.headers()['location']
      // Where a redirect leads, Chromium would ask by itself. As a new page it comes through here too.
      if (to === undefined) return route.fulfill({ response: answer })
      const next = new URL(to, route.request().url()).href
      await route.fulfill({ status: 200, headers: { refresh: `0;url=${next}` }, body: '' })
    })
    const page = await context.newPage()
    const asksToSignIn = async (path = '/') => {
      // Else a sign-in page that is open already would count.
      await page.goto('about:blank')
      await Promise.all([
        page.waitForURL(url => url.pathname === LAB_IDP_SIGN_IN_PATH),
        page.goto(lab.app + path).catch(() => {}), // the redirect takes over
      ])
    }
    return {
      page,
      asksToSignIn,
      text: async (path: string, selector: string) => {
        await page.goto(lab.app + path)
        return page.locator(selector).textContent()
      },
      async signIn(who: { email: string; password: string }) {
        await asksToSignIn()
        const writes = { proof: { hold: () => {} } } as any
        await answerLabIdp({ page, writes }, lab.routes, who, PAGE_MS)
        return page.locator('#who').textContent()
      },
    }
  }
}

/** The lab's catcher, whose messages Kovo's own reader takes apart. */
function mailboxOf(lab: Lab): LabMailbox {
  const all = async (): Promise<LabMail[]> => {
    const budget = 1024 * 1024
    const sensors = new LabPhysicalSensorJournal(budget, Date.now, processHostOrderClock())
    const inbox = MockSmtpInbox.create(budget, Date.now, sensors)
    const printed = (await lab.logs('kovo-ext')).split('\n').filter(line => line.startsWith('{'))
    for (const line of printed) {
      const { mail } = JSON.parse(line) as { mail: string }
      const to = /^To: (.+)$/m.exec(mail)![1]!.trim()
      const envelope = { mailFrom: 'workos', rcptTo: [to] }
      const peer = { kind: 'loopback_tcp', peerIp: '127.0.0.1' } as const
      inbox.capture(envelope, Buffer.from(mail), 0, peer)
    }
    return inbox.list({}).map(({ seq, rcptTo }) => ({
      ...{ id: seq, to: rcptTo },
      ...{ links: inbox.extractLinks(seq), lines: inbox.textLines(seq) },
    }))
  }
  return {
    newestId: async () => (await all()).at(-1)?.id ?? 0,
    after: async id => (await all()).filter(mail => mail.id > id).reverse(),
  }
}

/** What the real library makes of each refusal of an own form: the name of its class, the status and the code. */
const REFUSALS = `
import { WorkOS } from '@workos-inc/node'
const clientId = process.env.WORKOS_CLIENT_ID
const { userManagement: users } = new WorkOS(process.env.WORKOS_API_KEY, { clientId })
const [alice, dan] = ${JSON.stringify([ALICE, DAN].map(({ email, password }) => ({ email, password })))}
const said = {}
let caught
const says = async (what, run) => {
  caught = await run().then(() => ({ name: 'none' }), error => error)
  const { name, status, code, error, errors } = caught
  said[what] = [name, status, code ?? error ?? null, ...(errors ?? []).map(one => one.code ?? one)]
}
await says('wrong password', () => users.authenticateWithPassword({ ...alice, password: 'x' }))
await says('unknown address', () => users.authenticateWithPassword({ email: 'nobody@app-a.test', password: 'x' }))
await says('no password', () => users.authenticateWithPassword({ ...alice, password: '' }))
await says('invitation', () => users.authenticateWithPassword({ ...alice, invitationToken: 'x' }))
await says('address to confirm', () => users.authenticateWithPassword(dan))
const { pendingAuthenticationToken, rawData } = caught
const { code: mailed } = await users.getEmailVerification(rawData.email_verification_id)
await says('token of another step', () => users.authenticateWithOrganizationSelection({ pendingAuthenticationToken, organizationId: 'org_beta' }))
const wrong = mailed === '100000' ? '100001' : '100000'
await says('wrong code', () => users.authenticateWithEmailVerification({ pendingAuthenticationToken, code: wrong }))
const confirmed = await users.authenticateWithEmailVerification({ pendingAuthenticationToken, code: mailed })
said.confirmed = [confirmed.user.emailVerified, confirmed.organizationId, confirmed.authenticationMethod]
const { code } = await users.createMagicAuth({ email: alice.email })
await users.authenticateWithMagicAuth({ email: alice.email, code })
await says('used code', () => users.authenticateWithMagicAuth({ email: alice.email, code }))
const reset = await users.createPasswordReset({ email: dan.email })
said.resetPage = new URL(reset.passwordResetUrl).pathname
await says('unknown reset', () => users.resetPassword({ token: 'x', newPassword: 'y' }))
const { user } = await users.resetPassword({ token: reset.passwordResetToken, newPassword: 'chosen by Dan' })
await says('old password', () => users.authenticateWithPassword(dan))
said.reset = [user.email, (await users.authenticateWithPassword({ ...dan, password: 'chosen by Dan' })).user.email]
console.log(JSON.stringify(said))
`

/** The app's own form, at the end of the test that has the lab. */
async function ownForms(t: TestContext, lab: Lab) {
  const origin = `http://127.0.0.1:${await portTo(t, lab, 'web', 3000)}`
  const mail = { kind: 'lab_mail', secret: 'code', hint: null, mailbox: mailboxOf(lab) } as const
  const { email } = ALICE
  for (const [how, more] of [
    ['Password', {}],
    ['MagicAuth', { mail }],
  ] as const) {
    const { session } = await signInResultAt(origin, { email, timeoutMs: PAGE_MS, ...more })
    assert.ok(session, how)
    // The session that Kovo got is the one of the account, made in the way that was asked for.
    const home = await fetch(origin, { headers: { cookie: session.value } })
    assert.match(await home.text(), new RegExp(`<p id="who">${email} org_beta member</p>`), how)
    assert.equal((await lab.kept()).sessions.at(-1).method, how)
  }
  const generic = (code: string) => ['GenericServerException', 400, code]
  assert.deepEqual(await lab.inApp(REFUSALS), {
    'wrong password': generic('invalid_credentials'),
    'unknown address': generic('invalid_credentials'),
    'no password': [...['UnprocessableEntityException', 422, 'invalid_request_parameters']],
    invitation: ['OauthException', 400, 'invitation_invalid'],
    'address to confirm': ['AuthenticationException', 403, 'email_verification_required'],
    'token of another step': ['GenericServerException', 400, null],
    'wrong code': generic('invalid_one_time_code'),
    confirmed: [true, 'org_beta', 'Password'],
    'used code': generic('one_time_code_previously_used'),
    resetPage: '/kovo/reset-password',
    'unknown reset': ['NotFoundException', 404, 'password_reset_token_not_found'],
    'old password': generic('invalid_credentials'),
    reset: [DAN.email, DAN.email],
  })
}

test(
  'an unchanged AuthKit app signs the accounts of two organizations in, keeps their sessions over a restart, and signs them out',
  {
    skip: REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run',
  },
  async t => {
    const lab = await startLab(t)
    const proof = await lab.prove()
    assert.equal(proof.kind, 'proven', JSON.stringify(proof))
    const { accounts, sessions, codes } = await lab.kept()
    assert.deepEqual(
      [accounts.map(({ email }: any) => email), sessions, codes],
      [[ADA, BOB, CY, ALICE, DAN].map(({ email }) => email), [], []],
    )

    const visitor = await browserOf(t, lab)
    const [ada, bob, cy] = await Promise.all([visitor(), visitor(), visitor()])
    await assert.rejects(ada.signIn({ ...ADA, password: 'wrong' }), /no account ada@app-a\.test/)
    assert.deepEqual(await Promise.all([ada.signIn(ADA), bob.signIn(BOB), cy.signIn(CY)]), [
      `${ADA.email} org_alpha admin`,
      `${BOB.email} org_alpha member`,
      `${CY.email} org_beta admin`,
    ])
    assert.equal(await ada.text('/admin', '#admin'), 'members of org_alpha')
    assert.equal(await cy.text('/admin', '#admin'), 'members of org_beta')
    const refused = await bob.page.goto(`${lab.app}/admin`)
    assert.equal(refused?.status(), 404)
    assert.equal(await bob.page.locator('#admin').count(), 0)

    assert.equal((await lab.stop()).code, 0)
    await lab.up()
    const again = await browserOf(t, lab)
    assert.equal(await ada.text('/', '#who'), `${ADA.email} org_alpha admin`)
    // The service still knows the session, and the check at the start left it alone.
    assert.equal((await lab.prove()).kind, 'proven')
    assert.equal(await ada.text('/renew', '#renewed'), `${ADA.email} org_alpha`)

    await ada.page.goto(`${lab.app}/sign-out`).catch(() => {})
    await ada.page.waitForURL(url => url.pathname === LAB_IDP_SIGN_IN_PATH)
    await ada.asksToSignIn('/admin')
    assert.equal(await bob.text('/', '#who'), `${BOB.email} org_alpha member`)
    assert.equal((await lab.kept()).sessions.length, 2)
    await (await again()).asksToSignIn()
    await ownForms(t, lab)

    const log = await lab.logs()
    assert.ok(![ADA, BOB, CY, ALICE, DAN].some(({ password }) => log.includes(password)))
    assert.ok(!/sk_test_[0-9a-f]{48}/.test(log))
  },
)

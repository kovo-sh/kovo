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
 * - after the sign-out the page asks again.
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
import {
  listenDisposableStream,
  spawnDisposable,
} from '../../src/server/runtime/disposable-handles.ts'
import { fromTest } from '../helpers/disposable.ts'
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
const BLOCK = {
  redirectUris: ['/callback'],
  roles: [{ slug: 'admin', permissions: ['members:manage'] }, { slug: 'member' }],
  organizations: [
    { id: 'org_alpha', name: 'org-a' },
    { id: 'org_beta', name: 'org-b' },
  ],
  accounts: [ADA, BOB, CY],
}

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
  // Stands in for `kovo-ext`, whose image is the Kovo server's. This app needs nothing of it.
  const ext = {
    image: egress.GATE_IMAGE,
    init: true,
    entrypoint: ['node', '-e', 'setInterval(() => {}, 60000)'],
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
    logs: async () => (await lab(['-f', '-', 'logs', '--no-color'], override)).stdout,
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

/** Browsers on this computer that reach the lab as Kovo's do: through the gate's proxy, here over `docker exec`. */
async function browserOf(t: TestContext, lab: Lab) {
  const pipe =
    "const s=process.getBuiltinModule('node:net').connect(3128,'kovo-egress');process.stdin.pipe(s).pipe(process.stdout)"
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
  const { port } = tunnel as { port: number }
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
      [[ADA.email, BOB.email, CY.email], [], []],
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

    const log = await lab.logs()
    assert.ok(![ADA, BOB, CY].some(({ password }) => log.includes(password)))
    assert.ok(!/sk_test_[0-9a-f]{48}/.test(log))
  },
)

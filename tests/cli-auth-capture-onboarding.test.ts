/**
 * `kovo auth-capture` onboarding (Rung 1, `$0`, zero LLM, unmocked loopback):
 *  1. Real process: `scripts/cli.ts auth-capture` drives the host's real interactive login capture (sandboxed headless
 *     Chromium behind the egress loopback proxy, real auth wire observer + `ObservedCustodyManifest`) against a
 *     `127.0.0.1` app that mints a session cookie, a `localStorage` token, and a bearer header. The persona file is
 *     mode 0600, round-trips through `loadPersonaFile` into the vault as a `browser_session` login persona, and not one
 *     secret byte reaches stdout / stderr.
 *  2. Loader: a `browser_session` persona file accepts a plain Playwright `storageState`, and fails closed on a
 *     `secret`, a missing `storageState`, a bad `verifyPath`, or group/world-readable permissions.
 *  3. Usage errors exit `8` without launching a browser.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'

import { cliPersonaCreateInput, loadPersonaFile } from '../scripts/lib/cli-persona-file.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import {
  createProjectPersona,
  readProjectPersonaLoginConfig,
} from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'

const CLI = join(import.meta.dirname, '..', 'scripts', 'cli.ts')
const COOKIE_SECRET = `sid-${randomUUID()}`
const STORAGE_SECRET = `ls-${randomUUID()}`
const BEARER_SECRET = `bearer-${randomUUID()}`
const LAB_ENV = { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' }
/** The hardening flags `npm run scan` / the `kovo` shebang launch the CLI with (`hardenCliProcess` requires them). */
const NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-auth-capture-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

interface LoopbackApp {
  readonly origin: string
  readonly seen: string[]
  close(): Promise<void>
}

/** Anonymous `/`, a GET `/login` that mints the session cookie, and a `/dashboard` that stores + sends a token. */
async function startApp(): Promise<LoopbackApp> {
  const seen: string[] = []
  const signedIn = (req: IncomingMessage) =>
    (req.headers.cookie ?? '').includes(`sid=${COOKIE_SECRET}`)
  const html = (res: ServerResponse, body: string) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    res.end(`<!doctype html><html><head><title>app-a</title></head><body>${body}</body></html>`)
  }
  const srv = createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
    seen.push(
      `${req.method} ${path}${req.headers.authorization === `Bearer ${BEARER_SECRET}` ? ' bearer' : ''}`,
    )
    if (path === '/login') {
      res.writeHead(302, {
        'set-cookie': `sid=${COOKIE_SECRET}; Path=/; HttpOnly`,
        location: '/dashboard',
      })
      return res.end()
    }
    if (path === '/dashboard') {
      if (!signedIn(req)) return html(res, '<p>Please sign in.</p>')
      return html(
        res,
        `<h1>Dashboard</h1><script>localStorage.setItem('token', ${JSON.stringify(STORAGE_SECRET)});` +
          `fetch('/api/me', { headers: { Authorization: 'Bearer ${BEARER_SECRET}' } })</script>`,
      )
    }
    if (path === '/api/me') {
      res.writeHead(signedIn(req) ? 200 : 401, { 'content-type': 'application/json' })
      return res.end(JSON.stringify({ signedIn: signedIn(req) }))
    }
    return html(res, '<p>Welcome. <a href="/login">Sign in</a></p>')
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    seen,
    close: () => {
      srv.closeAllConnections()
      return new Promise<void>(r => srv.close(() => r()))
    },
  }
}

interface CliRun {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

/** Spawn the real CLI; `script(write, waitFor)` feeds stdin lines once their preconditions hold, then stdin closes. */
async function runAuthCapture(
  t: TestContext,
  args: readonly string[],
  script: (
    write: (line: string) => void,
    waitFor: (pred: () => boolean, what: string) => Promise<void>,
  ) => Promise<void>,
): Promise<CliRun> {
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [...NODE_FLAGS, CLI, 'auth-capture', ...args],
    {
      env: LAB_ENV,
      stdio: ['pipe', 'pipe', 'pipe'],
    },
  )
  const { stdin, stdout: out, stderr: err } = child
  if (!stdin || !out || !err) throw new Error('auth-capture child spawned without piped stdio')
  let stdout = ''
  let stderr = ''
  out.on('data', d => (stdout += String(d)))
  err.on('data', d => (stderr += String(d)))
  const exited = new Promise<number | null>(r => child.on('close', code => r(code)))
  const waitFor = async (pred: () => boolean, what: string) => {
    const deadline = Date.now() + 20_000
    while (!pred()) {
      if (Date.now() > deadline || child.exitCode !== null)
        throw new Error(`timed out waiting for ${what}:\n${stderr}`)
      await new Promise(r => setTimeout(r, 25))
    }
  }
  try {
    await script(line => stdin.write(`${line}\n`), waitFor)
  } finally {
    stdin.end()
  }
  return { code: await exited, stdout, stderr }
}

describe('kovo auth-capture: real Chromium capture -> 0600 browser_session persona -> vault', () => {
  let app: LoopbackApp | null = null
  let gap: string | null = null
  before(async () => {
    try {
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await probe.close()
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
      return
    }
    app = await startApp()
  })
  after(async () => {
    await app?.close()
  })

  it('captures cookie + storage + bearer custody without printing a secret byte', async t => {
    if (gap || !app) return t.skip(gap ?? 'app unbound')
    const { origin, seen } = app
    const dir = scratch(t)
    const out = join(dir, 'alice.persona.json')
    const run = await runAuthCapture(
      t,
      ['--origin', origin, '--persona', 'alice', '--out', out],
      async (write, waitFor) => {
        await waitFor(() => seen.includes('GET /'), 'the anonymous landing page')
        write(`goto ${origin}/login`)
        await waitFor(() => seen.includes('GET /api/me bearer'), 'the signed-in bearer request')
        write('done')
      },
    )
    assert.equal(run.code, 0, run.stderr)

    for (const secret of [COOKIE_SECRET, STORAGE_SECRET, BEARER_SECRET]) {
      assert.ok(!run.stdout.includes(secret), 'stdout leaked a credential')
      assert.ok(!run.stderr.includes(secret), 'stderr leaked a credential')
    }
    const saved = JSON.parse(run.stdout.trim()) as Record<string, unknown>
    assert.equal(saved.event, 'cli.auth_capture.saved')
    assert.equal(saved.persona, 'alice')
    assert.equal(saved.targetOrigin, origin)
    assert.ok(Number(saved.cookieCount) >= 1)

    using _lab = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    assert.equal(statSync(out).mode & 0o777, 0o600)
    const file = JSON.parse(readFileSync(out, 'utf8')) as Record<string, unknown>
    assert.equal(file.authKind, 'browser_session')
    assert.equal(file.secret, undefined)

    const persona = loadPersonaFile(`alice:${out}`, [origin], true)
    assert.equal(persona.authKind, 'login')
    if (persona.authKind !== 'login') return
    assert.equal(persona.loginConfig.adapter, 'browser_session')
    assert.equal(persona.loginConfig.verifyPath, '/dashboard')
    assert.deepEqual(persona.originAllowlist, [origin])
    const bundle = JSON.parse(persona.secret) as {
      kind: string
      storageState: {
        cookies: { name: string; value: string }[]
        origins: { localStorage: { value: string }[] }[]
      }
      observedHeaders?: Record<string, string>
      custodyManifest?: { v: number; truncated: boolean }
    }
    assert.equal(bundle.kind, 'browser_session')
    assert.ok(bundle.storageState.cookies.some(c => c.name === 'sid' && c.value === COOKIE_SECRET))
    assert.ok(
      bundle.storageState.origins.some(o => o.localStorage.some(e => e.value === STORAGE_SECRET)),
    )
    assert.equal(bundle.observedHeaders?.Authorization, `Bearer ${BEARER_SECRET}`)
    assert.equal(bundle.custodyManifest?.v, 1)
    assert.equal(bundle.custodyManifest?.truncated, false)

    // Vault round-trip through the same create path `kovo scan --persona` uses.
    const store = new Store(join(dir, 'data'))
    t.after(() => store.close())
    const { id: projectId } = store.createProject({
      requestId: randomUUID(),
      name: 'auth-capture onboarding',
      seeds: [origin],
      environment: 'local-lab',
    })
    const created = createProjectPersona(store, cliPersonaCreateInput(persona, projectId))
    const row = readProjectPersonaLoginConfig(store, projectId, created.id)
    assert.equal(row?.loginConfig?.adapter, 'browser_session')
    assert.equal(
      (row?.loginConfig as { verifyPath?: string } | null | undefined)?.verifyPath,
      '/dashboard',
    )
  })

  it('cancel discards the session and writes no persona file', async t => {
    if (gap || !app) return t.skip(gap ?? 'app unbound')
    const out = join(scratch(t), 'bob.persona.json')
    const run = await runAuthCapture(
      t,
      ['--origin', app.origin, '--persona', 'bob', '--out', out],
      async write => write('cancel'),
    )
    assert.equal(run.code, 1, run.stderr)
    assert.match(run.stderr, /canceled; no persona file written/)
    assert.equal(run.stdout, '')
    assert.throws(() => statSync(out), { code: 'ENOENT' })
  })
})

describe('browser_session persona file loader', () => {
  const ORIGIN = 'https://app-a.example'
  const playwrightState = {
    cookies: [
      {
        name: 'sid',
        value: 'v',
        domain: 'app-a.example',
        path: '/',
        expires: -1,
        httpOnly: true,
        secure: true,
        sameSite: 'Lax',
      },
    ],
    origins: [],
  }
  const write = (t: TestContext, body: unknown, mode = 0o600) => {
    const path = join(scratch(t), 'p.json')
    writeFileSync(path, JSON.stringify(body))
    chmodSync(path, mode)
    return path
  }

  it('loads a plain Playwright storageState as a browser_session login persona', t => {
    const path = write(t, {
      authKind: 'browser_session',
      storageState: playwrightState,
      verifyPath: '/home',
    })
    const p = loadPersonaFile(`carol:${path}`, [ORIGIN])
    assert.equal(p.authKind, 'login')
    if (p.authKind !== 'login') return
    assert.deepEqual(p.loginConfig, { adapter: 'browser_session', verifyPath: '/home' })
    assert.equal((JSON.parse(p.secret) as { targetOrigin: string }).targetOrigin, ORIGIN)
  })

  it('fails closed on secret, missing storageState, bad verifyPath, or loose permissions', t => {
    const cases: [unknown, RegExp][] = [
      [
        { authKind: 'browser_session', secret: 'x', storageState: playwrightState },
        /takes "storageState", not "secret"/,
      ],
      [{ authKind: 'browser_session' }, /requires a "storageState" object/],
      [
        { authKind: 'browser_session', storageState: playwrightState, verifyPath: '//evil' },
        /"verifyPath" must be a path/,
      ],
      [{ authKind: 'browser_session', storageState: 'not json' }, /invalid "storageState"/],
      [
        { authKind: 'browser_session', storageState: playwrightState, headerName: 'X-A' },
        /not valid with authKind "browser_session"/,
      ],
    ]
    for (const [body, err] of cases)
      assert.throws(() => loadPersonaFile(`dave:${write(t, body)}`, [ORIGIN]), err)
    const loose = write(t, { authKind: 'browser_session', storageState: playwrightState }, 0o644)
    assert.throws(() => loadPersonaFile(`dave:${loose}`, [ORIGIN]), /unsafe permissions/)
  })
})

describe('kovo auth-capture usage', () => {
  it('exits 8 on missing flags without launching a browser', async t => {
    const run = await runAuthCapture(t, ['--origin', 'https://app-a.example'], async () => {})
    assert.equal(run.code, 8)
    assert.match(run.stderr, /--origin, --persona, and --out are required/)
  })

  it('signs in to an app on this computer or in a lab only, and the removed --local-lab is unknown', async t => {
    const out = join(scratch(t), 'p.json')
    const argv = (origin: string) => ['--origin', origin, '--persona', 'alice', '--out', out]
    for (const origin of ['https://app-a.example', 'http://10.0.0.5:3000']) {
      const run = await runAuthCapture(t, argv(origin), async () => {})
      assert.equal(run.code, 8, run.stderr)
      assert.match(run.stderr, /is not an app on this computer or in one of its labs/)
    }
    const flag = await runAuthCapture(
      t,
      [...argv('http://localhost:3000'), '--local-lab'],
      async () => {},
    )
    assert.equal(flag.code, 8)
    assert.match(flag.stderr, /Unknown option '--local-lab'/)
    assert.equal(existsSync(out), false)
  })
})

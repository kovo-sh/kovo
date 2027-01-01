import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createActionContext } from '../src/server/app/action-context.ts'
import { githubRpc } from '../src/server/app/rpc/github.ts'
import {
  DEFAULT_KOVO_GITHUB_APP_SLUG,
  DEFAULT_KOVO_GITHUB_CLIENT_ID,
  getGithubAuthStatus,
  githubAppInstallUrl,
  hasGithubPat,
  listAccessibleGithubRepos,
  pollGithubDeviceFlow,
  resolveFreshGithubCredential,
  resolveGithubAppSlug,
  resolveGithubClientId,
  saveGithubClientId,
  saveGithubPat,
  saveGithubVaultCredential,
  startGithubDeviceFlow,
} from '../src/server/github-auth.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'

function tempDataDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix))
}

async function readRequestBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))
  }
  return Buffer.concat(chunks).toString('utf8')
}

async function startMockGithubServer(handler: (
  req: IncomingMessage,
  body: string,
  res: ServerResponse,
) => void | Promise<void>): Promise<{ baseUrl: string; close: () => Promise<void> }> {
  const server = createServer((req, res) => {
    void readRequestBody(req).then(body => handler(req, body, res))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()))
  const port = (server.address() as AddressInfo).port
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve, reject) => server.close(err => (err ? reject(err) : resolve()))),
  }
}

test('default Kovo Security GitHub App constants, resolution, and auth status work out of the box', () => {
  const dataDir = tempDataDir('kovo-gh-default-app-')
  const env = withEnv({ KOVO_GITHUB_CLIENT_ID: undefined, KOVO_GITHUB_APP_SLUG: undefined })

  try {
    assert.equal(DEFAULT_KOVO_GITHUB_CLIENT_ID, 'Iv23liqXkHdhMBUVcldr')
    assert.equal(DEFAULT_KOVO_GITHUB_APP_SLUG, 'kovo-security')

    assert.deepEqual(resolveGithubClientId(dataDir), {
      clientId: 'Iv23liqXkHdhMBUVcldr',
      source: 'default',
    })
    assert.equal(resolveGithubAppSlug(dataDir), 'kovo-security')
    assert.equal(
      githubAppInstallUrl(resolveGithubAppSlug(dataDir)),
      'https://github.com/apps/kovo-security/installations/new',
    )

    const status = getGithubAuthStatus(dataDir)
    assert.equal(status.configured, false)
    assert.equal(status.githubDeviceFlowConfigured, true)
    assert.equal(status.clientIdSource, null)
    assert.equal(status.appSlug, 'kovo-security')
    assert.equal(status.installUrl, 'https://github.com/apps/kovo-security/installations/new')
  } finally {
    env[Symbol.dispose]()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('explicit input, env vars, and saved github-app.json cleanly override the built-in Kovo defaults', () => {
  const dataDir = tempDataDir('kovo-gh-override-')
  const env = withEnv({ KOVO_GITHUB_CLIENT_ID: undefined, KOVO_GITHUB_APP_SLUG: undefined })

  try {
    // Saved vault config overrides built-in default
    const credDir = join(dataDir, 'credentials')
    mkdirSync(credDir, { recursive: true, mode: 0o700 })
    writeFileSync(
      join(credDir, 'github-app.json'),
      `${JSON.stringify({ appSlug: 'acme-enterprise-app' }, null, 2)}\n`,
      { mode: 0o600 },
    )
    saveGithubClientId(dataDir, 'Iv23liVAULTCUSTOM01')

    assert.deepEqual(resolveGithubClientId(dataDir), {
      clientId: 'Iv23liVAULTCUSTOM01',
      source: 'vault',
    })
    assert.equal(resolveGithubAppSlug(dataDir), 'acme-enterprise-app')
    const vaultStatus = getGithubAuthStatus(dataDir)
    assert.equal(vaultStatus.githubDeviceFlowConfigured, true)
    assert.equal(vaultStatus.clientIdSource, 'vault')
    assert.equal(vaultStatus.appSlug, 'acme-enterprise-app')
    assert.equal(vaultStatus.installUrl, 'https://github.com/apps/acme-enterprise-app/installations/new')

    // Env vars override saved vault config
    using _envOverride = withEnv({ KOVO_GITHUB_CLIENT_ID: 'Iv23liENVCUSTOM0002', KOVO_GITHUB_APP_SLUG: 'acme-env-app' })

    assert.deepEqual(resolveGithubClientId(dataDir), {
      clientId: 'Iv23liENVCUSTOM0002',
      source: 'env',
    })
    assert.equal(resolveGithubAppSlug(dataDir), 'acme-env-app')
    const envStatus = getGithubAuthStatus(dataDir)
    assert.equal(envStatus.githubDeviceFlowConfigured, true)
    assert.equal(envStatus.clientIdSource, 'env')
    assert.equal(envStatus.appSlug, 'acme-env-app')
    assert.equal(envStatus.installUrl, 'https://github.com/apps/acme-env-app/installations/new')

    // Explicit input argument overrides env and vault
    assert.deepEqual(resolveGithubClientId(dataDir, 'Iv23liINPUTCUSTOM03'), {
      clientId: 'Iv23liINPUTCUSTOM03',
      source: 'input',
    })
  } finally {
    env[Symbol.dispose]()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('startGithubDeviceFlow uses DEFAULT_KOVO_GITHUB_CLIENT_ID out of the box without persisting a custom override', async () => {
  const dataDir = tempDataDir('kovo-gh-default-flow-')
  const env = withEnv({ KOVO_GITHUB_CLIENT_ID: undefined, KOVO_GITHUB_APP_SLUG: undefined })

  const seenClientIds: string[] = []
  const server = await startMockGithubServer((req, body, res) => {
    const url = req.url ?? '/'
    res.setHeader('content-type', 'application/json')

    if (req.method === 'POST' && url === '/login/device/code') {
      const params = new URLSearchParams(body)
      seenClientIds.push(params.get('client_id') ?? '')
      res.end(JSON.stringify({
        device_code: 'dc_default_app_test_code_123456',
        user_code: 'KOVO-2026',
        verification_uri: 'https://github.com/login/device',
        expires_in: 900,
        interval: 5,
      }))
      return
    }

    if (req.method === 'POST' && url === '/login/oauth/access_token') {
      const params = new URLSearchParams(body)
      seenClientIds.push(params.get('client_id') ?? '')
      res.end(JSON.stringify({
        access_token: 'ghu_11DEFAULT_APP_ACCESS_TOKEN_12345678',
        token_type: 'bearer',
        expires_in: 28800,
        refresh_token: 'ghr_11DEFAULT_APP_REFRESH_TOKEN_12345678',
        refresh_token_expires_in: 15897600,
      }))
      return
    }

    if (req.method === 'GET' && url === '/user') {
      res.end(JSON.stringify({ login: 'default-app-user' }))
      return
    }

    if (req.method === 'GET' && url.startsWith('/user/installations')) {
      res.end(JSON.stringify({ total_count: 0, installations: [] }))
      return
    }

    if (req.method === 'GET' && url.startsWith('/user/repos')) {
      res.end(JSON.stringify([]))
      return
    }

    res.statusCode = 404
    res.end(JSON.stringify({ message: 'Not Found' }))
  })

  try {
    const started = await startGithubDeviceFlow({
      dataDir,
      githubBaseUrl: server.baseUrl,
      apiBaseUrl: server.baseUrl,
    })
    assert.equal(started.userCode, 'KOVO-2026')

    const polled = await pollGithubDeviceFlow(started.flowId, {
      dataDir,
      githubBaseUrl: server.baseUrl,
      apiBaseUrl: server.baseUrl,
    })
    assert.equal(polled.status, 'authorized')
    assert.equal(polled.login, 'default-app-user')
    assert.equal(polled.accountStatus.githubDeviceFlowConfigured, true)
    assert.equal(polled.accountStatus.clientIdSource, null)
    assert.equal(polled.accountStatus.appSlug, 'kovo-security')
    assert.equal(polled.accountStatus.installUrl, `${server.baseUrl}/apps/kovo-security/installations/new`)

    assert.deepEqual(seenClientIds, [DEFAULT_KOVO_GITHUB_CLIENT_ID, DEFAULT_KOVO_GITHUB_CLIENT_ID])
    assert.equal(existsSync(join(dataDir, 'credentials', 'github-app.json')), false)
  } finally {
    await server.close()
    env[Symbol.dispose]()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

const ACCESS_TOKEN = 'ghu_11FAULT_TEST_ACCESS_TOKEN_12345678'
const REFRESH_TOKEN = 'ghr_11FAULT_TEST_REFRESH_TOKEN_12345678'

/** A workspace folder plus a loopback GitHub whose answer per path a test can replace mid-flow. */
async function githubFaultLab(t: test.TestContext) {
  const dataDir = tempDataDir('kovo-gh-fault-')
  const env = withEnv({
    KOVO_GITHUB_CLIENT_ID: undefined,
    KOVO_GITHUB_APP_SLUG: undefined,
    KOVO_ALLOW_FIXTURE_GITHUB_PAT: undefined,
  })
  type Answer = (res: ServerResponse) => void
  const json = (body: unknown, status = 200): Answer => res => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  /** A 200 whose body breaks off: headers and some bytes arrive, then the connection drops. */
  const brokenBody: Answer = res => {
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': '500' })
    res.write('{"access_', () => res.destroy())
  }
  const answers: Record<string, Answer> = {
    '/login/device/code': json({
      device_code: 'dc_fault_test_code_123456',
      user_code: 'KOVO-2026',
      verification_uri: 'https://github.com/login/device',
      expires_in: 900,
      interval: 5,
    }),
    '/login/oauth/access_token': json({ access_token: ACCESS_TOKEN, refresh_token: REFRESH_TOKEN, expires_in: 28800 }),
    '/user': json({ login: 'fault-user' }),
    '/user/installations': json({ installations: [{ id: 7, account: { login: 'acme' } }, { id: 8, account: { login: 'beta' } }] }),
    '/user/installations/7/repositories': json({ repositories: [{ full_name: 'acme/one', private: true }] }),
    '/user/installations/8/repositories': json({ repositories: [{ full_name: 'beta/two', private: true }] }),
    '/user/repos': json([]),
  }
  const requests: string[] = []
  const server = await startMockGithubServer((req, _body, res) => {
    const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
    requests.push(path)
    ;(answers[path] ?? json({ message: 'Not Found' }, 404))(res)
  })
  t.after(async () => {
    await server.close()
    env[Symbol.dispose]()
    rmSync(dataDir, { recursive: true, force: true })
  })
  const credentialsDir = join(dataDir, 'credentials')
  mkdirSync(credentialsDir, { recursive: true, mode: 0o700 })
  return {
    dataDir,
    answers,
    requests,
    json,
    brokenBody,
    options: { dataDir, githubBaseUrl: server.baseUrl, apiBaseUrl: server.baseUrl },
    file: (name: 'github-app.json' | 'github.pat') => join(credentialsDir, name),
    signedIn: () => saveGithubVaultCredential(dataDir, { accessToken: ACCESS_TOKEN, authKind: 'github_app_device' }),
  }
}

const savedApp = JSON.stringify({ clientId: 'Iv23liVAULTCUSTOM01', appSlug: 'acme-enterprise-app' })
for (const fault of [
  { name: 'is readable by others', content: savedApp, mode: 0o644, error: /0600/ },
  { name: 'is broken JSON', content: savedApp.slice(0, -1), mode: 0o600, error: /malformed JSON/ },
  { name: 'is not an object', content: 'null', mode: 0o600, error: /malformed JSON/ },
  { name: 'has an invalid client ID', content: savedApp.replace('Iv23li', 'Iv 23'), mode: 0o600, error: /Client ID must be/ },
  { name: 'has a client ID that is not text', content: '{"clientId":12345678}', mode: 0o600, error: /Client ID must be/ },
]) {
  test(`a github-app.json that ${fault.name} never signs in to Kovo's own app and is never overwritten`, async t => {
    const lab = await githubFaultLab(t)
    const appFile = lab.file('github-app.json')
    writeFileSync(appFile, fault.content)
    chmodSync(appFile, fault.mode)

    assert.throws(() => resolveGithubClientId(lab.dataDir), fault.error)
    await assert.rejects(startGithubDeviceFlow(lab.options), fault.error)
    assert.throws(() => saveGithubClientId(lab.dataDir, 'Iv23liOTHERCUSTOM02'), fault.error)
    assert.deepEqual(lab.requests, [], 'no sign-in started at GitHub')
    assert.equal(readFileSync(appFile, 'utf8'), fault.content)

    // The status page still loads and names the file; a saved token keeps working.
    const status = getGithubAuthStatus(lab.dataDir)
    assert.deepEqual(status.unreadableFiles, ['github-app.json'])
    assert.equal(status.githubDeviceFlowConfigured, false)
    assert.equal(status.installUrl, null)
    lab.answers['/user/repos'] = lab.json([{ full_name: 'acme/one' }])
    saveGithubPat(lab.dataDir, 'github_pat_11FAULT_TEST_TOKEN')
    assert.equal((await listAccessibleGithubRepos(lab.options)).repos.length, 1)

    // Normal case: the same file, readable.
    rmSync(appFile)
    writeFileSync(appFile, savedApp, { mode: 0o600 })
    assert.equal(resolveGithubClientId(lab.dataDir).clientId, 'Iv23liVAULTCUSTOM01')
    assert.deepEqual(getGithubAuthStatus(lab.dataDir).unreadableFiles, [])
    saveGithubClientId(lab.dataDir, 'Iv23liOTHERCUSTOM02')
    assert.equal(resolveGithubAppSlug(lab.dataDir), 'acme-enterprise-app')
  })
}

test('an unreadable github-app.json stops a sign-in with the env client ID before GitHub hands out a code', async t => {
  const lab = await githubFaultLab(t)
  using _env = withEnv({ KOVO_GITHUB_CLIENT_ID: 'Iv23liENVCUSTOM0002' })
  writeFileSync(lab.file('github-app.json'), savedApp)
  chmodSync(lab.file('github-app.json'), 0o644)
  await assert.rejects(startGithubDeviceFlow(lab.options), /0600/)
  assert.deepEqual(lab.requests, [])
  rmSync(lab.file('github-app.json'))
  assert.equal((await startGithubDeviceFlow(lab.options)).userCode, 'KOVO-2026')
})

test('a poll whose reply breaks off keeps the sign-in, and the next poll completes it', async t => {
  const lab = await githubFaultLab(t)
  const authorized = lab.answers['/login/oauth/access_token']!
  const { flowId } = await startGithubDeviceFlow(lab.options)
  lab.answers['/login/oauth/access_token'] = lab.brokenBody
  await assert.rejects(pollGithubDeviceFlow(flowId, lab.options))

  lab.answers['/login/oauth/access_token'] = authorized
  const polled = await pollGithubDeviceFlow(flowId, lab.options)
  assert.ok(polled.status === 'authorized', JSON.stringify(polled))
  assert.equal(polled.repoCount, 2)
})

test('a sign-in whose repository list failed reports no count instead of zero', async t => {
  const lab = await githubFaultLab(t)
  const { flowId } = await startGithubDeviceFlow(lab.options)
  lab.answers['/user/repos'] = lab.json({ message: 'down' }, 502)
  const polled = await pollGithubDeviceFlow(flowId, lab.options)
  assert.ok(polled.status === 'authorized')
  assert.equal(polled.repoCount, null)
  assert.equal(polled.accountStatus.configured, true)
})

test('a broken reply while starting a sign-in is reported as a connection fault', async t => {
  const lab = await githubFaultLab(t)
  const started = lab.answers['/login/device/code']!
  lab.answers['/login/device/code'] = lab.brokenBody
  await assert.rejects(startGithubDeviceFlow(lab.options), (err: Error) => !/missing required fields/.test(err.message))
  lab.answers['/login/device/code'] = started
  assert.equal((await startGithubDeviceFlow(lab.options)).userCode, 'KOVO-2026')
})

test('a broken reply while refreshing a token is reported as a connection fault', async t => {
  const lab = await githubFaultLab(t)
  const refreshed = lab.answers['/login/oauth/access_token']!
  saveGithubVaultCredential(lab.dataDir, {
    accessToken: 'ghu_11OLD_FAULT_TEST_TOKEN_12345678',
    refreshToken: REFRESH_TOKEN,
    expiresAt: new Date(Date.now() - 1000).toISOString(),
    authKind: 'github_app_device',
  })
  lab.answers['/login/oauth/access_token'] = lab.brokenBody
  await assert.rejects(
    resolveFreshGithubCredential(lab.options),
    (err: Error) => !/valid access token|sign in/i.test(err.message),
  )
  lab.answers['/login/oauth/access_token'] = refreshed
  assert.equal((await resolveFreshGithubCredential(lab.options)).accessToken, ACCESS_TOKEN)
})

const repoNames = async (lab: Awaited<ReturnType<typeof githubFaultLab>>) =>
  (await listAccessibleGithubRepos(lab.options)).repos.map(repo => repo.fullName)

for (const path of ['/user/installations', '/user/installations/8/repositories', '/user/repos']) {
  for (const fault of ['502', 'broken body'] as const) {
    test(`a failed read (${fault}) of ${path} fails the repository list instead of shortening it`, async t => {
      const lab = await githubFaultLab(t)
      lab.signedIn()
      assert.deepEqual(await repoNames(lab), ['acme/one', 'beta/two'])
      lab.answers[path] = fault === '502' ? lab.json({ message: 'down' }, 502) : lab.brokenBody
      await assert.rejects(repoNames(lab))
    })
  }
}

test('an installation that GitHub refuses is left out of the repository list, but a rate limit fails it', async t => {
  const lab = await githubFaultLab(t)
  lab.signedIn()
  // GitHub refuses a suspended installation: that is its answer, not a failed read.
  lab.answers['/user/installations/8/repositories'] = lab.json({ message: 'suspended' }, 403)
  assert.deepEqual(await repoNames(lab), ['acme/one'])
  lab.answers['/user/installations/8/repositories'] = res => {
    res.setHeader('x-ratelimit-remaining', '0')
    lab.json({ message: 'API rate limit exceeded' }, 403)(res)
  }
  await assert.rejects(repoNames(lab), /rate limit/, 'a rate limit also answers 403, but refuses nothing')

  // A personal token has no installations to list, and GitHub says so with 403.
  saveGithubPat(lab.dataDir, 'github_pat_11FAULT_TEST_TOKEN')
  lab.answers['/user/installations'] = lab.json({ message: 'App token required' }, 403)
  assert.deepEqual(await repoNames(lab), [])
})

test('an abort during the installation read stops the repository list', async t => {
  const lab = await githubFaultLab(t)
  saveGithubPat(lab.dataDir, 'github_pat_11FAULT_TEST_TOKEN')
  assert.equal((await listAccessibleGithubRepos(lab.options)).repos.length, 2)
  const caller = new AbortController()
  lab.answers['/user/installations'] = res => {
    caller.abort(new Error('caller left'))
    res.destroy()
  }
  await assert.rejects(listAccessibleGithubRepos({ ...lab.options, signal: caller.signal }), /caller left/)
})

test('a stored GitHub credential that cannot be read is not reported as missing', async t => {
  const lab = await githubFaultLab(t)
  const db = openPrimedStore(lab.dataDir, { autoRecover: false })
  t.after(() => db.close())
  const ctx = createActionContext({ store: () => db })
  assert.deepEqual(getGithubAuthStatus(lab.dataDir).unreadableFiles, [])
  assert.equal(hasGithubPat({ dataDir: lab.dataDir }), false)
  assert.deepEqual((await githubRpc.listGithubRepositories(ctx)).repos, [])

  writeFileSync(lab.file('github.pat'), 'github_pat_11FAULT_TEST_TOKEN')
  chmodSync(lab.file('github.pat'), 0o644)
  const status = githubRpc.getGithubStatus(ctx)
  assert.equal(status.configured, false)
  assert.deepEqual(status.unreadableFiles, ['github.pat'])
  assert.equal(hasGithubPat({ dataDir: lab.dataDir }), true, 'a scan must report the real reason, not "not connected"')
  await assert.rejects(githubRpc.listGithubRepositories(ctx), /0600/)

  saveGithubPat(lab.dataDir, 'github_pat_11FAULT_TEST_TOKEN')
  assert.deepEqual(githubRpc.getGithubStatus(ctx).unreadableFiles, [])
  assert.equal(githubRpc.getGithubStatus(ctx).configured, true)
})

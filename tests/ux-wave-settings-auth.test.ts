import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { createServer as createNetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { createKovoLocalServer } from '../scripts/serve.ts'
import {
  addCandidate,
  DEFAULT_PROVIDER,
  importProjectSpec,
  maxDnsExportBytes,
  newRun,
} from '../src/domain.ts'
import { parseCurlOrHeaderInput, tokenizeCurlArgs } from '../src/shared/curl-parse.ts'
import { parseDnsInventory } from '../src/shared/passive-dns.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  checkModelConnection,
  listModelProfiles,
  privateModelProfiles,
  recordProfileFailure,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
// Registers the mounted-repo reader port read by resolvePrimaryLabRepoDir (A9d).
import '../src/server/remediation/github-connector.ts'
import { Store } from '../src/server/store.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { resolvePrimaryLabRepoDir, testPersonaAuth } from '../src/server/worker-session-reader.ts'

async function availablePort(): Promise<number> {
  const probe = createNetServer().listen(0, '127.0.0.1')
  await once(probe, 'listening')
  const addr = probe.address()
  if (!addr || typeof addr === 'string') throw new Error('Could not allocate port.')
  await new Promise<void>(resolve => probe.close(() => resolve()))
  return addr.port
}

async function startMockResponsesProvider() {
  let requests = 0
  const server = createServer((req, res) => {
    requests += 1
    req.resume()
    res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' })
    const toolCallEvent = {
      type: 'response.output_item.done',
      item: {
        type: 'function_call',
        call_id: 'call_check_1',
        name: 'kovo_connection',
        arguments: JSON.stringify({ status: 'ready' }),
      },
    }
    const completedEvent = {
      type: 'response.completed',
      response: {
        id: 'resp_1',
        status: 'completed',
        output: [toolCallEvent.item],
        usage: { input_tokens: 10, output_tokens: 5 },
      },
    }
    res.write(`data: ${JSON.stringify(toolCallEvent)}\n\n`)
    res.write(`data: ${JSON.stringify(completedEvent)}\n\n`)
    res.end()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const addr = server.address()
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind mock provider')
  return {
    endpoint: `http://127.0.0.1:${addr.port}`,
    requests: () => requests,
    close: async () => { await new Promise<void>(resolve => server.close(() => resolve())) },
  }
}

// ---------------------------------------------------------------------------
// Wave A7: Model profiles create-collision & Test clearing circuit breaker
// ---------------------------------------------------------------------------

test('A7: creating a second OpenRouter profile without id never overwrites or unlinks the first profile key, and Test clears open cooldown', async t => {
  // Contract: plaintext loopback model endpoints are only reachable through the provider egress
  // gateway when the operator opts in with KOVO_ALLOW_LOCAL_MODEL=1 (default-deny is covered by
  // tests/audit-egress-sec.test.ts). Scope the opt-in to this test only.
  const prevLocalModel = process.env.KOVO_ALLOW_LOCAL_MODEL
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  t.after(() => {
    if (prevLocalModel === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = prevLocalModel
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-a7-models-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = openPrimedStore(dir)
  t.after(() => storage.close())

  const provider = await startMockResponsesProvider()
  t.after(() => provider.close())

  const key1 = 'sk-or-v1-first-profile-secret-111111'
  const key2 = 'sk-or-v1-second-profile-secret-222222'

  const first = await saveModelProfile({
    name: DEFAULT_PROVIDER.name,
    endpoint: provider.endpoint,
    model: DEFAULT_PROVIDER.model,
    protocol: 'responses',
    key: key1,
    priority: 100,
  }, storage, { skipConnectionCheck: true })

  // Second profile omits `id` and sends the exact same default name — must NOT match or overwrite first!
  const second = await saveModelProfile({
    name: DEFAULT_PROVIDER.name,
    endpoint: provider.endpoint,
    model: 'anthropic/claude-sonnet-4.5',
    protocol: 'responses',
    key: key2,
    priority: 90,
  }, storage, { skipConnectionCheck: true })

  assert.notEqual(second.id, first.id, 'Second profile must receive a distinct id')

  const publicProfiles = listModelProfiles(storage)
  assert.equal(publicProfiles.length, 2)
  assert.equal(publicProfiles.find(p => p.id === first.id)?.name, DEFAULT_PROVIDER.name)
  assert.equal(publicProfiles.find(p => p.id === second.id)?.name, `${DEFAULT_PROVIDER.name} (2)`)

  // Same endpoint + protocol, another key: a second provider; the first model keeps its own key (never rotated)
  assert.deepEqual(first.provider.kind, 'created')
  assert.equal(second.provider.kind, 'created')
  assert.notEqual(second.provider.providerId, first.provider.providerId)
  const privateProfiles = privateModelProfiles(storage)
  assert.equal(privateProfiles.length, 2)
  assert.equal(privateProfiles.find(p => p.id === first.id)?.key, key1)
  assert.equal(privateProfiles.find(p => p.id === second.id)?.key, key2)

  // Trip the first profile's circuit breaker (hard failure -> open + cooldownUntil + lastError)
  recordProfileFailure(first.id, 'HTTP 429 quota exceeded', true, storage)
  const tripped = listModelProfiles(storage).find(p => p.id === first.id)!
  assert.equal(tripped.healthState, 'open')
  assert.ok(tripped.cooldownUntil !== null && tripped.cooldownUntil > Date.now())
  assert.match(tripped.lastError ?? '', /429/)

  // Settings row Test (`checkModelConnection` with matching id + stored connection, blank key) clears cooldown immediately!
  const checked = await checkModelConnection({
    id: first.id,
    name: tripped.name,
    endpoint: tripped.endpoint,
    model: tripped.model,
    protocol: tripped.protocol,
    key: '',
    priority: tripped.priority,
    enabled: tripped.enabled,
  }, storage)
  assert.deepEqual(checked, { ok: true })
  assert.equal(provider.requests(), 1)

  const recovered = listModelProfiles(storage).find(p => p.id === first.id)!
  assert.equal(recovered.healthState, 'closed')
  assert.equal(recovered.cooldownUntil, null)
  assert.equal(recovered.lastError, null)

  // Negative check: testing an unsaved DIFFERENT model ID on a tripped profile must NOT clear the stored profile's cooldown
  recordProfileFailure(second.id, 'HTTP 503 upstream outage', true, storage)
  await checkModelConnection({
    id: second.id,
    name: `${DEFAULT_PROVIDER.name} (2)`,
    endpoint: provider.endpoint,
    model: 'different/unsaved-model',
    protocol: 'responses',
    key: '',
    priority: 90,
    enabled: true,
  }, storage)
  const stillTripped = listModelProfiles(storage).find(p => p.id === second.id)!
  assert.equal(stillTripped.healthState, 'open')
})

// ---------------------------------------------------------------------------
// Wave A9b: Shell-argument tokenizer & Chrome/Firefox DevTools cURL parser
// ---------------------------------------------------------------------------

test('A9b: cURL tokenizer handles Chrome/Firefox DevTools copy-as-cURL, $ quotes, line continuations, and skips sec-* noise headers', () => {
  // 1. Tokenizer edge cases: $'...', adjacent single quotes, backslash continuations
  const toks = tokenizeCurlArgs(
    `curl 'https://app.example.com/me' \\\n  -H $'Cookie: a=1; b=it\\'s\\x3dok' \\\n  --header="X-Test: foo\\"bar"`,
  )
  assert.deepEqual(toks, [
    'curl',
    'https://app.example.com/me',
    '-H',
    "Cookie: a=1; b=it's=ok",
    '--header=X-Test: foo"bar',
  ])

  // 2. Chrome DevTools "Copy as cURL (bash)" with -b and sec-ch-ua noise
  const chromeCurl = `curl 'https://portal.example.com/api/v1/profile' \\
  -H 'accept: */*' \\
  -H 'accept-language: en-US,en;q=0.9' \\
  -b '__session=eyJ123.abc.def; __client_uat=1715000000' \\
  -H 'origin: https://portal.example.com' \\
  -H 'priority: u=1, i' \\
  -H 'referer: https://other.example.com/login' \\
  -H 'sec-ch-ua: "Chromium";v="124"' \\
  -H 'sec-fetch-mode: cors' \\
  -H 'user-agent: Mozilla/5.0'`
  const parsedChrome = parseCurlOrHeaderInput(chromeCurl)
  assert.ok(parsedChrome)
  assert.equal(parsedChrome.origin, 'https://portal.example.com')
  assert.equal(parsedChrome.recommended?.authKind, 'cookie')
  assert.equal(parsedChrome.recommended?.secret, '__session=eyJ123.abc.def; __client_uat=1715000000')

  // 3. Chrome DevTools with $'...' ANSI-C cookie containing escaped single quotes
  const ansiCurl = `curl 'https://shop.example.com/orders' \\\n  -b $'sid=tok\\'123; theme=dark'`
  const parsedAnsi = parseCurlOrHeaderInput(ansiCurl)
  assert.ok(parsedAnsi)
  assert.equal(parsedAnsi.recommended?.authKind, 'cookie')
  assert.equal(parsedAnsi.recommended?.secret, "sid=tok'123; theme=dark")

  // 4. Firefox DevTools "Copy as cURL" with custom X-Api-Key buried after browser headers
  const firefoxCurl = `curl 'https://api.example.com/v2/items' \\
  -H 'User-Agent: Mozilla/5.0' \\
  -H 'Accept: application/json' \\
  -H 'Accept-Encoding: gzip, deflate, br' \\
  -H 'Sec-Fetch-Dest: empty' \\
  -H 'Sec-Fetch-Mode: cors' \\
  -H 'Sec-Fetch-Site: same-origin' \\
  -H 'X-Api-Key: kovo_live_secret_998877' \\
  --compressed`
  const parsedFirefox = parseCurlOrHeaderInput(firefoxCurl)
  assert.ok(parsedFirefox)
  assert.equal(parsedFirefox.origin, 'https://api.example.com')
  assert.equal(parsedFirefox.recommended?.authKind, 'header')
  assert.equal(parsedFirefox.recommended?.headerName, 'X-Api-Key')
  assert.equal(parsedFirefox.recommended?.secret, 'kovo_live_secret_998877')

  // 5. Chrome DevTools Bearer token with --header= syntax and Windows cmd ^ continuations
  const cmdCurl = `curl "https://api.example.com/graphql" ^\r\n  --header="Authorization: Bearer eyJtoken.part2.part3" ^\r\n  -H "sec-ch-ua: ^"Chromium^";v=^"124^""`
  const parsedCmd = parseCurlOrHeaderInput(cmdCurl)
  assert.ok(parsedCmd)
  assert.equal(parsedCmd.origin, 'https://api.example.com')
  assert.equal(parsedCmd.recommended?.authKind, 'bearer')
  assert.equal(parsedCmd.recommended?.secret, 'eyJtoken.part2.part3')

  // 6. Multiple -b / Cookie flags merge cleanly, and -b /path/to/jar.txt (no '=') is ignored
  const multiCookie = parseCurlOrHeaderInput(`curl --url https://app.example.com/ -b /tmp/cookies.txt -b 'a=1' --cookie='b=2'`)
  assert.ok(multiCookie)
  assert.equal(multiCookie.recommended?.authKind, 'cookie')
  assert.equal(multiCookie.recommended?.secret, 'a=1; b=2')
  assert.equal(multiCookie.origin, 'https://app.example.com')

  // 7. -u / --user synthesizes a Basic Authorization header (never silently dropped)
  const basic = parseCurlOrHeaderInput(`curl --user qa-user:qa-pass https://app.example.com/`)
  assert.equal(basic?.recommended?.headerName, 'Authorization')
  assert.equal(basic?.recommended?.secret, 'Basic cWEtdXNlcjpxYS1wYXNz')

  // 8. Non-auth leftovers (Firefox Alt-Used, W3C trace context) are never recommended as the persona secret
  const noise = parseCurlOrHeaderInput(
    `curl 'https://app.example.com/' -H 'Alt-Used: app.example.com' -H 'traceparent: 00-ab-cd-01' -H 'baggage: k=v'`,
  )
  assert.ok(noise)
  assert.equal(noise.origin, 'https://app.example.com')
  assert.equal(noise.recommended, undefined)
  assert.equal(parseCurlOrHeaderInput('Alt-Used: app.example.com')?.recommended, undefined)

  // 9. URLs / free text containing '=' never become a bare-cookie persona
  assert.equal(parseCurlOrHeaderInput('https://app.example.com/?next=/'), null)
  assert.equal(parseCurlOrHeaderInput('token is a=b c'), null)
  assert.equal(parseCurlOrHeaderInput('sid=tok==; theme=dark')?.recommended?.secret, 'sid=tok==; theme=dark')
})

// ---------------------------------------------------------------------------
// Wave A9d: Local-lab transport schemas & resolvePrimaryLabRepoDir + IAST wiring
// ---------------------------------------------------------------------------

test('A9d: addCandidate & importProjectSpec accept localhost under KOVO_ALLOW_LOCAL_LAB=1 while public projects stay strict, and resolvePrimaryLabRepoDir resolves <projectId>/<owner>/<repo>', t => {
  const prev = process.env.KOVO_ALLOW_LOCAL_LAB
  t.after(() => {
    if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prev
  })

  // Without KOVO_ALLOW_LOCAL_LAB=1, localhost is rejected at transport schema layer
  delete process.env.KOVO_ALLOW_LOCAL_LAB
  assert.equal(addCandidate.safeParse({ origin: 'http://localhost:3000', source: 'manual', thirdParty: false }).success, false)
  assert.equal(importProjectSpec.safeParse({
    requestId: randomUUID(),
    projectId: randomUUID(),
    name: 'OpenAPI',
    kind: 'openapi',
    origin: 'http://localhost:3000',
    content: 'openapi: 3.0.0',
  }).success, false)

  // With KOVO_ALLOW_LOCAL_LAB=1, transport schemas accept localhost
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const cand = addCandidate.parse({ origin: 'http://localhost:3000', source: 'manual', thirdParty: false })
  assert.equal(cand.origin, 'http://localhost:3000')
  const spec = importProjectSpec.parse({
    requestId: randomUUID(),
    projectId: randomUUID(),
    name: 'Local API',
    kind: 'openapi',
    origin: 'http://localhost:3000',
    content: 'openapi: 3.0.0',
  })
  assert.equal(spec.origin, 'http://localhost:3000')

  // Store remains authoritative: public projects STILL reject localhost while local-lab accepts it
  const dir = mkdtempSync(join(tmpdir(), 'kovo-a9d-store-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = openPrimedStore(dir)
  t.after(() => storage.close())

  const pubProj = storage.createProject({
    requestId: randomUUID(),
    name: 'Public Proj',
    seeds: ['https://app.example.com'],
    environment: 'public',
  })
  const labProj = storage.createProject({
    requestId: randomUUID(),
    name: 'Lab Proj',
    seeds: ['http://localhost:3000'],
    environment: 'local-lab',
  })

  assert.throws(() => storage.addProjectAsset({
    requestId: randomUUID(),
    projectId: pubProj.id,
    origin: 'http://localhost:3000',
    source: 'manual',
    thirdParty: false,
  }))
  const addedLab = storage.addProjectAsset({
    requestId: randomUUID(),
    projectId: labProj.id,
    origin: 'http://localhost:3001',
    source: 'manual',
    thirdParty: false,
  })
  assert.ok(addedLab.id)

  // resolvePrimaryLabRepoDir resolves <dataDir>/repos/<projectId>/<owner>/<repo>
  const baseRepoDir = join(dir, 'repos', labProj.id)
  assert.equal(resolvePrimaryLabRepoDir(dir, labProj.id), baseRepoDir)

  const repoA = join(baseRepoDir, 'acme', 'api-service')
  const repoB = join(baseRepoDir, 'acme', 'web-frontend')
  mkdirSync(repoA, { recursive: true })
  mkdirSync(repoB, { recursive: true })

  assert.equal(resolvePrimaryLabRepoDir(dir, labProj.id), repoA)
  assert.equal(resolvePrimaryLabRepoDir(dir, labProj.id, 'acme/web-frontend'), repoB)
  assert.equal(resolvePrimaryLabRepoDir(dir, labProj.id, 'web-frontend'), repoB)

  // Confirm startRunLabAction (body in src/server/app/rpc/lab.ts) uses resolvePrimaryLabRepoDir and no longer wires an IAST telemetryDir
  const actionsSrc = readFileSync(join(process.cwd(), 'src/server/app/rpc/lab.ts'), 'utf8')
  assert.match(actionsSrc, /resolvePrimaryLabRepoDir\(db\.directory,\s*project\.id,\s*project\.labConfig\.repo\)/)
  assert.doesNotMatch(actionsSrc, /telemetryDir/)
})

// ---------------------------------------------------------------------------
// Wave C: serve.ts bootstrap-url cleanup + /_kovo/auth/status, Verify sign-in, DNS limit
// ---------------------------------------------------------------------------

test('C1: serve.ts deletes bootstrap-url on bootstrap & rotate-session and serves GET /_kovo/auth/status', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c-serve-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const port = await availablePort()
  const publicOrigin = 'https://kovo.proxy.example'
  const local = createKovoLocalServer({
    app: { fetch: async () => new Response('ok') },
    directory: dir,
    port,
    publicOrigin,
  })
  local.server.listen(port, '127.0.0.1')
  await once(local.server, 'listening')
  t.after(async () => {
    local.server.closeAllConnections()
    await new Promise<void>(resolve => local.server.close(() => resolve()))
  })

  const origin = `http://127.0.0.1:${port}`
  const bootstrapUrlFile = join(dir, 'bootstrap-url')
  writeFileSync(bootstrapUrlFile, `${local.bootstrapUrl(origin)}\n`, { mode: 0o600 })
  assert.equal(existsSync(bootstrapUrlFile), true)

  // Unauthenticated GET /_kovo/auth/status -> 401
  const unauthStatus = await fetch(`${origin}/_kovo/auth/status`)
  assert.equal(unauthStatus.status, 401)

  // Consuming bootstrap deletes BOTH bootstrap and bootstrap-url
  const boot = await fetch(`${origin}/?bootstrap=${local.bootstrapSecret}`, { redirect: 'manual' })
  assert.equal(boot.status, 303)
  const cookie = (boot.headers.get('set-cookie') ?? '').split(';')[0]
  assert.equal(existsSync(join(dir, 'bootstrap')), false)
  assert.equal(existsSync(bootstrapUrlFile), false, 'bootstrap-url must be deleted on bootstrap consumption')

  // Authenticated GET /_kovo/auth/status on loopback reports loopbackOnly: true
  const statusRes = await fetch(`${origin}/_kovo/auth/status`, { headers: { Cookie: cookie } })
  assert.equal(statusRes.status, 200)
  const statusBody = await statusRes.json() as {
    authenticated: boolean
    origin: string
    loopbackOnly: boolean
    publicOriginConfigured: boolean
    activePairingLinks: number
  }
  assert.equal(statusBody.authenticated, true)
  assert.equal(statusBody.origin, origin)
  assert.equal(statusBody.loopbackOnly, true)
  assert.equal(statusBody.publicOriginConfigured, true)
  assert.equal(statusBody.activePairingLinks, 0)

  // Authenticated GET /_kovo/auth/status via HTTPS publicOrigin reports loopbackOnly: false
  const proxyStatus = await new Promise<{ status: number; body: string }>((resolve, reject) => {
    const req = httpRequest(
      { host: '127.0.0.1', port, method: 'GET', path: '/_kovo/auth/status', headers: { Host: 'kovo.proxy.example', Cookie: cookie } },
      res => {
        const chunks: Buffer[] = []
        res.on('data', c => chunks.push(Buffer.from(c)))
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }))
      },
    )
    req.on('error', reject)
    req.end()
  })
  assert.equal(proxyStatus.status, 200)
  const proxyParsed = JSON.parse(proxyStatus.body) as { loopbackOnly: boolean; origin: string }
  assert.equal(proxyParsed.loopbackOnly, false)
  assert.equal(proxyParsed.origin, publicOrigin)

  // Re-create bootstrap-url to verify rotate-session also deletes it and clears activePairingLinks
  writeFileSync(bootstrapUrlFile, 'stale-url\n', { mode: 0o600 })
  await fetch(`${origin}/_kovo/auth/pairing-link`, { method: 'POST', headers: { Origin: origin, Cookie: cookie } })
  const midStatus = await (await fetch(`${origin}/_kovo/auth/status`, { headers: { Cookie: cookie } })).json() as { activePairingLinks: number }
  assert.equal(midStatus.activePairingLinks, 1)

  const rot = await fetch(`${origin}/_kovo/auth/rotate-session`, { method: 'POST', headers: { Origin: origin, Cookie: cookie } })
  assert.equal(rot.status, 200)
  const newCookie = (rot.headers.get('set-cookie') ?? '').split(';')[0]
  assert.equal(existsSync(bootstrapUrlFile), false, 'bootstrap-url must be deleted on rotate-session')

  const afterRotStatus = await (await fetch(`${origin}/_kovo/auth/status`, { headers: { Cookie: newCookie } })).json() as { activePairingLinks: number }
  assert.equal(afterRotStatus.activePairingLinks, 0)

  // Confirm DevicesSessionModal queries /_kovo/auth/status and warns on loopback-only URLs
  const modalSrc = readFileSync(join(process.cwd(), 'src/components/settings/DevicesSessionModal.tsx'), 'utf8')
  assert.match(modalSrc, /\/_kovo\/auth\/status/)
  assert.match(modalSrc, /Loopback-only pairing URL/)
})

test('the link to a run works once, for 24 hours, also after a restart; every other link keeps 5 minutes', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-links-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = openPrimedStore(dir)
  t.after(() => storage.close())
  const project = storage.createProject({
    requestId: randomUUID(), name: 'app-a', seeds: ['https://app-a.example.com'], environment: 'public', includeSubdomains: false,
  })
  const newRunId = () => storage.createRun(newRun.parse({
    requestId: randomUUID(), projectId: project.id, goal: 'QA', capabilityTier: 1,
  })).id
  const [run, otherRun] = [newRunId(), newRunId()]
  const logged: string[] = []
  for (const name of ['log', 'warn', 'error'] as const) t.mock.method(console, name, (...said: unknown[]) => logged.push(said.join(' ')))

  const minute = 60_000
  const day = 24 * 60 * minute
  let clock = Date.parse('2026-12-30T09:00:00Z')
  const start = async () => {
    const { local, origin } = await listenOnFreePort(port => createKovoLocalServer({
      app: { fetch: () => new Response('ok') }, directory: dir, port, store: storage, now: () => clock,
    }))
    const stop = async () => {
      local.server.closeAllConnections()
      await new Promise<void>(done => local.server.close(() => done()))
    }
    return { local, origin, stop }
  }
  let kovo = await start()
  t.after(() => kovo.stop())
  const post = (path: string, body?: string) => fetch(`${kovo.origin}/_kovo/auth/${path}`, {
    method: 'POST', headers: { Origin: kovo.origin, Cookie: `kovo_local=${kovo.local.token}` }, ...(body === undefined ? {} : { body }),
  })
  const tokens: string[] = []
  const linkFor = async (purpose?: object) => {
    const res = await post('pairing-link', purpose && JSON.stringify(purpose))
    assert.equal(res.status, 200)
    const link = await res.json() as { url: string; expiresAt: string; ttlSeconds: number }
    const url = new URL(link.url)
    assert.deepEqual([url.pathname, [...url.searchParams.keys()]], ['/', ['bootstrap']], 'the address holds the token alone')
    const token = url.searchParams.get('bootstrap')!
    tokens.push(token)
    return { token, livesMs: Date.parse(link.expiresAt) - clock, ttlSeconds: link.ttlSeconds }
  }
  const forRun = (runId: string) => linkFor({ for: 'run', runId })
  const opens = async (token: string) =>
    (await fetch(`${kovo.origin}/runs/${run}?bootstrap=${token}`, { redirect: 'manual' })).status === 303
  const file = join(dir, 'run-links')

  // Nothing said, or a device: 5 minutes.
  for (const purpose of [undefined, { for: 'device' }]) {
    const { token, livesMs, ttlSeconds } = await linkFor(purpose)
    assert.deepEqual([livesMs, ttlSeconds], [5 * minute, 300])
    clock += 5 * minute
    assert.equal(await opens(token), false)
  }
  assert.equal(existsSync(file), false, 'only the links of runs are written down')

  // What is asked for wrongly gets no link.
  assert.equal((await post('pairing-link', JSON.stringify({ for: 'run', runId: randomUUID() }))).status, 404)
  for (const body of ['{', '{"for":"run"}', '{"for":"week"}', `{"runId":"${run}"}`])
    assert.equal((await post('pairing-link', body)).status, 400, body)

  // One open link per run, beside more device links than may be open, and after a restart.
  const first = await forRun(run)
  assert.deepEqual([first.livesMs, first.ttlSeconds], [day, 86_400])
  const devices: string[] = []
  for (let n = 0; n < 11; n++) devices.push((await linkFor()).token)
  const other = await forRun(otherRun)
  assert.notEqual(other.token, first.token)
  assert.equal(await opens(devices[0]!), false, 'the 11th device link ended the oldest')
  assert.equal(await opens(devices[1]!), true, 'a link to a run ended none')
  assert.equal(statSync(file).mode & 0o777, 0o600)
  await kovo.stop()
  kovo = await start()
  assert.equal(await opens(devices[2]!), false)
  clock += day - minute
  assert.deepEqual(await forRun(run), { ...first, livesMs: minute }, 'asked again: the same link, with what is left of its time')
  assert.equal(await opens(first.token), true, '23 h 59 min')
  assert.equal(await opens(first.token), false, 'once')
  assert.ok(!readFileSync(file, 'utf8').includes(first.token))
  clock += 2 * minute
  assert.equal(await opens(other.token), false, '24 h 1 min')
  assert.equal(existsSync(file), false)
  const second = await forRun(run)
  assert.ok(second.token !== first.token && second.livesMs === day, 'after it was used: a new one')

  // Signed out everywhere: neither this server nor the next one takes it.
  const oldToken = kovo.local.token
  assert.equal((await post('rotate-session')).status, 200)
  assert.notEqual(kovo.local.token, oldToken)
  assert.equal(existsSync(file), false)
  assert.equal(await opens(second.token), false)
  await kovo.stop()
  kovo = await start()
  assert.equal(await opens(second.token), false)

  // A file that others can read, or that is damaged, gives no link, and Kovo starts all the same.
  for (const spoil of [() => chmodSync(file, 0o644), () => writeFileSync(file, readFileSync(file, 'utf8').slice(1))]) {
    const { token } = await forRun(run)
    await kovo.stop()
    spoil()
    kovo = await start()
    assert.equal(existsSync(file), false)
    assert.equal(await opens(token), false)
  }
  assert.equal(logged.filter(line => line.includes(file)).length, 2)
  for (const token of tokens) assert.ok(!logged.join('\n').includes(token), 'no link in a log')
})

test('C2: testPersonaAuth flags identical 200 SPA shells as inconclusive and follows 1 same-origin 302 redirect', async t => {
  const prev = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prev
  })

  const server = createServer((req, res) => {
    const url = req.url ?? '/'
    const cookie = req.headers.cookie ?? ''
    const isAuthed = cookie.includes('sid=valid_session_99')

    // Case 1: Identical public SPA shell regardless of auth
    if (url === '/spa') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end('<!doctype html><html><body><div id="app"></div><script src="/bundle.js"></script></body></html>')
      return
    }
    // Case 2: Same-origin redirect: authed -> /dashboard (200), anon -> /login (302)
    if (url === '/start') {
      res.writeHead(302, { location: isAuthed ? '/dashboard' : '/login' })
      res.end()
      return
    }
    if (url === '/dashboard') {
      if (!isAuthed) {
        res.writeHead(401, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'unauthorized' }))
        return
      }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end('<html><body>Welcome Alice to your Dashboard</body></html>')
      return
    }
    // Case 3: Cross-origin redirect must NOT be followed
    if (url === '/sso') {
      res.writeHead(302, { location: 'https://idp.external.example/login' })
      res.end()
      return
    }
    res.writeHead(404)
    res.end('not found')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => { await new Promise<void>(resolve => server.close(() => resolve())) })
  const addr = server.address()
  assert.ok(addr && typeof addr !== 'string')
  const origin = `http://127.0.0.1:${addr.port}`

  const dir = mkdtempSync(join(tmpdir(), 'kovo-c-verify-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = openPrimedStore(dir)
  t.after(() => storage.close())

  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Verify Sign-in Project',
    seeds: [origin],
    environment: 'local-lab',
  })
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'alice',
    roleLabel: 'Member',
    originAllowlist: [origin],
    authKind: 'cookie',
    secret: 'sid=valid_session_99',
    canaryMarkers: [],
  })

  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })

  // 1. Identical 200 SPA shell -> inconclusive (NOT false-green!)
  const spaRes = await testPersonaAuth(storage, broker, { projectId, personaId: persona.id, origin, path: '/spa' })
  assert.equal(spaRes.ok, false)
  assert.equal(spaRes.outcome, 'inconclusive')
  assert.equal(spaRes.status, 200)
  assert.match(spaRes.authHint, /Inconclusive.*identical HTTP 200/i)

  // 2. Same-origin 302 -> /dashboard followed 1 hop and confirmed against anon 302 -> /login
  const dashRes = await testPersonaAuth(storage, broker, { projectId, personaId: persona.id, origin, path: '/start' })
  assert.equal(dashRes.ok, true)
  assert.equal(dashRes.outcome, 'ok')
  assert.equal(dashRes.status, 200)
  assert.equal(dashRes.path, '/dashboard')
  assert.match(dashRes.authHint, /redirect -> \/dashboard/)
  assert.match(dashRes.authHint, /diff vs anonymous/i)

  // 3. Cross-origin 302 is NOT followed
  const ssoRes = await testPersonaAuth(storage, broker, { projectId, personaId: persona.id, origin, path: '/sso' })
  assert.equal(ssoRes.ok, false)
  assert.equal(ssoRes.status, 302)
  assert.match(ssoRes.authHint, /redirect -> https:\/\/idp\.external\.example\/login/)
})

test('C3: DNS export size limit errors report 4 MiB (maxDnsExportBytes) and preview copy clarifies Needs approval', () => {
  // 200 KiB valid zone (> old 128 KiB text, < 4 MiB limit) succeeds
  const lines = ['$ORIGIN example.com.']
  for (let i = 0; i < 6_000; i += 1) {
    lines.push(`h${i} 300 IN A 93.184.216.34`)
  }
  const bigValid = lines.join('\n')
  assert.ok(Buffer.byteLength(bigValid) > 128 * 1024)
  assert.ok(Buffer.byteLength(bigValid) < maxDnsExportBytes)
  const parsed = parseDnsInventory('example.com', bigValid)
  assert.equal(parsed.candidates.length, 6_000)

  // > 4 MiB document fails with "4 MiB" (never "128 KiB")
  const oversized = 'a'.repeat(maxDnsExportBytes + 1)
  assert.throws(
    () => parseDnsInventory('example.com', oversized),
    err => err instanceof Error && /4 MiB/.test(err.message) && !/128 KiB/.test(err.message),
  )

  const uiSrc = readFileSync(join(process.cwd(), 'src/components/dns-inventory-import.tsx'), 'utf8')
  assert.ok(!uiSrc.includes('128 KiB'), 'dns-inventory-import.tsx must not reference stale 128 KiB limit')
  assert.match(uiSrc, /Needs approval/)
  assert.match(uiSrc, /all listed hosts/)
})

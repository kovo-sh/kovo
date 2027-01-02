/**
 * The secrets of a login the run makes are hidden in the text sent to the model, in the target's log lines and in the stored
 * transcript, whether the login came before the run's list of secrets was built or after it.
 *
 * Real store, broker, custody, run session, turn driver and log reader. Only the outside is scripted: the app's sign-in, the
 * model provider's `fetch`, and the `docker` program that prints the app's log.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  disposePrincipalCustodyStore,
  getOrCreatePrincipalCustodyStore,
  getPrincipalCustodyStore,
} from '../src/server/boundary/custody/principal.ts'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault.ts'
import { ok } from '../src/server/core/fx/result.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { buildV9LiveSeam } from '../src/server/engine/live-adapters.ts'
import { createV9DurableTranscriptWriter } from '../src/server/engine/live-transcript-writer.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { billingProvider, profile } from './helpers/billing-provider.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { holdEnv } from './helpers/env-hold.ts'
import { patchRunWithLab, startHeldPatch } from './helpers/held-patch-run.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { realGrant } from './helpers/real-grant.ts'
import { mountSourceRepo, sourceDirOf } from './helpers/source-repo.ts'

const SEALED_BEFORE = 'qa_sealed_before_4f1c9d27ab'
const FIRST_TOKEN = 'qa_first_login_81be3390cd'
const OWN_TOKEN = 'qa_round_login_5d7720e1fa'
const OWN_REFRESH = 'qa_round_refresh_c04b6e9912'
const RENEWED_TOKEN = 'qa_renewed_login_37aa58d0be'
const jwtPart = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
/** A token of the account `holder`: the run only takes over a replacement that names the same account. */
const holderToken = (id: string) =>
  `${jwtPart({ alg: 'HS256', typ: 'JWT' })}.${jwtPart({ sub: 'holder', jti: id })}.${jwtPart(`sig-${id}-4c1b7720`)}`
const HOLDER_TOKEN = holderToken('one')
const REPLACED_TOKEN = holderToken('two')
const PLAIN = 'order 1207 was shipped'

/** A `docker` program with one container: it publishes `port` and prints what `app.log` holds. */
function writeDocker(dir: string, port: string): void {
  const ports = { '8080/tcp': [{ HostIp: '127.0.0.1', HostPort: port }] }
  const shim = `#!${process.execPath}
const fs = require('node:fs')
const a = process.argv.slice(2)
const out = text => { process.stdout.write(text); process.exit(0) }
if (a[0] === 'ps') out('web-1\\n')
if (a[0] === 'inspect') {
  const fmt = a[a.indexOf('--format') + 1]
  if (fmt.includes('LogConfig')) out('json-file\\n')
  if (fmt === '{{json .Mounts}}' || fmt === '{{json .Config.Env}}') out('[]\\n')
  if (fmt.startsWith('[{{json .ID}},{{json .NetworkSettings.Ports}}'))
    out(JSON.stringify(['web-1', ${JSON.stringify(ports)}, { 'com.docker.compose.project': 'app-a' }]) + '\\n')
  if (fmt.startsWith('[{{json .Name}}')) out(JSON.stringify(['/web-1', [], '/', [], null]) + '\\n')
}
if (a[0] === 'logs')
  out(fs.readFileSync(${JSON.stringify(join(dir, 'app.log'))}, 'utf8').split('\\n')
    .map(line => new Date(Date.now() - 1000).toISOString() + ' ' + line + '\\n').join(''))
out('')
`
  writeFileSync(join(dir, 'docker'), shim)
  chmodSync(join(dir, 'docker'), 0o755)
}

const bearerSession = (value: string): MintedPersonaSession => ({
  ...{ headerType: 'bearer', value, adapterUsed: 'json' },
})

/** A run session on a loopback app, opened after one secret was sealed in the run's vault. */
async function openScan(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-login-secrets-'))
  let live = HOLDER_TOKEN
  const app = await listenDisposable(t, (req, res) => {
    const token = req.headers.authorization?.replace('Bearer ', '') ?? ''
    const isHolder = token.startsWith('eyJ')
    const isLive = token !== '' && (!isHolder || token === live)
    const replaces = isLive && isHolder && req.method === 'POST'
    if (replaces) live = REPLACED_TOKEN
    res.writeHead(isLive ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify(replaces ? { token: live } : { ok: isLive }))
  })
  writeDocker(dir, new URL(app.origin).port)
  const env = holdEnv({
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_LAB_STATE_DIR: join(dir, 'lab-state'),
    DOCKER_HOST: 'unix:///nonexistent/kovo-test-docker.sock',
    PATH: `${dir}:${process.env.PATH ?? ''}`,
  })
  const open: { session: ReturnType<typeof openRunSession> | null } = { session: null }
  const after: TestContext['after'] = (close, options) =>
    t.after(async context => {
      try {
        await open.session?.dispose()
      } finally {
        await close?.(context, () => {})
        env[Symbol.dispose]()
        rmSync(dir, { recursive: true, force: true })
      }
    }, options)
  const granted = realGrant(
    { after },
    {
      origins: [app.origin],
      personas: [
        {
          ...{ handle: 'member', tenantRef: 'tenant-a', authKind: 'login' },
          signedIn: { cookies: [], headers: { Authorization: `Bearer ${FIRST_TOKEN}` } },
        },
        {
          ...{ handle: 'holder', tenantRef: 'tenant-a', authKind: 'bearer' },
          secret: HOLDER_TOKEN,
        },
      ],
    },
  )
  const { graph, run, broker, stored } = granted
  mountSourceRepo(stored.store.directory, stored.projectId)
  graph.personaAuth.sessions.register(
    'member',
    {
      session: bearerSession(FIRST_TOKEN),
      allowlist: [app.origin],
      refresh: async () => ok(bearerSession(RENEWED_TOKEN)),
    },
    run.id,
  )
  broker.setMintIsolatedSession(async () =>
    mintedLogin({
      headers: { Authorization: `Bearer ${OWN_TOKEN}` },
      loginResponseValues: [OWN_REFRESH],
    }),
  )
  getOrCreatePrincipalCustodyStore(run.id).vault.seal({
    ...{ hopReceiptId: '1', slot: 'token', rawValue: SEALED_BEFORE },
  })

  const sent: string[] = []
  const provider = billingProvider(() => ({ kind: 'served', shareOfMost: 0 }))
  const fetchSeam: typeof fetch = (input, init) => {
    sent.push(String(init?.body))
    return provider.seams.fetch(input, init)
  }
  const session = openRunSession(
    {
      ...graph,
      profiles: [profile()],
      config: { ...graph.config, providerSeams: { fetch: fetchSeam } },
    },
    run,
    { kind: 'llm', worker: { title: 'Scan', objective: 'Scan the target' } },
    sourceDirOf(graph.storage, run.id),
  )
  open.session = session
  const seam = buildV9LiveSeam(session)
  const { transcript, v9Llm, v9TargetLogs } = seam
  assert.ok(transcript?.directory && transcript.sessionId && v9Llm)
  assert.ok(v9TargetLogs.kind === 'bound')
  const writer = createV9DurableTranscriptWriter({
    ...{ directory: transcript.directory, sessionId: transcript.sessionId },
    secrets: transcript.secrets ?? [],
  })
  t.after(() => writer.close())

  /** What each place shows of `text`. */
  const shown = async (text: string) => {
    const request = {
      ...{ asset: { assetId: 'a' }, branchId: 'lead', turn: 0, toolNames: [], role: 'tactical' },
      messages: [
        { role: 'system', content: 'Verify the operation.' },
        { role: 'user', content: text },
      ],
    } as unknown as Option7TurnRequest
    sent.length = 0
    await v9Llm.turnDriver(request)
    assert.ok(sent.length > 0, 'the turn reached the model provider')
    writeFileSync(join(dir, 'app.log'), text)
    const log = await v9TargetLogs.reader.read({ source: 'server' })
    assert.ok(log.available, JSON.stringify(log))
    const entry = { callId: 'c1', tool: 'bash', arguments: { command: text }, result: text }
    writer.recordTurn({
      ...{ assetId: 'a', branchId: 'lead', turn: 1, turnsExecuted: 1, text },
      entries: [entry as never],
    })
    await writer.flush()
    const folder = join(transcript.directory, 'agent-sessions')
    const stored = readdirSync(folder)
      .filter(name => name.startsWith(transcript.sessionId))
      .map(name => readFileSync(join(folder, name), 'latin1'))
    return { model: sent.join('\n'), log: log.lines.join('\n'), transcript: stored.join('\n') }
  }
  const signInForRound = () =>
    broker.executeHttp(
      {
        ...{ origin: app.origin, method: 'GET', pathAndQuery: '/api/orders', persona: 'member' },
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        ...{ runId: run.id, assignmentId: session.assignment.id, scopeRevision: run.scopeRevision },
        ...{ sessionGroupRole: 'control', session: 'own' },
      },
      session.grant,
      AbortSignal.timeout(5_000),
    )
  const sendAsHolder = (method: 'GET' | 'POST', pathAndQuery: string) =>
    broker.executeHttp(
      {
        ...{ origin: app.origin, method, pathAndQuery, persona: 'holder' },
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        ...{ runId: run.id, assignmentId: session.assignment.id, scopeRevision: run.scopeRevision },
        ...(method === 'POST'
          ? { body: '{}', headers: { 'content-type': 'application/json' } }
          : {}),
      },
      { ...session.grant, isStateChangeApproved: () => ({ kind: 'approved' }) },
      AbortSignal.timeout(5_000),
    )
  return { graph, run, shown, signInForRound, sendAsHolder }
}

const assertHidden = (
  places: Readonly<Record<string, string>>,
  secrets: readonly string[],
): void => {
  for (const [place, text] of Object.entries(places)) {
    assert.ok(text.includes(PLAIN), `${place} keeps ordinary text`)
    for (const secret of secrets)
      assert.equal(text.includes(secret), false, `${place} shows ${secret}`)
  }
}

test('a secret is hidden whether its login came before or after the session built its list', async t => {
  const scan = await openScan(t)
  assertHidden(await scan.shown(`${PLAIN} ${SEALED_BEFORE} ${FIRST_TOKEN}`), [
    SEALED_BEFORE,
    FIRST_TOKEN,
  ])

  const answer = await scan.signInForRound()
  assert.equal(answer.status, 200)
  assertHidden(await scan.shown(`${PLAIN} ${OWN_TOKEN} ${OWN_REFRESH}`), [OWN_TOKEN, OWN_REFRESH])

  const renewed = await scan.graph.personaAuth.sessions.refresh(
    'member',
    { kind: 'forced_remint', reason: 'state_restore_invalidation' },
    scan.run.id,
  )
  assert.equal(renewed, 'refreshed')
  assertHidden(await scan.shown(`${PLAIN} ${RENEWED_TOKEN} ${FIRST_TOKEN}`), [
    RENEWED_TOKEN,
    FIRST_TOKEN,
  ])
})

test('a token the app issued in place of an old one is hidden once the run uses it', async t => {
  const scan = await openScan(t)
  assert.equal((await scan.sendAsHolder('GET', '/api/me')).status, 200)
  assert.equal((await scan.sendAsHolder('POST', '/api/token/replace')).status, 200)
  const healed = await scan.sendAsHolder('GET', '/api/orders')
  assert.equal(healed.status, 200, 'the run goes on with the new token')
  // Written without its own label, so that no pattern for credentials hides it by its shape.
  const signature = REPLACED_TOKEN.split('.').at(-1)!
  assertHidden(await scan.shown(`${PLAIN} ${REPLACED_TOKEN}`), [REPLACED_TOKEN, signature])
  const list = getPrincipalCustodyStore(scan.run.id)?.scrubDescriptors() ?? []
  assert.ok(list.some(({ value }) => value === REPLACED_TOKEN))
})

test('a login made while the patch author works is hidden in the saved patch', async t => {
  const ctx = await patchRunWithLab(
    t,
    { status: 'complete', phase: 'complete' },
    `=> a === b /* ${OWN_TOKEN} */`,
  )
  const { outcome } = await startHeldPatch(ctx)
  const custody = getPrincipalCustodyStore(ctx.runId)
  assert.ok(custody)
  custody.registerIsolatedSession({
    ...{ sessionKey: 'control:own', personaHandle: 'member', origin: ctx.origin },
    ...{ headers: { Authorization: `Bearer ${OWN_TOKEN}` }, loginObserved: [] },
  })
  ctx.model.release()
  const { patch, error } = await outcome
  assert.equal(error, null)
  const saved = JSON.stringify(patch)
  assert.ok(saved.includes('[redacted:principal:member:'), saved)
  assert.equal(saved.includes(OWN_TOKEN), false)
})

test('a list stops growing once its user is done with it', t => {
  const custody = getOrCreatePrincipalCustodyStore('run-list-ends')
  t.after(() => disposePrincipalCustodyStore('run-list-ends'))
  const login = (token: string) =>
    custody.registerIsolatedSession({
      ...{ sessionKey: token, personaHandle: 'member', origin: 'https://app-a.example.test' },
      ...{ headers: { Authorization: `Bearer ${token}` }, loginObserved: [] },
    })
  const list: Parameters<typeof custody.keepCurrent>[0] = []
  const stop = custody.keepCurrent(list)
  login(OWN_TOKEN)
  assert.ok(list.some(({ value }) => value === OWN_TOKEN))
  const held = list.length
  stop()
  login(RENEWED_TOKEN)
  assert.equal(list.length, held)
})

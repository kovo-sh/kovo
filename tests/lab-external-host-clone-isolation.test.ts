/**
 * What a snapshot-fork clone sends its own copy of the lab's external services never reaches the lab's: not the sign-in
 * provider, not its issuance ledger, not the saved state file. And a request or mail over the capture budget is a gap of
 * exactly the sensor that missed it. Real sockets and files, no mocks.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, watch, writeFileSync } from 'node:fs'
import { request } from 'node:http'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { labIdpConfigSchema } from '../src/server/runtime/lab/lab-idp-config.ts'
import { vmCloneListener } from '../src/server/runtime/lab/lab-proxy-egress-sink.ts'

const ISSUER_HOST = 'mock-idp:8080'
const TENANT = 'app-a.eu.auth0.com'
const REDIRECT = 'http://app-a-web:3000/cb'
const SUB = 'ada@app-a.test'
const BUDGET = 64 * 1024
const CLIENT = { client_id: 'web', client_secret: 's-1' }
const KINDS = ['webhook_delivery', 'smtp_delivery'] as const

interface Sent {
  readonly method?: string
  readonly host?: string
  readonly form?: Record<string, string>
  readonly body?: string
  readonly chunked?: boolean
}
interface Answer {
  readonly status: number
  readonly location: string
  readonly body: string
}

function ask(socketPath: string, path: string, sent: Sent = {}): Promise<Answer> {
  const body = sent.form ? new URLSearchParams(sent.form).toString() : (sent.body ?? '')
  const { method = body === '' ? 'GET' : 'POST', host = ISSUER_HOST } = sent
  const length = sent.chunked
    ? { 'transfer-encoding': 'chunked' }
    : { 'content-length': Buffer.byteLength(body) }
  return new Promise((resolve, reject) => {
    const req = request(
      { socketPath, path, method, headers: { host, connection: 'close', ...length } },
      res => {
        let text = ''
        res.on('data', chunk => (text += String(chunk)))
        res.on('error', reject)
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            location: res.headers.location ?? '',
            body: text,
          }),
        )
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

/** Sends the whole session at once and reads until the server closes. */
async function smtp(socketPath: string, from: string, text: string): Promise<string> {
  const lines = ['EHLO app', `MAIL FROM:<app@app-a.test>${from}`, 'RCPT TO:<ada@app-a.test>']
  const socket = connect(socketPath)
  socket.write([...lines, 'DATA', 'Subject: hi', '', text, '.', 'QUIT', ''].join('\r\n'))
  return String(Buffer.concat(await socket.toArray()))
}

const listenerOf = (forkId: string) =>
  vmCloneListener({ runId: 'run-a', vm: { kind: 'copy', forkId: labForkIds.of(forkId) } })

async function open(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kci-'))
  const statePath = join(dir, 'ext-host-state.json')
  const host = await LabExternalServicesHost.create(
    { issuer: `http://${ISSUER_HOST}`, tokenLifetimeSec: 300, captureBudgetBytes: BUDGET },
    { statePath, socketDir: dir, loopback: 'disabled', nowMs: Date.now },
  )
  /** Closed in turn before the directory goes: the state file is written once more at each close. */
  const hosts = [host]
  t.after(async () => {
    for (const each of hosts) await each.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const endpoints = await host.start()
  const clone = (forkId: string) => {
    const at = (service: string): string => join(dir, `${forkId}-${service}.sock`)
    const sockets = { oidc: at('oidc'), smtp: at('smtp'), http: at('http') }
    return host
      .openCloneScope(listenerOf(forkId), sockets)
      .then(scope => ({ scope, sockets }))
  }
  return { host, hosts, dir, statePath, endpoints, clone }
}

/** The plain issuer's client and account, as a seed recipe registers them. */
function register(host: LabExternalServicesHost): void {
  const { client_id: clientId, client_secret: clientSecret } = CLIENT
  host.oidc.upsertClient({ clientId, clientSecret, redirectUris: [REDIRECT] })
  host.oidc.upsertSubject(SUB, { email: SUB, email_verified: false })
}

const authorizePath = `/authorize?${new URLSearchParams({
  ...{ client_id: CLIENT.client_id, redirect_uri: REDIRECT, response_type: 'code' },
  ...{ scope: 'openid email', login_hint: SUB },
})}`
const codeAt = async (socket: string): Promise<string> =>
  new URL((await ask(socket, authorizePath)).location).searchParams.get('code') ??
  assert.fail('no code')
const exchange = (code: string) => ({
  form: { ...CLIENT, grant_type: 'authorization_code', redirect_uri: REDIRECT, code },
})

/** Captures console.warn for the test. */
function warnings(t: TestContext): string[] {
  const lines: string[] = []
  t.mock.method(console, 'warn', (line: string) => void lines.push(line))
  return lines
}

test('sign-in, mail and webhooks of a clone leave the lab’s ledger, grants and state file as they were', async t => {
  const { host, dir, statePath, endpoints, clone } = await open(t)
  register(host)
  const before = await codeAt(endpoints.oidc.socketPath)
  await host.persist()
  host.persistOnChange(err => assert.fail(String(err)))
  const [file, provider] = [readFileSync(statePath), host.oidc.snapshot()]
  const writes: string[] = []
  const watcher = watch(dir, (_event, name) => {
    if (String(name).endsWith('.tmp')) writes.push(String(name))
  })
  t.after(() => watcher.close())
  const [a, b] = [await clone('f1'), await clone('f2')]

  // A code the lab gave out before the clone opened is good there; a new one is recorded there.
  const first = await ask(a.sockets.oidc, '/token', exchange(before))
  assert.equal(first.status, 200, first.body)
  const own = await codeAt(a.sockets.oidc)
  assert.equal((await ask(a.sockets.oidc, '/token', exchange(own))).status, 200)
  assert.match(await smtp(a.sockets.smtp, '', 'hello'), /250 2\.0\.0 Ok: queued/)
  const hook = { host: 'hooks.app-a.test', body: '{}' }
  assert.equal((await ask(a.sockets.http, '/sink/hook', hook)).status, 200)
  assert.equal((await ask(a.sockets.oidc, '/authorize%', { host: '' })).status, 404)

  assert.deepEqual(host.oidc.snapshot(), provider)
  assert.deepEqual(readFileSync(statePath), file)
  assert.deepEqual(writes, [], 'no save was even started')

  // The clone's own plane has its issuances after the lab's, in one unbroken order; its sibling's has none of them.
  const ledgerOf = ({ scope }: typeof a) => {
    const read = scope.oidc.read(scope.oidc.signedSnapshot())
    return read.kind === 'admitted' ? read.ledger.records.map(r => r.kind) : assert.fail(read.code)
  }
  const tokens = ['access_token', 'id_token']
  assert.deepEqual(ledgerOf(a), ['code', ...tokens, 'code', ...tokens])
  assert.deepEqual(ledgerOf(b), ['code'])
  assert.equal((await ask(b.sockets.oidc, '/token', exchange(own))).status, 400)
  // Used in the clone, still unused in the lab, which now does save.
  assert.equal((await ask(endpoints.oidc.socketPath, '/token', exchange(before))).status, 200)
  await host.close()
  assert.notDeepEqual(readFileSync(statePath), file)
})

test('a clone ends a renewal token of a vendor whose users no app can change: the lab’s lives on', async t => {
  const { host, hosts, dir, statePath } = await open(t)
  const [clientId, clientSecret] = [CLIENT.client_id, CLIENT.client_secret]
  const client = { clientId, clientSecret, redirectUris: [REDIRECT] }
  const settings = { id: 'auth0|ada', permissions: [], emailVerified: true }
  const account = {
    email: SUB,
    password: 'lab-ada-1',
    name: 'Ada',
    roles: [],
    groups: [],
    hd: null,
  }
  host.applySignIn(
    labIdpConfigSchema.parse({
      providers: [
        {
          ...{ kind: 'auth0', domain: TENANT, apis: [], defaultAudience: null, clients: [client] },
          ...{ claimNames: { roles: null, groups: null }, accounts: [{ email: SUB, ...settings }] },
        },
      ],
      accounts: [account],
      claimNames: { roles: 'roles', groups: 'groups' },
    }),
  )
  await host.persist()
  // The state file is where a saved renewal token is, so one is put there and loaded, as a restart does.
  const state = JSON.parse(readFileSync(statePath, 'utf8'))
  state.signIn.vendors[0].state.grants.push({
    ...{ kind: 'refresh', token: 'rt-1', clientId, sub: settings.id },
    ...{ scope: 'openid offline_access', consent: { kind: 'legacy_hint', persona: null } },
  })
  await host.close()
  writeFileSync(statePath, JSON.stringify(state), { mode: 0o600 })
  const runtime = { statePath, socketDir: dir, loopback: 'disabled', nowMs: Date.now } as const
  const again = await LabExternalServicesHost.load(runtime)
  hosts.push(again)
  const lab = (await again.start()).oidc.socketPath
  const ledger = again.oidc.snapshotIssuanceLedger()
  const sockets = { oidc: join(dir, 'c-o'), smtp: join(dir, 'c-s'), http: join(dir, 'c-h') }
  await again.openCloneScope(listenerOf('f1'), sockets)
  const renew = (at: string) => {
    const form = { ...CLIENT, grant_type: 'refresh_token', refresh_token: 'rt-1' }
    return ask(at, '/oauth/token', { host: TENANT, form }).then(({ status }) => status)
  }
  assert.equal(await renew(sockets.oidc), 200)
  const revoke = { host: TENANT, form: { ...CLIENT, token: 'rt-1' } }
  assert.equal((await ask(sockets.oidc, '/oauth/revoke', revoke)).status, 200)
  assert.equal(await renew(sockets.oidc), 400)
  assert.deepEqual(again.oidc.snapshotIssuanceLedger(), ledger)
  assert.equal(await renew(lab), 200)
})

test('an oversize webhook truncates only the webhook sensor, an oversize sign-in request neither', async t => {
  const { host, endpoints, clone } = await open(t)
  const warned = warnings(t)
  const { scope, sockets } = await clone('f1')
  const big = 'x'.repeat(BUDGET + 1)
  const lab = { sensors: host.sensors, http: host.http, at: endpoints }
  const statuses = ({ sensors }: Pick<typeof lab, 'sensors'>) => KINDS.map(k => sensors.status(k))

  for (const chunked of [false, true]) {
    for (const at of [sockets.oidc, endpoints.oidc.socketPath])
      assert.equal((await ask(at, '/token', { body: big, chunked })).status, 413)
  }
  for (const plane of [scope, lab]) {
    assert.deepEqual(statuses(plane), ['complete', 'complete'])
    assert.equal(plane.http.telemetry().rejectedOversize, 0)
  }
  assert.equal(host.faults().oidc.count, 2, 'only the lab’s own two')

  assert.equal((await ask(sockets.http, '/sink/hook', { body: big })).status, 413)
  assert.deepEqual(statuses(scope), ['truncated', 'complete'])
  assert.deepEqual(statuses(lab), ['complete', 'complete'], 'a clone’s gap is its own')
  // The body alone fits; with the request line and headers it does not.
  const full = { body: 'x'.repeat(BUDGET) }
  assert.equal((await ask(endpoints.http.socketPath, '/sink/hook', full)).status, 413)
  assert.deepEqual(statuses(lab), ['truncated', 'complete'])

  assert.deepEqual(warned, [])
  await scope.close()
  await scope.close()
  await host.close()
  await host.close()
  assert.equal(warned.length, 2, 'one line for the clone and one for the lab')
  assert.match(warned[0]!, /faults of vm-fork:f1: \{"oidc":\{"count":2,.*\(413\)"\}\}$/)
  assert.match(warned[1]!, /faults of the lab: \{"oidc":\{"count":2,/)
})

test('a mail refused with 552 truncates only the mail sensor, by its size or by the size it declares', async t => {
  const { host, clone } = await open(t)
  const big = Array.from({ length: BUDGET / 64 + 1 }, () => 'x'.repeat(62)).join('\r\n')
  for (const [forkId, from, text] of [
    ['f1', '', big],
    ['f2', ` SIZE=${BUDGET + 1}`, 'hi'],
  ] as const) {
    const { scope, sockets } = await clone(forkId)
    assert.match(await smtp(sockets.smtp, from, text), /^552 /m)
    assert.deepEqual(
      KINDS.map(k => scope.sensors.status(k)),
      ['complete', 'truncated'],
    )
  }
  assert.equal(host.sensors.status('smtp_delivery'), 'complete')
  // A mail of Kovo's own sign-in service has no session to refuse it.
  assert.equal(host.smtp.deliver({ from: 'a@b.test', to: SUB, subject: 's', text: big }), null)
  assert.equal(host.sensors.status('smtp_delivery'), 'truncated')
})

/**
 * Kovo Pro license, GitHub team sign-in, roles and audit log, driven through the real local server
 * (`createKovoLocalServer`) and the real RPC handlers. Only GitHub is faked, by a loopback HTTP server.
 */
import assert from 'node:assert/strict'
import { generateKeyPairSync, randomUUID } from 'node:crypto'
import type { KeyObject } from 'node:crypto'
import { once } from 'node:events'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { newRun } from '../src/domain.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import {
  activateLicense,
  licenseAllows,
  readLicense,
  verifyLicenseKey,
} from '../src/server/license.ts'
import { actionContext } from '../src/server/app/action-context.ts'
import {
  accessDenial,
  requestOperation,
  SERVER_FUNCTION_PERMISSIONS,
  serverFunctionId,
} from '../src/server/app/rbac.ts'
import { githubRpc } from '../src/server/app/rpc/github.ts'
import { proLicenseTeamRpc } from '../src/server/app/rpc/pro-license-team.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import { installTeamAuthTables } from '../src/server/storage/store-facade-migrations-team.ts'
import { Store, store as defaultStore } from '../src/server/store.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { licensePublicKeys, mintLicense } from './helpers/license-keys.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const DAY = 86_400
const NOW = 1_800_000_000
const stranger = generateKeyPairSync('ed25519')
const publicKeys = licensePublicKeys
const mint = (claims: Record<string, unknown> = {}, key?: KeyObject) =>
  mintLicense(NOW, claims, key)

function tempStore(t: TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pro-'))
  const store = openPrimedStore(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

describe('license keys', () => {
  const at = (nowSec: number) => ({ publicKeys, nowSec })
  const code = (token: string) => {
    const result = verifyLicenseKey(token, at(NOW))
    return result.kind === 'invalid' ? result.code : result.kind
  }

  test('a signed key verifies, warns in its last 7 days and expires exactly at exp', () => {
    const token = mint()
    const exp = NOW + 30 * DAY
    const state = (nowSec: number) => {
      const result = verifyLicenseKey(token, at(nowSec))
      return result.kind === 'active' ? `active:${result.expiringSoon}` : result.kind
    }
    assert.equal(state(exp - 7 * DAY - 1), 'active:false')
    assert.equal(state(exp - 7 * DAY), 'active:true')
    assert.equal(state(exp - 1), 'active:true')
    assert.equal(state(exp), 'expired')
  })

  test('forged, altered, unknown-kid and malformed keys are refused with a typed code', () => {
    assert.equal(code(mint({}, stranger.privateKey)), 'bad_signature')
    const [prefix, , signature] = mint().split('.')
    const altered = mint({ exp: NOW + 9000 * DAY }).split('.')[1]
    assert.equal(code([prefix, altered, signature].join('.')), 'bad_signature')
    assert.equal(code(mint({ kid: 'k9' })), 'unknown_kid')
    assert.equal(code(mint({ kid: 'constructor' })), 'unknown_kid')
    assert.equal(code(mint({ exp: NOW - 2 * DAY })), 'malformed')
    assert.equal(code(`${mint()}=`), 'malformed')
    for (const junk of [
      '',
      'kovo_lic_v1',
      'kovo_lic_v1.e30',
      'kovo_lic_v2.e30.e30',
      `${mint()}.x`,
    ]) {
      assert.equal(code(junk), 'malformed')
    }
  })

  test('the pinned production key table does not accept a key signed by anyone else', () => {
    assert.equal(verifyLicenseKey(mint(), { nowSec: NOW }).kind, 'invalid')
  })

  test('a key issued with the retired scheduler and Slack features stays valid, and they unlock nothing', () => {
    const license = verifyLicenseKey(
      mint({ features: ['team_auth', 'scheduler', 'slack_alerts'] }),
      at(NOW),
    )
    assert.equal(license.kind, 'active')
    assert.deepEqual(license.kind === 'active' ? license.claims.features : null, ['team_auth'])
  })

  test('a bad or expired key never replaces a working one, and a renewal does', t => {
    const db = tempStore(t)
    assert.deepEqual(readLicense(db, at(NOW)), { kind: 'oss' })
    activateLicense(db, mint(), at(NOW))
    assert.equal(activateLicense(db, mint({}, stranger.privateKey), at(NOW)).kind, 'invalid')
    assert.throws(() => activateLicense(db, mint({ exp: NOW - 1 }), at(NOW)), /already expired/)
    assert.equal(readLicense(db, at(NOW)).kind, 'active')
    const lapsed = readLicense(db, at(NOW + 31 * DAY))
    assert.equal(lapsed.kind, 'expired')
    assert.equal(licenseAllows(lapsed, 'audit_log'), false)
    activateLicense(db, mint({ exp: NOW + 90 * DAY }), at(NOW + 31 * DAY))
    assert.equal(licenseAllows(readLicense(db, at(NOW + 31 * DAY)), 'audit_log'), true)
  })
})

describe('role policy', () => {
  test('the table lists exactly the server functions of the source, each once', () => {
    const inSource = readdirSync('src', { recursive: true, encoding: 'utf8' })
      .filter(file => /\.tsx?$/.test(file))
      .flatMap(file => {
        const module = `src/${file.replaceAll('\\', '/')}`
        const source = readFileSync(module, 'utf8')
        const names = [...source.matchAll(/^export const (\w+) = createServerFn\(/gm)].map(
          m => m[1],
        )
        assert.equal(names.length, source.split('createServerFn(').length - 1, module)
        return names.map(name => `${module} ${name}`)
      })
    const listed = Object.entries(SERVER_FUNCTION_PERMISSIONS).flatMap(([module, permissions]) =>
      Object.values(permissions)
        .flat()
        .map(name => `${module} ${name}`),
    )
    assert.deepEqual(listed.sort(), inSource.sort())
  })

  test('an unlisted server function needs an admin, whatever the HTTP method', () => {
    for (const method of ['POST', 'GET', 'HEAD']) {
      const operation = requestOperation(
        method,
        `/_serverFn/${serverFunctionId('src/actions-new.ts', 'newAction')}`,
      )
      assert.equal(operation.permission, 'administer')
      assert.equal(operation.name, 'unlisted_server_function')
    }
    const signIn = `/_serverFn/${serverFunctionId('src/actions.ts', 'startOpenRouterSignIn')}`
    assert.deepEqual(requestOperation('POST', signIn), {
      name: 'startOpenRouterSignIn',
      permission: 'administer',
      audit: 'boundary',
    })
    // The listed permission applies whatever the HTTP method.
    const saveModel = `/_serverFn/${serverFunctionId('src/actions.ts', 'saveModel')}`
    assert.equal(requestOperation('GET', saveModel).permission, 'administer')
    assert.equal(requestOperation('GET', `${saveModel}/x`).permission, 'administer')
  })

  test('viewer reads, member also operates, admin does everything', () => {
    const allowed = (role: 'admin' | 'member' | 'viewer') =>
      (['read', 'operate', 'own', 'administer'] as const).filter(
        permission =>
          accessDenial(
            { kind: 'member', member: { userId: 'u', githubLogin: 'a', role, createdAt: 0 } },
            permission,
          ) === null,
      )
    assert.deepEqual(allowed('viewer'), ['read'])
    assert.deepEqual(allowed('member'), ['read', 'operate'])
    assert.deepEqual(allowed('admin'), ['read', 'operate', 'own', 'administer'])
  })
})

test('the team tables are additive and idempotent', () => {
  const client = new DatabaseSync(':memory:')
  installTeamAuthTables({ client })
  installTeamAuthTables({ client })
  assert.equal(
    client.prepare("SELECT count(*) AS n FROM sqlite_master WHERE type = 'table'").get()?.n,
    4,
  )
  client.close()
})

test('a database from before the team tables opens read-only, and gains them on a writable open', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pro-old-db-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const old = openPrimedStore(dir)
  old.client.exec(
    'DROP TABLE user_sessions; DROP TABLE workspace_invites; DROP TABLE workspace_memberships; DROP TABLE users',
  )
  old.close()
  new Store(dir, { readOnly: true }).close()
  const upgraded = new Store(dir)
  assert.equal(upgraded.teamAuth.hasMembers(), false)
  upgraded.close()
})

test('without the Kovo server, handlers run in open-source mode and refuse once a license is configured', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pro-unscoped-'))
  const saved = { dir: process.env.KOVO_DATA_DIR, key: process.env.KOVO_LICENSE_KEY }
  process.env.KOVO_DATA_DIR = dir
  delete process.env.KOVO_LICENSE_KEY
  t.after(() => {
    defaultStore().close()
    if (saved.dir === undefined) delete process.env.KOVO_DATA_DIR
    else process.env.KOVO_DATA_DIR = saved.dir
    if (saved.key === undefined) delete process.env.KOVO_LICENSE_KEY
    else process.env.KOVO_LICENSE_KEY = saved.key
    rmSync(dir, { recursive: true, force: true })
  })
  assert.equal(proLicenseTeamRpc.getWorkspaceAccess(actionContext()).license.kind, 'oss')
  process.env.KOVO_LICENSE_KEY = 'not-a-license'
  assert.throws(() => actionContext(), /requires team sign-in/)
})

// --- Through the server ---

const ACCESS_TOKEN = 'ghu_synthetic_access_token_0001'
interface FakeGithub {
  baseUrl: string
  /** The account that approves the next device code; null while the code is still pending. */
  account: { id: number; login: string } | null
  userRequests: string[]
  close(): void
}

async function startFakeGithub(): Promise<FakeGithub> {
  const server = createServer((req, res) => {
    req.resume()
    const json = (body: unknown) =>
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    if (req.url === '/login/device/code') {
      return json({
        device_code: randomUUID(),
        user_code: 'ABCD-1234',
        verification_uri: 'https://github.test/login/device',
        expires_in: 900,
        interval: 1,
      })
    }
    if (req.url === '/login/oauth/access_token') {
      return json(
        github.account
          ? {
              access_token: ACCESS_TOKEN,
              refresh_token: 'ghr_synthetic_refresh_token_01',
              token_type: 'bearer',
            }
          : { error: 'authorization_pending' },
      )
    }
    if (req.url === '/user') {
      github.userRequests.push(req.headers.authorization ?? '')
      return json(github.account)
    }
    return res.writeHead(404).end()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('No fake GitHub port.')
  const github: FakeGithub = {
    baseUrl: `http://127.0.0.1:${address.port}`,
    account: null,
    userRequests: [],
    close: () => server.close(),
  }
  return github
}

/** The server functions these tests call, bound to the real handlers as `src/actions*.ts` binds them. */
const HANDLERS: Record<string, { module: string; run: (data: never) => unknown }> = {
  startGithubDeviceFlowAction: {
    module: 'src/actions.ts',
    run: data => githubRpc.startDeviceFlow(actionContext(), data),
  },
  pollGithubDeviceFlowAction: {
    module: 'src/actions.ts',
    run: data => githubRpc.pollDeviceFlow(actionContext(), data),
  },
  commandRun: {
    module: 'src/actions.ts',
    // `runsRpc.commandRun` needs a model and a scan worker to start a scan, so `scope` goes to the store it would use.
    run: (data: { action: string }) =>
      data.action === 'scope'
        ? actionContext()
            .store()
            .command(data as never)
        : runsRpc.commandRun(actionContext(), data as never),
  },
  updatePersona: { module: 'src/actions.ts', run: () => 'ran' },
  updateProjectAssetScope: { module: 'src/actions.ts', run: () => 'ran' },
  triageFindingAction: { module: 'src/actions-triage.ts', run: () => 'ran' },
  getWorkspaceAccessAction: {
    module: 'src/actions-pro.ts',
    run: () => proLicenseTeamRpc.getWorkspaceAccess(actionContext()),
  },
  activateLicenseAction: {
    module: 'src/actions-pro.ts',
    run: data => proLicenseTeamRpc.activateLicenseKey(actionContext(), data),
  },
  listTeamAction: {
    module: 'src/actions-pro.ts',
    run: () => proLicenseTeamRpc.listTeam(actionContext()),
  },
  inviteMemberAction: {
    module: 'src/actions-pro.ts',
    run: data => proLicenseTeamRpc.inviteMember(actionContext(), data),
  },
  revokeInviteAction: {
    module: 'src/actions-pro.ts',
    run: data => proLicenseTeamRpc.revokeInvite(actionContext(), data),
  },
  changeMemberRoleAction: {
    module: 'src/actions-pro.ts',
    run: data => proLicenseTeamRpc.changeMemberRole(actionContext(), data),
  },
  removeMemberAction: {
    module: 'src/actions-pro.ts',
    run: data => proLicenseTeamRpc.removeMember(actionContext(), data),
  },
  signOutAction: {
    module: 'src/actions-pro.ts',
    run: () => proLicenseTeamRpc.signOut(actionContext()),
  },
  readAuditLogAction: {
    module: 'src/actions-pro.ts',
    run: data => proLicenseTeamRpc.readAuditLog(actionContext(), data),
  },
}
const READS = new Set(['getWorkspaceAccessAction', 'listTeamAction', 'readAuditLogAction'])
const HANDLER_BY_ID = new Map(
  Object.entries(HANDLERS).map(([name, h]) => [serverFunctionId(h.module, name), h]),
)

const app = {
  async fetch(request: Request): Promise<Response> {
    const handler = HANDLER_BY_ID.get(new URL(request.url).pathname.replace('/_serverFn/', ''))
    if (!handler) return new Response('page', { headers: { 'content-type': 'text/html' } })
    const data =
      request.method === 'POST'
        ? await request.json()
        : JSON.parse(new URL(request.url).searchParams.get('payload') ?? '{}')
    try {
      return Response.json((await handler.run(data as never)) ?? null)
    } catch (error) {
      return new Response(error instanceof Error ? error.message : 'failed', { status: 500 })
    }
  },
}

interface Reply {
  status: number
  text: string
  json: any
  setCookie: string[]
}

describe('team workspace through the local server', () => {
  let github: FakeGithub
  before(async () => {
    github = await startFakeGithub()
  })
  after(() => github.close())

  async function workspace(t: TestContext) {
    const store = tempStore(t)
    const clock = { sec: NOW }
    github.account = null
    github.userRequests = []
    const { local, origin } = await listenOnFreePort(port =>
      createKovoLocalServer({
        app,
        directory: store.directory,
        port,
        store,
        killSwitch: new GlobalKillSwitch(),
        teamAuth: {
          licensePublicKeys: publicKeys,
          githubBaseUrl: github.baseUrl,
          githubApiBaseUrl: github.baseUrl,
          now: () => clock.sec * 1000,
        },
      }),
    )
    t.after(() => {
      local.server.closeAllConnections()
      local.server.close()
    })

    /** One browser: it holds the local session (unless `fresh`), plus whatever team session it signs in to. */
    function browser(kind: 'paired' | 'fresh' = 'paired') {
      const localCookie = kind === 'paired' ? `kovo_local=${local.token}` : ''
      let session = ''
      const send = async (method: string, path: string, body?: unknown): Promise<Reply> => {
        const res = await fetch(`${origin}${path}`, {
          method,
          headers: {
            cookie: [localCookie, session].filter(Boolean).join('; '),
            ...(method === 'POST' ? { origin, 'content-type': 'application/json' } : {}),
          },
          ...(method === 'POST' ? { body: JSON.stringify(body ?? {}) } : {}),
        })
        const setCookie = res.headers.getSetCookie()
        for (const cookie of setCookie) session = cookie.split(';')[0]!
        const text = await res.text()
        let json: any = null
        try {
          json = JSON.parse(text)
        } catch {
          /* plain-text answer */
        }
        return { status: res.status, text, json, setCookie }
      }
      const call = (name: string, data: unknown = {}) => {
        const path = `/_serverFn/${serverFunctionId(HANDLERS[name]!.module, name)}`
        return READS.has(name)
          ? send('GET', `${path}?payload=${encodeURIComponent(JSON.stringify(data))}`)
          : send('POST', path, data)
      }
      const signIn = async (id: number, login: string) => {
        const flow = await call('startGithubDeviceFlowAction')
        assert.equal(flow.status, 200, flow.text)
        github.account = { id, login }
        const result = await call('pollGithubDeviceFlowAction', { flowId: flow.json.flowId })
        github.account = null
        return result
      }
      /** The sign-in page's own calls. */
      const pageSignIn = async (id: number, login: string) => {
        const flow = await send('POST', '/_kovo/auth/team/start')
        assert.equal(flow.status, 200, flow.text)
        github.account = { id, login }
        const result = await send('POST', '/_kovo/auth/team/poll', { flowId: flow.json.flowId })
        github.account = null
        return result
      }
      /** Ask for a pairing link, and run `meanwhile` after the server let the request in but before its body arrives. */
      const pairingLinkDuring = async (meanwhile: () => Promise<unknown>) => {
        const req = httpRequest(`${origin}/_kovo/auth/pairing-link`, {
          method: 'POST',
          headers: {
            cookie: [localCookie, session].filter(Boolean).join('; '),
            origin,
            'content-type': 'application/json',
            expect: '100-continue',
          },
        })
        const answered = once(req, 'response')
        req.flushHeaders()
        await once(req, 'continue')
        await meanwhile()
        req.end('{"for":"device"}')
        const [res] = await answered
        res.resume()
        return res.statusCode as number
      }
      return { send, call, signIn, pageSignIn, pairingLinkDuring }
    }
    const audit = () =>
      store.listTenantAuditLog('default').map(e => `${e.actor} ${e.action} ${e.outcome}`)
    return { store, clock, browser, audit, origin }
  }

  /** A licensed workspace with one signed-in browser per role. */
  async function team(t: TestContext) {
    const ws = await workspace(t)
    const admin = ws.browser()
    assert.equal((await admin.call('activateLicenseAction', { key: mint() })).status, 200)
    assert.equal((await admin.signIn(1, 'acme-owner')).json.status, 'authorized')
    const member = ws.browser()
    const viewer = ws.browser()
    await admin.call('inviteMemberAction', { githubLogin: '@Acme-Dev', role: 'member' })
    await admin.call('inviteMemberAction', { githubLogin: 'acme-audit', role: 'viewer' })
    assert.match(
      (await admin.call('inviteMemberAction', { githubLogin: 'not a login', role: 'admin' })).text,
      /GitHub username/,
    )
    assert.equal((await member.signIn(2, 'acme-dev')).json.status, 'authorized')
    assert.equal((await viewer.signIn(3, 'acme-audit')).json.status, 'authorized')
    return { ...ws, admin, member, viewer }
  }

  test('open-source mode has no sign-in, no role checks and writes no audit entries', async t => {
    const { browser, audit } = await workspace(t)
    const owner = browser()
    assert.equal((await owner.send('GET', '/')).text, 'page')
    assert.equal((await owner.call('updatePersona')).json, 'ran')
    const access = (await owner.call('getWorkspaceAccessAction')).json
    assert.deepEqual(access, { actor: { kind: 'local_owner' }, license: { kind: 'oss' } })
    assert.deepEqual((await owner.call('readAuditLogAction', { beforeSeq: null })).json, {
      kind: 'locked',
    })
    assert.deepEqual(audit(), [])
  })

  test('a refused license key reports why and leaves open-source mode on', async t => {
    const { browser } = await workspace(t)
    const owner = browser()
    const refused = await owner.call('activateLicenseAction', {
      key: mint({}, stranger.privateKey),
    })
    assert.match(refused.text, /signature does not match/)
    assert.equal((await owner.call('updatePersona')).json, 'ran')
  })

  test('the first GitHub sign-in becomes admin, with a Lax cookie and no stored GitHub token', async t => {
    const { store, browser } = await workspace(t)
    const owner = browser()
    await owner.call('activateLicenseAction', { key: mint() })
    // Licensed but unclaimed: the owner can read and sign in, and nothing else.
    assert.equal((await owner.send('GET', '/')).status, 200)
    assert.equal((await owner.call('updatePersona')).status, 403)

    const flow = await owner.call('startGithubDeviceFlowAction')
    const pending = await owner.call('pollGithubDeviceFlowAction', { flowId: flow.json.flowId })
    assert.equal(pending.json.status, 'pending')
    assert.deepEqual(pending.setCookie, [])

    const signedIn = await owner.signIn(1, 'acme-owner')
    assert.equal(signedIn.json.status, 'authorized')
    assert.equal(signedIn.setCookie.length, 1)
    assert.match(
      signedIn.setCookie[0]!,
      /^kovo_user=[0-9a-f]{64}; Path=\/; HttpOnly; SameSite=Lax; Max-Age=\d+$/,
    )
    const access = (await owner.call('getWorkspaceAccessAction')).json
    assert.equal(access.actor.member.role, 'admin')
    assert.equal(access.actor.member.githubLogin, 'acme-owner')

    // GitHub was asked who the token belongs to, and then the token was dropped everywhere.
    assert.deepEqual(github.userRequests, [`Bearer ${ACCESS_TOKEN}`])
    assert.equal(signedIn.text.includes('ghu_'), false)
    assert.equal(signedIn.json.accountStatus.source === 'vault', false)
    store.client.exec('PRAGMA wal_checkpoint(TRUNCATE)')
    const sessionToken = signedIn.setCookie[0]!.slice('kovo_user='.length).split(';')[0]!
    for (const file of readdirSync(store.directory, { recursive: true, withFileTypes: true })) {
      const path = join(file.parentPath, file.name)
      if (!file.isFile() || !existsSync(path)) continue
      const bytes = readFileSync(path)
      for (const secret of [ACCESS_TOKEN, 'ghr_synthetic', sessionToken]) {
        assert.equal(bytes.includes(secret), false, `${file.name} holds a secret`)
      }
    }
  })

  test('a signed-out browser gets the sign-in page and only invited accounts get in', async t => {
    const { store, browser, admin, audit } = await team(t)
    const visitor = browser()
    const page = await visitor.send('GET', '/')
    assert.equal(page.status, 401)
    assert.match(page.text, /Sign in with GitHub/)
    assert.equal((await visitor.call('listTeamAction')).status, 401)

    // The page's own endpoints run the same sign-in.
    const start = () => visitor.send('POST', '/_kovo/auth/team/start')
    const poll = (flowId: string) => visitor.send('POST', '/_kovo/auth/team/poll', { flowId })
    github.account = { id: 9, login: 'outsider' }
    const refused = await poll((await start()).json.flowId)
    assert.equal(refused.json.status, 'denied')
    assert.match(refused.json.error, /Not invited to this workspace/)
    assert.deepEqual(refused.setCookie, [])
    assert.ok(audit().includes('outsider team.sign_in denied'))

    // A revoked invite does not work; an open one does, once.
    const invited = (
      await admin.call('inviteMemberAction', { githubLogin: 'outsider', role: 'viewer' })
    ).json
    await admin.call('revokeInviteAction', { inviteId: invited.invites[0].id })
    assert.equal((await poll((await start()).json.flowId)).json.status, 'denied')
    await admin.call('inviteMemberAction', { githubLogin: 'outsider', role: 'viewer' })
    assert.deepEqual((await poll((await start()).json.flowId)).json, { status: 'authorized' })
    github.account = null
    assert.equal((await visitor.send('GET', '/')).text, 'page')

    // Removal signs the person out at once, and the used invite does not let them back in.
    const outsider = store.teamAuth.listMembers().find(m => m.githubLogin === 'outsider')!
    await admin.call('removeMemberAction', { userId: outsider.userId })
    assert.equal((await visitor.send('GET', '/')).status, 401)
    assert.equal((await visitor.signIn(9, 'outsider')).json.status, 'denied')
  })

  test('an invited teammate signs in from a browser with no cookies, without a pairing link', async t => {
    const { browser, admin } = await team(t)
    await admin.call('inviteMemberAction', { githubLogin: 'acme-new', role: 'viewer' })
    const teammate = browser('fresh')
    for (const path of ['/', `/runs/${randomUUID()}`]) {
      const page = await teammate.send('GET', path)
      assert.equal(page.status, 401)
      assert.match(page.text, /Sign in with GitHub/)
      assert.doesNotMatch(page.text, /name="bootstrap"/)
    }
    const signedIn = await teammate.pageSignIn(4, 'acme-new')
    assert.deepEqual(signedIn.json, { status: 'authorized' })
    assert.equal(signedIn.setCookie.length, 1)
    assert.match(
      signedIn.setCookie[0]!,
      /^kovo_user=[0-9a-f]{64}; Path=\/; HttpOnly; SameSite=Lax; /,
    )

    // The team session alone opens the app, with the invited role and nothing more.
    assert.equal((await teammate.send('GET', '/')).text, 'page')
    assert.equal((await teammate.call('listTeamAction')).status, 200)
    assert.equal((await teammate.send('GET', '/_kovo/auth/status')).json.authenticated, true)
    assert.equal((await teammate.call('updatePersona')).status, 403)
    assert.equal((await teammate.send('POST', '/_kovo/auth/pairing-link')).status, 403)
    await teammate.call('signOutAction')
    assert.equal((await teammate.send('GET', '/')).status, 401)
  })

  test('a browser with no cookies and no invite gets no session and no data', async t => {
    const { browser, audit } = await team(t)
    const outsider = browser('fresh')
    const refused = await outsider.pageSignIn(9, 'outsider')
    assert.equal(refused.json.status, 'denied')
    assert.match(refused.json.error, /Not invited to this workspace/)
    assert.deepEqual(refused.setCookie, [])

    const before = audit()
    const replies = [
      await outsider.send('GET', '/'),
      await outsider.call('listTeamAction'),
      await outsider.call('updatePersona'),
      await outsider.call('startGithubDeviceFlowAction'),
      await outsider.send('GET', '/_kovo/auth/status'),
      await outsider.send('GET', '/_kovo/auth/team/start'),
      await outsider.send('POST', '/_kovo/auth/pairing-link'),
      await outsider.send('POST', '/_kovo/auth/rotate-session'),
      await outsider.send('GET', '/api/ops/kill-switch'),
      await outsider.send('POST', '/api/ops/kill-switch', { action: 'trip' }),
      await outsider.send('GET', '/api/runs/run_1/events'),
      await outsider.send('POST', '/'),
    ]
    assert.deepEqual(
      replies.map(r => r.status),
      replies.map(() => 401),
    )
    // Strangers cannot grow the audit log with refused requests.
    assert.deepEqual(audit(), before)
  })

  test('a workspace without an admin can only be claimed with the local session', async t => {
    const { store, browser } = await workspace(t)
    await browser().call('activateLicenseAction', { key: mint() })
    const stranger = browser('fresh')
    const page = await stranger.send('GET', '/')
    assert.equal(page.status, 401)
    assert.match(page.text, /name="bootstrap"/)
    for (const path of ['/_kovo/auth/team/start', '/_kovo/auth/team/poll'])
      assert.equal((await stranger.send('POST', path)).status, 401)
    assert.equal(store.teamAuth.hasMembers(), false)
  })

  test('without a license, a team session or no cookie at all still needs the local session', async t => {
    const { store, browser, origin } = await workspace(t)
    const now = NOW * 1000
    store.teamAuth.signIn({ githubUserId: 1, githubLogin: 'acme-owner' }, now)
    const { userId } = store.teamAuth.listMembers()[0]!
    const session = store.teamAuth.createSession(userId, now, now + DAY * 1000)
    for (const cookie of ['', `kovo_user=${session}`]) {
      const page = await fetch(`${origin}/`, { headers: { cookie } })
      assert.equal(page.status, 401)
      assert.match(await page.text(), /name="bootstrap"/)
    }
    const start = await browser('fresh').send('POST', '/_kovo/auth/team/start')
    assert.deepEqual([start.status, start.json.code], [401, 'SESSION_EXPIRED'])
  })

  test('signing out other devices also ends every other team session', async t => {
    const { browser, admin, viewer } = await team(t)
    const phone = browser('fresh')
    assert.equal((await phone.pageSignIn(1, 'acme-owner')).json.status, 'authorized')
    assert.equal((await phone.send('POST', '/_kovo/auth/rotate-session')).status, 200)
    assert.equal((await admin.send('GET', '/')).status, 401)
    assert.equal((await viewer.send('GET', '/')).status, 401)
  })

  test('an admin with only the team session gets a pairing link, unless it ends or loses the role meanwhile', async t => {
    const { store, browser, admin, member } = await team(t)
    const id = (login: string) =>
      store.teamAuth.listMembers().find(m => m.githubLogin === login)!.userId
    const setRole = async (by: typeof admin, login: string, role: string) =>
      assert.equal(
        (await by.call('changeMemberRoleAction', { userId: id(login), role })).status,
        200,
      )
    const phone = browser('fresh')
    assert.equal((await phone.pageSignIn(1, 'acme-owner')).json.status, 'authorized')
    const link = await phone.send('POST', '/_kovo/auth/pairing-link', { for: 'device' })
    assert.equal(link.status, 200, link.text)
    assert.match(link.json.url, /\?bootstrap=[0-9a-f]{64}$/)
    assert.equal(await phone.pairingLinkDuring(async () => {}), 200)

    // Demoted while the body came in: neither the team session alone nor a paired browser gets a link.
    await setRole(admin, 'acme-dev', 'admin')
    for (const demoted of [phone, admin]) {
      const status = await demoted.pairingLinkDuring(() => setRole(member, 'acme-owner', 'viewer'))
      assert.equal(status, 403)
      await setRole(member, 'acme-owner', 'admin')
    }

    // Signed out everywhere by another admin while the body came in.
    const status = await phone.pairingLinkDuring(async () =>
      assert.equal((await member.send('POST', '/_kovo/auth/rotate-session')).status, 200),
    )
    assert.equal(status, 401)
  })

  test('membership follows the GitHub account id, not the login', async t => {
    const { store, browser } = await team(t)
    assert.equal((await browser().signIn(77, 'acme-owner')).json.status, 'denied')
    assert.equal((await browser().signIn(1, 'acme-renamed')).json.status, 'authorized')
    assert.ok(
      store.teamAuth
        .listMembers()
        .some(m => m.githubLogin === 'acme-renamed' && m.role === 'admin'),
    )
  })

  test('roles are enforced for server functions and server routes, and denials are audited', async t => {
    const { admin, member, viewer, audit, origin } = await team(t)
    const statuses = async (name: string) => [
      (await admin.call(name)).status,
      (await member.call(name)).status,
      (await viewer.call(name)).status,
    ]
    assert.deepEqual(await statuses('triageFindingAction'), [200, 200, 403])
    assert.deepEqual(await statuses('updatePersona'), [200, 403, 403])
    assert.deepEqual(await statuses('updateProjectAssetScope'), [200, 403, 403])
    assert.deepEqual(await statuses('listTeamAction'), [200, 200, 200])
    const reads = await Promise.all(
      [admin, member, viewer].map(b => b.call('readAuditLogAction', { beforeSeq: null })),
    )
    assert.deepEqual(
      reads.map(r => r.status),
      [200, 403, 403],
    )
    assert.equal(
      (await member.call('inviteMemberAction', { githubLogin: 'acme-new', role: 'admin' })).status,
      403,
    )
    assert.equal((await member.call('activateLicenseAction', { key: mint() })).status, 403)
    assert.equal((await member.call('startGithubDeviceFlowAction')).status, 403)
    assert.match((await viewer.call('updatePersona')).text, /read-only/)
    // Routes the server handles itself, before the app.
    assert.equal((await member.send('POST', '/_kovo/auth/pairing-link')).status, 403)
    assert.equal(
      (await member.send('POST', '/api/ops/kill-switch', { action: 'trip' })).status,
      403,
    )
    const link = await admin.send('POST', '/_kovo/auth/pairing-link')
    assert.ok(link.json.url.startsWith(origin))

    const log = audit()
    assert.ok(log.includes('acme-audit rbac.denied denied'))
    assert.ok(log.includes('acme-dev action.triageFindingAction allowed'))
    assert.ok(log.includes('acme-owner action.updatePersona allowed'))
  })

  test('a member runs Verify Fix and in-scope scans but cannot widen or save the scope', async t => {
    const { store, admin, member, viewer, audit } = await team(t)
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'app-a',
      seeds: ['https://app-a.example.com'],
    })
    const run = store.createRun(
      newRun.parse({
        requestId: randomUUID(),
        projectId: project.id,
        goal: 'QA',
        capabilityTier: 1,
      }),
    )
    const command = (browser: typeof member, fields: Record<string, unknown>) =>
      browser.call('commandRun', { requestId: randomUUID(), runId: run.id, ...fields })

    assert.equal((await command(viewer, { action: 'rename_run', label: 'x' })).status, 403)
    assert.equal((await command(member, { action: 'rename_run', label: 'Nightly' })).status, 200)
    const candidate = { origin: 'https://other.example.com', source: 'manual', thirdParty: false }
    assert.match(
      (await command(member, { action: 'candidate', candidate })).text,
      /Only an admin can add a host/,
    )

    store.command({ requestId: randomUUID(), runId: run.id, action: 'discover', consent: true })
    store.command({
      requestId: randomUUID(),
      runId: run.id,
      action: 'candidate',
      candidate: { origin: 'https://other.example.com', source: 'manual', thirdParty: false },
    })
    // Discovery itself is not under test: put the run where its scope review starts.
    store.client
      .prepare("UPDATE runs SET phase = 'review', status = 'waiting' WHERE id = ?")
      .run(run.id)
    const assetId = (origin: string) =>
      store.run(run.id).candidates.find(c => c.origin === origin)!.id
    const seed = assetId('https://app-a.example.com')
    const scope = (extra: Record<string, unknown>) =>
      command(member, {
        action: 'scope',
        consent: true,
        expectedScopeRevision: store.run(run.id).scopeRevision,
        assetIds: [seed],
        ...extra,
      })
    assert.match((await scope({ saveProject: true })).text, /Only an admin can save this scope/)
    assert.match(
      (await scope({ assetIds: [seed, assetId('https://other.example.com')] })).text,
      /other\.example\.com/,
    )
    assert.deepEqual(store.run(run.id).approved, [])
    assert.equal((await scope({})).status, 200)
    assert.deepEqual(store.run(run.id).approved, [seed])

    // Verify Fix reaches the real command, which then refuses an unknown finding; it is not a role refusal.
    const verify = await command(member, { action: 'retest_finding', findingId: randomUUID() })
    assert.equal(verify.status, 500)
    assert.doesNotMatch(verify.text, /admin|read-only/)
    assert.ok(audit().includes('acme-dev run.rename_run allowed'))
    assert.ok(audit().includes('acme-dev rbac.denied denied'))
    assert.equal((await command(admin, { action: 'rename_run', label: 'Admin' })).status, 200)
  })

  test('the last admin cannot be demoted or removed', async t => {
    const { store, admin } = await team(t)
    const id = (login: string) =>
      store.teamAuth.listMembers().find(m => m.githubLogin === login)!.userId
    const owner = id('acme-owner')
    assert.match(
      (await admin.call('changeMemberRoleAction', { userId: owner, role: 'viewer' })).text,
      /only admin/,
    )
    assert.match((await admin.call('removeMemberAction', { userId: owner })).text, /only admin/)
    await admin.call('changeMemberRoleAction', { userId: id('acme-dev'), role: 'admin' })
    assert.equal(
      (await admin.call('changeMemberRoleAction', { userId: owner, role: 'viewer' })).status,
      200,
    )
    // The new role applies to the very next request.
    assert.equal((await admin.call('updatePersona')).status, 403)
  })

  test('an expired license pauses Pro writes but keeps data, sign-in and roles', async t => {
    const { store, clock, browser, admin, viewer } = await team(t)
    const members = store.teamAuth.listMembers()
    clock.sec = NOW + 31 * DAY
    // The 30-day sessions have ended too, so everyone signs in again under the expired license.
    assert.equal((await admin.signIn(1, 'acme-owner')).json.status, 'authorized')
    assert.equal((await admin.call('getWorkspaceAccessAction')).json.license.kind, 'expired')
    assert.deepEqual(store.teamAuth.listMembers(), members)
    assert.match(
      (await admin.call('inviteMemberAction', { githubLogin: 'acme-new', role: 'viewer' })).text,
      /License expired/,
    )
    assert.equal((await admin.call('updatePersona')).status, 200)
    assert.equal((await viewer.signIn(3, 'acme-audit')).json.status, 'authorized')
    assert.equal((await viewer.call('updatePersona')).status, 403)
    assert.equal((await browser().send('GET', '/')).status, 401)
    const fresh = browser('fresh')
    assert.equal((await fresh.pageSignIn(1, 'acme-owner')).json.status, 'authorized')
    assert.equal((await fresh.call('updatePersona')).status, 200)

    const renewed = mint({ exp: NOW + 90 * DAY })
    assert.equal((await admin.call('activateLicenseAction', { key: renewed })).json.kind, 'active')
    assert.equal(
      (await admin.call('inviteMemberAction', { githubLogin: 'acme-new', role: 'viewer' })).status,
      200,
    )
  })

  test('sign-out ends the session on the server', async t => {
    const { store, viewer } = await team(t)
    const sessions = () => store.client.prepare('SELECT count(*) AS n FROM user_sessions').get()?.n
    assert.equal(sessions(), 3)
    assert.match((await viewer.call('signOutAction')).setCookie[0]!, /^kovo_user=; .*Max-Age=0/)
    assert.equal(sessions(), 2)
    assert.equal((await viewer.send('GET', '/')).status, 401)
  })

  test('the audit log pages newest first, names GitHub accounts and detects tampering', async t => {
    const { store, admin, audit } = await team(t)
    for (const entry of [
      'local owner license.activated allowed',
      'acme-owner team.sign_in allowed',
      'acme-owner team.invite_created allowed',
      'acme-dev team.sign_in allowed',
    ])
      assert.ok(audit().includes(entry), entry)

    for (let i = 0; i < 100; i += 1) await admin.call('updatePersona')
    const first = (await admin.call('readAuditLogAction', { beforeSeq: null })).json
    assert.equal(first.chain.valid, true)
    assert.equal(store.verifyTenantAuditLogChain('default').valid, true)
    const older = (await admin.call('readAuditLogAction', { beforeSeq: first.olderThanSeq })).json
    assert.equal(older.olderThanSeq, null)
    const seqs = [...first.entries, ...older.entries].map((e: { seq: number }) => e.seq)
    assert.deepEqual(
      seqs,
      [...seqs].sort((a, b) => b - a),
    )
    assert.equal(seqs.length, first.chain.count)

    store.client.exec('DROP TRIGGER tenant_audit_log_no_update')
    store.client
      .prepare("UPDATE tenant_audit_log SET actor = 'someone-else' WHERE seq = ?")
      .run(seqs.at(-1)!)
    assert.equal(
      (await admin.call('readAuditLogAction', { beforeSeq: null })).json.chain.valid,
      false,
    )
  })
})

/**
 * A team workspace for tests: the real local server (`createKovoLocalServer`) and the real RPC handlers, called by test
 * browsers. Only GitHub is faked, by a loopback HTTP server.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { createKovoLocalServer } from '../../scripts/serve.ts'
import { actionContext } from '../../src/server/app/action-context.ts'
import { serverFunctionId } from '../../src/server/app/rbac.ts'
import { githubRpc } from '../../src/server/app/rpc/github.ts'
import { proLicenseTeamRpc } from '../../src/server/app/rpc/pro-license-team.ts'
import { runsRpc } from '../../src/server/app/rpc/runs.ts'
import { GlobalKillSwitch } from '../../src/server/kill-switch.ts'
import type { Store } from '../../src/server/store.ts'
import { listenOnFreePort } from './kovo-server.ts'
import { licensePublicKeys } from './license-keys.ts'
import { openPrimedStore } from './store-template.ts'

/** The server's clock when a workspace opens, in seconds. */
export const TEAM_NOW_SEC = 1_800_000_000
export const ACCESS_TOKEN = 'ghu_synthetic_access_token_0001'
export interface FakeGithub {
  baseUrl: string
  /** The account that approves the next device code; null while the code is still pending. */
  account: { id: number; login: string } | null
  userRequests: string[]
  close(): void
}

export async function startFakeGithub(): Promise<FakeGithub> {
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

export function tempStore(t: TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pro-'))
  const store = openPrimedStore(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

/** The real local server over a new store; `github` answers its sign-in calls. */
export async function openTeamWorkspace(t: TestContext, github: FakeGithub) {
  const store = tempStore(t)
  const clock = { sec: TEAM_NOW_SEC }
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
        licensePublicKeys,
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

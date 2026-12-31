/**
 * A percent-escaped server-function path must get the same role check as the plain one. TanStack Start decodes the path
 * before it picks the handler, so the check in `scripts/serve.ts` has to recognize every spelling that reaches it.
 * Real local server, real TanStack Start request handler, real audit-log handler; only the build-time id table is bound here.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { actionContext } from '../src/server/app/action-context.ts'
import { serverFunctionId } from '../src/server/app/rbac.ts'
import { proLicenseTeamRpc } from '../src/server/app/rpc/pro-license-team.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { activateLicense } from '../src/server/license.ts'
import type { Store } from '../src/server/store.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { licensePublicKeys, mintLicense } from './helpers/license-keys.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const NOW_SEC = 1_800_000_000
const NOW_MS = NOW_SEC * 1000
const AUDIT_LOG_ID = serverFunctionId('src/actions-pro.ts', 'readAuditLogAction')
const UNLISTED_ID = serverFunctionId('src/actions-new.ts', 'newReadAction')
const LAB_MAIL_ID = serverFunctionId('src/actions.ts', 'readLabMail')

/** Names of the handlers TanStack Start ran. */
const ran: string[] = []
const getHandler = (name: string, run: () => unknown) =>
  Object.assign(
    async () => {
      ran.push(name)
      return { result: await run() }
    },
    { method: 'GET' },
  )
const handlers = new Map([
  [
    AUDIT_LOG_ID,
    getHandler('readAuditLogAction', () =>
      proLicenseTeamRpc.readAuditLog(actionContext(), { beforeSeq: null }),
    ),
  ],
  [UNLISTED_ID, getHandler('newReadAction', () => ({ secret: 'synthetic' }))],
  [LAB_MAIL_ID, getHandler('readLabMail', () => ({ mail: 'synthetic lab mail' }))],
])
Object.assign(globalThis, { escapedPathTestHandlers: handlers })

// The Vite plugin fills these modules in a build.
const BUILD_MODULES: Readonly<Record<string, string>> = {
  '#tanstack-start-server-fn-resolver':
    'export const getServerFnById = async id => {' +
    ' const fn = globalThis.escapedPathTestHandlers.get(id); if (!fn) throw new Error("unknown id"); return fn }',
  '#tanstack-router-entry':
    'export const getRouter = () => { throw new Error("no page in this test") }',
  '#tanstack-start-entry': 'export const startInstance = undefined',
}
registerHooks({
  resolve(specifier, context, nextResolve) {
    const source = BUILD_MODULES[specifier]
    if (source === undefined) return nextResolve(specifier, context)
    return { url: `data:text/javascript,${encodeURIComponent(source)}`, shortCircuit: true }
  },
})
process.env.TSS_SERVER_FN_BASE = '/_serverFn/'
const { createStartHandler } = await import('@tanstack/react-start/server')
const startHandler = createStartHandler(() => new Response('page'))
const app = {
  fetch: async (request: Request) =>
    new URL(request.url).pathname === '/runs/a%20b' ? new Response('page') : startHandler(request),
}

const escapeFirst = (text: string) =>
  `%${text.charCodeAt(0).toString(16).toUpperCase()}${text.slice(1)}`

async function serveStore(t: TestContext, store: Store) {
  const { local, origin } = await listenOnFreePort(port =>
    createKovoLocalServer({
      app,
      directory: store.directory,
      port,
      store,
      killSwitch: new GlobalKillSwitch(),
      teamAuth: { licensePublicKeys, now: () => NOW_MS },
    }),
  )
  t.after(() => {
    local.server.closeAllConnections()
    local.server.close()
  })
  return async (cookie: string, path: string, method: 'GET' | 'HEAD') => {
    ran.length = 0
    const res = await fetch(`${origin}${path}`, {
      method,
      headers: { cookie, 'sec-fetch-site': 'same-origin', 'x-tsr-serverfn': 'true' },
    })
    return { status: res.status, text: await res.text(), ran: [...ran], token: local.token }
  }
}

function tempStore(t: TestContext): Store {
  const directory = mkdtempSync(join(tmpdir(), 'kovo-escaped-path-'))
  const store = openPrimedStore(directory)
  t.after(() => {
    store.close()
    rmSync(directory, { recursive: true, force: true })
  })
  return store
}

async function teamWorkspace(t: TestContext) {
  const store = tempStore(t)
  activateLicense(store, mintLicense(NOW_SEC), { publicKeys: licensePublicKeys, nowSec: NOW_SEC })
  const signIn = (githubUserId: number, githubLogin: string) => {
    const result = store.teamAuth.signIn({ githubUserId, githubLogin }, NOW_MS)
    if (result.kind !== 'signed_in') throw new Error(`${githubLogin} is not invited`)
    const { userId } = result.member
    return { userId, token: store.teamAuth.createSession(userId, NOW_MS, NOW_MS + 86_400_000) }
  }
  const admin = signIn(1, 'acme-owner')
  store.teamAuth.createInvite({
    githubLogin: 'acme-audit',
    role: 'viewer',
    invitedBy: admin.userId,
    now: NOW_MS,
  })
  const viewer = signIn(2, 'acme-audit')
  const send = await serveStore(t, store)
  const get = (who: { token: string }, path: string, method: 'GET' | 'HEAD' = 'GET') =>
    send(`kovo_user=${who.token}`, path, method)
  const denied = () =>
    store
      .listTenantAuditLog('default')
      .filter(entry => entry.outcome === 'denied')
      .map(entry => entry.resourceId)
  return { admin, viewer, get, denied }
}

test('the plain path is refused for a viewer and served to an admin', async t => {
  const { admin, viewer, get } = await teamWorkspace(t)
  for (const id of [AUDIT_LOG_ID, LAB_MAIL_ID]) {
    const refused = await get(viewer, `/_serverFn/${id}`)
    assert.equal(refused.status, 403)
    assert.deepEqual(refused.ran, [])
  }
  const served = await get(admin, `/_serverFn/${AUDIT_LOG_ID}`)
  assert.equal(served.status, 200, served.text)
  assert.deepEqual(served.ran, ['readAuditLogAction'])
})

const ESCAPED = [
  [
    'the audit log with an escaped id',
    `/_serverFn/${escapeFirst(AUDIT_LOG_ID)}`,
    'readAuditLogAction',
  ],
  ['lab mail with an escaped id', `/_serverFn/${escapeFirst(LAB_MAIL_ID)}`, 'readLabMail'],
  [
    'the audit log with an escaped prefix',
    `/${escapeFirst('_serverFn')}/${AUDIT_LOG_ID}`,
    'readAuditLogAction',
  ],
  // The router drops a space at the end once it is decoded.
  ['the audit log with an escaped space', `/_serverFn/${AUDIT_LOG_ID}%20`, 'readAuditLogAction'],
] as const

for (const [name, path, action] of ESCAPED) {
  test(`a viewer cannot read ${name}`, async t => {
    const { admin, viewer, get, denied } = await teamWorkspace(t)
    for (const method of ['GET', 'HEAD'] as const) {
      const reply = await get(viewer, path, method)
      assert.deepEqual(reply.ran, [], `HTTP ${reply.status} ${reply.text.slice(0, 200)}`)
      assert.equal(reply.status, 403)
    }
    assert.deepEqual(denied(), [action, action])
    // The address does reach the function, so the refusal above is the role check's.
    assert.deepEqual((await get(admin, path)).ran, [action])
  })
}

for (const [name, path] of [
  ['a double-escaped id', `/_serverFn/${escapeFirst(AUDIT_LOG_ID).replace('%', '%25')}`],
  ['a double-escaped prefix', `/%255FserverFn/${AUDIT_LOG_ID}`],
  ['a broken escape in the id', `/_serverFn/%zz${AUDIT_LOG_ID}`],
  ['a broken escape next to an escaped prefix', `/%5FserverFn/${AUDIT_LOG_ID}/%zz`],
] as const) {
  test(`${name} is refused with 400, whatever the role`, async t => {
    const { admin, viewer, get, denied } = await teamWorkspace(t)
    for (const who of [viewer, admin]) {
      const reply = await get(who, path)
      assert.equal(reply.status, 400)
      assert.deepEqual(reply.ran, [])
    }
    assert.deepEqual(denied(), ['unreadable_address', 'unreadable_address'])
  })
}

test('an id the table does not know needs an admin, for GET and HEAD', async t => {
  const { admin, viewer, get } = await teamWorkspace(t)
  const path = `/_serverFn/${UNLISTED_ID}`
  for (const method of ['GET', 'HEAD'] as const) {
    const refused = await get(viewer, path, method)
    assert.equal(refused.status, 403)
    assert.deepEqual(refused.ran, [])
  }
  assert.deepEqual((await get(admin, path)).ran, ['newReadAction'])
})

test('the sign-in capture of a persona is refused to a viewer in every spelling', async t => {
  const { viewer, get } = await teamWorkspace(t)
  for (const path of ['/_kovo/auth-capture/abcdef/stream', '/_kovo/%61uth-capture/abcdef/stream'])
    assert.equal((await get(viewer, path)).status, 403, path)
})

test('a viewer still loads a page, also one with an escaped space in its address', async t => {
  const { viewer, get } = await teamWorkspace(t)
  const page = await get(viewer, '/runs/a%20b')
  assert.equal(page.status, 200)
  assert.equal(page.text, 'page')
})

test('without a team license, the local owner is served as before', async t => {
  const send = await serveStore(t, tempStore(t))
  const { token } = await send('', '/', 'GET')
  for (const [, path, action] of ESCAPED)
    assert.deepEqual((await send(`kovo_local=${token}`, path, 'GET')).ran, [action], path)
  const unlisted = await send(`kovo_local=${token}`, `/_serverFn/${UNLISTED_ID}`, 'GET')
  assert.deepEqual(unlisted.ran, ['newReadAction'])
})

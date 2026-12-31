/**
 * The dashboard's OpenRouter sign-in against a stand-in on this machine: what the user can do (yes, no, close the tab),
 * what a stranger can try (wrong `state`, a code twice), and where the key goes.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test, type TestContext } from 'node:test'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { openRouterReturnOrigin, type SignedInKey } from '../src/domain.ts'
import { actionContext, type ActionContext } from '../src/server/app/action-context.ts'
import { saveSignedInKey } from '../src/server/app/rpc/models.ts'
import { activateLicense } from '../src/server/license.ts'
import { listModelProviders, saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import {
  createOpenRouterSignIn,
  type SaveSignedInKey,
} from '../src/server/runtime/llm/openrouter-sign-in.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { licensePublicKeys, mintLicense } from './helpers/license-keys.ts'
import { startOpenRouterStandIn, type OpenRouterStandIn } from './helpers/openrouter-stand-in.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const KEY = 'sk-or-v1-made-by-the-stand-in-0001'
const DASHBOARD = 'http://127.0.0.1:4310'
const ADD = { kind: 'add', protocol: 'responses' } as const
const SAVED: SignedInKey = { providerId: randomUUID(), models: 0, keyCheck: { kind: 'ok' } }

let openRouter: OpenRouterStandIn
before(async () => {
  openRouter = await startOpenRouterStandIn({ key: KEY, model: 'vendor/model-x', hosts: [] })
})
after(() => openRouter.close())

/** A sign-in whose code exchange goes to the stand-in, and the keys it saved. */
function signInAtStandIn(save?: SaveSignedInKey) {
  const keys: string[] = []
  const signIn = createOpenRouterSignIn(async (code, verifier) => {
    const response = await fetch(`${openRouter.origin}/api/v1/auth/keys`, {
      method: 'POST',
      body: JSON.stringify({ code, code_verifier: verifier, code_challenge_method: 'S256' }),
    })
    if (!response.ok) throw new Error(`refused with HTTP ${response.status}`)
    return ((await response.json()) as { key: string }).key
  })
  const keep: SaveSignedInKey = async (_target, key) => {
    keys.push(key)
    return SAVED
  }
  return {
    keys,
    start: (dashboard = DASHBOARD) => signIn.start(dashboard, ADD),
    finish: signIn.finish,
    progress: signIn.progress,
    comeBack: async (url: string) => {
      const { pathname, searchParams } = new URL(url)
      const page = await signIn.finish(pathname.split('/').at(-1)!, searchParams, save ?? keep)
      return { status: page.status, text: await page.text() }
    },
  }
}

test('a yes at OpenRouter saves the key, and neither the page nor the progress holds it', async () => {
  const { start, comeBack, progress, keys } = signInAtStandIn()
  const { signInId, url } = start()
  const asked = new URL(url)
  assert.equal(asked.origin + asked.pathname, 'https://openrouter.ai/auth')
  assert.equal(asked.searchParams.get('code_challenge_method'), 'S256')
  assert.equal(
    asked.searchParams.get('callback_url'),
    `http://localhost:4310/openrouter/return/${signInId}`,
  )
  assert.deepEqual(progress(signInId), { kind: 'waiting' })
  const page = await comeBack(openRouter.approve(url))
  assert.equal(page.status, 200)
  assert.match(page.text, /Kovo has your OpenRouter key/)
  assert.deepEqual(keys, [KEY])
  assert.deepEqual(progress(signInId), { kind: 'saved', saved: SAVED })
  assert.equal((page.text + JSON.stringify(progress(signInId))).includes(KEY), false)
})

test('a no at OpenRouter ends the sign-in without a key', async () => {
  const { start, comeBack, progress, keys } = signInAtStandIn()
  const { signInId, url } = start()
  assert.match((await comeBack(openRouter.refuse(url))).text, /No key was made/)
  assert.deepEqual([progress(signInId).kind, keys], ['refused', []])
})

test('a wrong `state` exchanges nothing, and the real answer still works after it', async () => {
  const { start, comeBack, progress, keys } = signInAtStandIn()
  const { signInId, url } = start()
  const before = openRouter.exchanges.length
  const real = openRouter.approve(url)
  for (const state of ['someone-elses', null]) {
    const forged = new URL(real)
    if (state === null) forged.searchParams.delete('state')
    else forged.searchParams.set('state', state)
    assert.equal((await comeBack(forged.href)).status, 400)
  }
  assert.deepEqual(
    [openRouter.exchanges.length, keys, progress(signInId).kind],
    [before, [], 'waiting'],
  )
  await comeBack(real)
  assert.deepEqual(keys, [KEY])
})

test('a code used twice, also at the same moment, is exchanged and saved once', async () => {
  const { start, comeBack, keys } = signInAtStandIn()
  const before = openRouter.exchanges.length
  const real = openRouter.approve(start().url)
  const pages = await Promise.all([comeBack(real), comeBack(real)])
  assert.deepEqual(
    pages.map(page => page.status),
    [200, 200],
  )
  assert.match((await comeBack(real)).text, /Kovo has your OpenRouter key/)
  assert.deepEqual([openRouter.exchanges.length - before, keys], [1, [KEY]])
})

test('after a closed tab the sign-in can still be finished, until a newer one takes its place', async () => {
  const { start, comeBack, progress, keys } = signInAtStandIn()
  const closed = start()
  assert.equal(progress(closed.signInId).kind, 'waiting')
  const newer = start()
  assert.equal(progress(closed.signInId).kind, 'gone')
  assert.equal((await comeBack(openRouter.approve(closed.url))).status, 410)
  assert.deepEqual(keys, [])
  await comeBack(openRouter.approve(newer.url))
  assert.deepEqual(keys, [KEY])
})

test('a failed exchange or save says why without the key', async () => {
  const failing = signInAtStandIn(async (_target, key) => {
    throw new Error(`cannot store ${key} <here>`)
  })
  const { signInId, url } = failing.start()
  const page = await failing.comeBack(openRouter.approve(url))
  assert.deepEqual(failing.progress(signInId), {
    kind: 'failed',
    reason: 'cannot store [redacted] <here>',
  })
  assert.match(page.text, /cannot store \[redacted\] &lt;here&gt;/)

  const made = signInAtStandIn()
  const { signInId: other, url: otherUrl } = made.start()
  const unknown = new URL(openRouter.approve(otherUrl))
  unknown.searchParams.set('code', 'never-given-out')
  await made.comeBack(unknown.href)
  assert.deepEqual(made.progress(other), { kind: 'failed', reason: 'refused with HTTP 403' })
})

test('OpenRouter returns to localhost on any port and to https; elsewhere only pasting is left', () => {
  assert.equal(openRouterReturnOrigin('http://127.0.0.1:4310'), 'http://localhost:4310')
  assert.equal(openRouterReturnOrigin('http://localhost:51423'), 'http://localhost:51423')
  assert.equal(openRouterReturnOrigin('https://kovo.example'), 'https://kovo.example')
  assert.equal(openRouterReturnOrigin('http://192.168.1.20:4310'), null)
  const { start } = createOpenRouterSignIn()
  assert.throws(() => start('http://192.168.1.20:4310', ADD), /Paste a key instead/)
})

function primedStore(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-openrouter-sign-in-'))
  const store = openPrimedStore(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, store }
}

test('the new key never goes to a provider at another address', async t => {
  const { dir, store } = primedStore(t)
  const own = 'sk-another-provider-0001'
  const endpoint = 'https://api.provider-a.example/v1'
  const { providerId } = saveModelProvider(
    { name: 'Other', endpoint, protocol: 'responses', key: own },
    store,
  )
  const ctx = { store: () => store } as unknown as ActionContext
  await assert.rejects(
    saveSignedInKey(ctx, { kind: 'replace', providerId }, KEY),
    /no longer an OpenRouter provider/,
  )
  assert.equal(listModelProviders(store).length, 1)
  const [row] = store.modelProviderRows.list()
  assert.equal(readFileSync(join(dir, 'credentials', row!.credentialId), 'utf8').trim(), own)
})

test('without a session the server lets in the page OpenRouter returns to, and nothing beside it', async t => {
  const { dir, store } = primedStore(t)
  const asked: string[] = []
  const app = {
    fetch(request: Request) {
      asked.push(new URL(request.url).pathname)
      return new Response('app')
    },
  }
  const { local, origin } = await listenOnFreePort(port =>
    createKovoLocalServer({ app, directory: dir, port, store }),
  )
  t.after(async () => {
    local.server.closeAllConnections()
    await new Promise<void>(done => local.server.close(() => done()))
  })
  const page = `/openrouter/return/${randomUUID()}`
  const statusOf = async (path: string, method = 'GET', site = 'cross-site') => {
    const headers = { 'sec-fetch-site': site, origin }
    return (await fetch(origin + path, { method, headers })).status
  }
  assert.equal(await statusOf(`${page}?code=a&state=b`), 200)
  for (const path of [
    '/',
    '/settings',
    '/openrouter/return/',
    `${page}/x`,
    `${page}/`,
    `/x${page}`,
  ]) {
    assert.equal(await statusOf(path), 403, path)
    assert.equal(await statusOf(path, 'GET', 'none'), 401, path)
  }
  assert.equal(await statusOf(page, 'POST'), 403)
  assert.equal(await statusOf(page, 'POST', 'same-origin'), 401)
  assert.deepEqual(asked, [page])
})

test('in a team workspace the return finishes without the team cookie, and only the return', async t => {
  const { dir, store } = primedStore(t)
  const now = Date.now()
  const license = mintLicense(Math.floor(now / 1000))
  activateLicense(store, license, { publicKeys: licensePublicKeys })
  store.teamAuth.signIn({ githubUserId: 1, githubLogin: 'acme-owner' }, now)
  const { start, finish, progress } = signInAtStandIn()
  const save: SaveSignedInKey = async (_target, key) => {
    const endpoint = 'https://openrouter.ai/api/v1'
    const provider = { name: 'OpenRouter', endpoint, protocol: 'responses', key } as const
    saveModelProvider(provider, actionContext().store())
    return SAVED
  }
  const asked: string[] = []
  const app = {
    fetch(request: Request) {
      const { pathname, searchParams } = new URL(request.url)
      asked.push(pathname)
      return finish(pathname.split('/').at(-1)!, searchParams, save)
    },
  }
  const { local, origin } = await listenOnFreePort(port =>
    createKovoLocalServer({ app, directory: dir, port, store, teamAuth: { licensePublicKeys } }),
  )
  t.after(async () => {
    local.server.closeAllConnections()
    await new Promise<void>(done => local.server.close(() => done()))
  })
  const { signInId, url } = start(origin)
  const back = new URL(openRouter.approve(url))
  const forged = new URL(back)
  forged.searchParams.set('state', 'someone-elses')
  const headers = { 'sec-fetch-site': 'cross-site' }
  assert.equal((await fetch(forged, { headers })).status, 400)
  assert.equal(listModelProviders(store).length, 0)

  const page = await fetch(back, { headers })
  assert.equal(page.status, 200)
  assert.match(await page.text(), /Kovo has your OpenRouter key/)
  assert.deepEqual(progress(signInId), { kind: 'saved', saved: SAVED })
  assert.equal(listModelProviders(store).length, 1)

  // With the local session but no team cookie, everything else still asks for the GitHub sign-in.
  const cookie = `kovo_local=${local.token}`
  for (const path of ['/', '/settings', `${back.pathname}/x`]) {
    const refused = await fetch(origin + path, { headers: { cookie } })
    assert.equal(refused.status, 401, path)
    assert.match(await refused.text(), /Sign in with GitHub/)
  }
  assert.deepEqual(asked, [back.pathname, back.pathname])
})

/**
 * A project of a lab on the real store, registered by the CLI's own `registerLabProject`, whose app, data address and other addresses
 * are servers of this test on loopback. All share one host, so a cookie of the app fits every one of them. Each server keeps what
 * arrives; that is what the tests count. Accounts sign in on a scripted page or by the app's JSON login, through the real manager,
 * and a request leaves through the real `RequestBroker`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, type TestContext } from 'node:test'
import type { LabGateway } from '../../src/domain.ts'
import { listenDisposable } from './disposable.ts'
import { labBootRpc } from './lab-boot-rpc.ts'
import { scriptedFirebase } from './scripted-firebase-service.ts'
import type { PageScript } from './scripted-sign-in-browser.ts'
import { succeeded } from './sign-in-result.ts'

const DATA = mkdtempSync(join(tmpdir(), 'kovo-data-address-review-'))
process.env.KOVO_DATA_DIR = DATA
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
after(() => rmSync(DATA, { recursive: true, force: true }))

const { store } = await import('../../src/server/store.ts')
const { createProjectPersona, personaSecrets, resolveRunPersonas } =
  await import('../../src/server/boundary/custody/vault.ts')
const { RequestBroker } = await import('../../src/server/boundary/transport/broker.ts')
const { registerLabVendorRoutesSchema } = await import('../../src/domain.ts')
const { registerLabVendorRoutes } =
  await import('../../src/server/boundary/custody/lab-vendor-routes.ts')
const { ScriptedSignInManager } = await import('./scripted-sign-in-browser.ts')
const { registerLabProject }: any = await import(
  '../../packages/cli/src/lab-register.mjs' as string
)
const { firestoreGateway }: any = await import('../../packages/cli/src/lab-firestore.mjs' as string)
export const rpc = await labBootRpc()
export { registerLabProject, store }

/** The Firebase project of the labs here. */
export const AUDIENCE = 'app-a'
const ID_TOKEN_ISSUER = `https://securetoken.google.com/${AUDIENCE}`
export const NONE: LabGateway = { kind: 'none' }

export const inAnHour = (): number => Math.floor(Date.now() / 1000) + 3600
export function jwt(claims: Record<string, unknown>): string {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  const body = { exp: inAnHour(), jti: randomUUID(), ...claims }
  return `${part({ alg: 'RS256', typ: 'JWT' })}.${part(body)}.c2lnbmF0dXJlLWJ5dGVz`
}
/** The token that the lab's Firebase sign-in service gives a user. */
export const idToken = (sub: string, more: Record<string, unknown> = {}): string =>
  jwt({ iss: ID_TOKEN_ISSUER, aud: AUDIENCE, sub, ...more })

/** The registration that a boot with Firestore sends, for an address of this test. */
export const gatewayAt = (origin: string, audience = AUDIENCE): LabGateway => ({
  ...firestoreGateway(audience, (name: string) => `app-a-${name}`),
  origin,
})
export const supabaseAt = (origin: string): LabGateway => ({
  ...{ kind: 'gateway', origin, publicHeaders: [{ name: 'apikey', value: 'lab-anon-key' }] },
  ...{ tokens: { kind: 'as_sent' }, calledAs: { kind: 'itself' } },
})

export const addressesOf = (projectId: string): string[] =>
  [
    ...new Set(
      store()
        .boundaryRows.projectAssetOrigins(projectId)
        .map(({ origin }) => origin),
    ),
  ].sort()
export const addByHand = (projectId: string, origin: string) =>
  rpc('addProjectAsset', {
    ...{ requestId: randomUUID(), projectId, origin, source: 'Manual entry', thirdParty: false },
  })

/** An expected failure that counts only when it fails with `arrived`, the message of its assertion. */
export const todayFails = (reason: string, arrived: string) => ({
  expectFailure: { label: reason, match: new RegExp(arrived) },
})

/** What one server got: the whole credential part of each request. */
export interface Arrival {
  readonly path: string
  readonly authorization: string | null
  readonly cookie: string | null
  readonly headers: IncomingHttpHeaders
}
async function receiver(t: TestContext, answer: (path: string) => object = () => ({})) {
  const got: Arrival[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    const { headers, url = '' } = req
    const { authorization = null, cookie = null } = headers
    got.push({ path: url, authorization, cookie, headers })
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(answer(url)))
  })
  return { origin, got }
}

/** The ID token of the project in `texts` that names `sub`, wherever it stands. */
const ownTokenIn = (sub: string, texts: readonly string[]): string | null =>
  texts
    .flatMap(text => text.match(/[\w-]+\.[\w-]+\.[\w-]+/g) ?? [])
    .find(token => {
      const claims = JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString())
      return claims.iss === ID_TOKEN_ISSUER && claims.sub === sub
    }) ?? null

/**
 * What the page of an account holds after its sign-in. The lab's sign-in service gave it the first ID token there that names the
 * account's handle; when it holds none, the page never asked that service.
 */
export interface PageHolds {
  readonly stored?: Readonly<Record<string, string>>
  readonly cookies?: PageScript['cookies']
  /** The bearers the page sends to the app's own `/me`, in this order. */
  readonly sends?: readonly string[]
}

export async function dataAddressLab(
  t: TestContext,
  gatewayFor: (data: string) => LabGateway = gatewayAt,
) {
  let scriptAnswer: object = {}
  const app = await receiver(t, path => (path === '/script-login' ? scriptAnswer : {}))
  const [data, other] = [await receiver(t), await receiver(t)]
  const registered = await registerLabProject(
    ...[rpc, null, app.origin, 'app-a', gatewayFor(data.origin)],
  )
  assert.equal(registered.kind, 'registered', JSON.stringify(registered))
  const projectId: string = registered.projectId
  const givenTo = new Map<string, string>()
  const routes = await scriptedFirebase(t, email => givenTo.get(email) ?? null)
  registerLabVendorRoutes(
    store(),
    registerLabVendorRoutesSchema.parse({ requestId: randomUUID(), projectId, routes }),
  )
  const ids = new Map<string, string>()
  const add = (handle: string, at: readonly string[], more: object): string => {
    const { id } = createProjectPersona(store(), {
      ...{ requestId: randomUUID(), projectId, handle, roleLabel: 'Member', canaryMarkers: [] },
      ...{ originAllowlist: [...at], authKind: 'login', secret: `lab-${handle}-pass-1` },
      ...more,
    } as Parameters<typeof createProjectPersona>[1])
    ids.set(handle, id)
    return id
  }
  const personas = (handle: string) =>
    resolveRunPersonas(store(), projectId, [ids.get(handle) ?? assert.fail(handle)])
  const signIn = async (script: PageScript, id: string) => {
    const manager = new ScriptedSignInManager(app.origin, script, {
      ...{ timeoutMs: 5_000, resolveHost: async () => ['127.0.0.1'] },
    })
    t.after(() => manager.stopAll())
    return manager.authenticatePersona(store(), projectId, id).then(succeeded)
  }
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const usual = [app.origin, data.origin]
  return {
    ...{ projectId, app, data, other, usual },
    /** An account that signs in on the app's page. */
    byPage: async (handle: string, holds: PageHolds, at: readonly string[] = usual) => {
      const id = add(handle, at, {
        loginConfig: { adapter: 'browser_session', email: `${handle}@app-a.test` },
      })
      const localStorage = Object.entries(holds.stored ?? {}).map(([name, value]) => ({
        ...{ name, value },
      }))
      const given = ownTokenIn(handle, [
        ...Object.values(holds.stored ?? {}),
        ...(holds.sends ?? []),
      ])
      if (given !== null) givenTo.set(`${handle}@app-a.test`, given)
      const script: PageScript = {
        ...(given === null ? {} : { asksFirebase: true as const }),
        signedIn: async send => {
          for (const token of holds.sends ?? [])
            await send('GET', '/me', { authorization: `Bearer ${token}` })
        },
        cookies: holds.cookies ?? [],
        storage: localStorage.length > 0 ? [{ origin: app.origin, localStorage }] : [],
      }
      return signIn(script, id)
    },
    /** An account that the app's own JSON login signs in; it answers with `answer`. */
    byScript: async (handle: string, answer: object, at: readonly string[] = usual) => {
      scriptAnswer = answer
      const loginUrl = `${app.origin}/script-login`
      const id = add(handle, at, {
        loginConfig: {
          ...{ adapter: 'json', email: `${handle}@app-a.test`, loginUrl },
          tokenJsonPath: 'access_token',
        },
      })
      return signIn({ signedIn: async () => {}, cookies: [] }, id)
    },
    /** An account with a credential that somebody pasted. */
    byHand: (handle: string, kind: 'bearer' | 'cookie', secret: string) =>
      add(handle, usual, { authKind: kind, secret }),
    /** One request of a scan, as `handle` or as nobody; what arrived is in the server's `got`. */
    ask: async (handle: string | null, origin: string, pathAndQuery = '/scan') => {
      const granted = handle === null ? new Map() : personas(handle)
      return broker.executeHttp(
        {
          ...{ origin, method: 'GET', pathAndQuery, headers: {}, followRedirects: false },
          ...(handle === null ? {} : { persona: handle }),
          ...{ hopCustody: 'shared_explore', egress: { plane: 'script_http', roundId: null } },
        },
        {
          ...{ origin, tier: 2, maxRpsPerOrigin: 50, allowLocalLab: true, personas: granted },
          ...{ secrets: personaSecrets(granted), canRead: () => true, audit: () => {} },
        },
        AbortSignal.timeout(5_000),
      )
    },
  }
}

/** The credentials of the scan's own requests that arrived, without those of a sign-in. */
export const askedWith = (got: readonly Arrival[]) =>
  got
    .filter(({ path }) => path === '/scan')
    .map(({ authorization, cookie }) => ({ authorization, cookie }))

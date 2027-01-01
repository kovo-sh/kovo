/**
 * A loopback app whose sign-in issues request headers, one persona of it, and the real `PersonaAuthManager` and
 * `RequestBroker` over them. The app decides what each sign-in issues and how its API answers; nothing is stubbed.
 */
import { requireCanonicalOrigin } from '../../src/server/core/ports/floor-and-load.ts'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import type { IncomingHttpHeaders } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import type { PersonaLoginConfig } from '../../src/domain.ts'
import { testPersonaAuth } from '../../src/server/boundary/auth/persona-auth-probe.ts'
import type { AfterSignIn } from '../../src/server/boundary/auth/persona-auth-types.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  personaSecrets,
  resolveRunPersonas,
} from '../../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { GlobalKillSwitch } from '../../src/server/kill-switch.ts'
import { Store } from '../../src/server/store.ts'
import { listenDisposable } from './disposable.ts'
import { ScriptedSignInManager, type PageScript } from './scripted-sign-in-browser.ts'
import { withEnv } from './with-env.ts'
import { succeeded } from './sign-in-result.ts'

export const ADA = 'ada@app-a.test'
export const BEA = 'bea@app-a.test'
export const LAB_PASSWORD = 'issued-header-pass-51c9'

export interface LabAnswer {
  readonly status: number
  readonly body?: unknown
  readonly headers?: Readonly<Record<string, string>>
}

export interface IssuedHeaderApp {
  /** The headers the `n`th sign-in (from 1) of `email` issues; the page sends all of them on every request. */
  readonly issue: (n: number, email: string) => Readonly<Record<string, string>>
  /** How `GET`s other than the public `/` shell are answered. */
  readonly answer: (headers: IncomingHttpHeaders, path: string) => LabAnswer
  /** What the signed-in page requests, `GET` unless it says `POST /path`; `/api/me` alone by default. */
  readonly pages?: readonly string[]
  /** What the browser holds and sends once signed in. */
  readonly cookies?: ReadonlyArray<{ name: string; value: string }>
  /** Another answer for the `n`th sign-in in all; undefined signs in. */
  readonly refuse?: (n: number) => LabAnswer | undefined
  readonly login?: Partial<PersonaLoginConfig>
  readonly oneTimeCode?: true
}

export async function issuedHeaderLab(t: TestContext, app: IssuedHeaderApp) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const count = { all: 0, [ADA]: 0, [BEA]: 0 } as Record<string, number>
  const codes: string[] = []
  const requests: Array<{ path: string; headers: IncomingHttpHeaders }> = []
  let signingIn = ADA
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const reply = ({ status, body = {}, headers = {} }: LabAnswer) =>
      res
        .writeHead(status, { 'content-type': 'application/json', ...headers })
        .end(typeof body === 'string' ? body : JSON.stringify(body))
    if (req.url!.startsWith('/auth/')) {
      const typed = JSON.parse(raw) as { email?: string; code?: string }
      if (typed.code === undefined) {
        signingIn = typed.email!
        const n = (count.all = count.all! + 1)
        const refused = app.refuse?.(n)
        if (refused !== undefined) return void reply(refused)
        if (app.oneTimeCode) return void reply({ status: 200 })
      } else {
        if (codes.includes(typed.code)) return void reply({ status: 401 })
        codes.push(typed.code)
      }
      const n = (count[signingIn] = count[signingIn]! + 1)
      return void reply({ status: 200, body: app.issue(n, signingIn) })
    }
    if (req.url === '/') return void res.writeHead(200).end('<div id="app"></div>')
    requests.push({ path: req.url!, headers: req.headers })
    reply(app.answer(req.headers, req.url!))
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-issued-headers-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Issued headers', seeds: [origin] },
    environment: 'local-lab',
  })
  const cookies = app.cookies ?? []
  const cookie = cookies.map(({ name, value }) => `${name}=${value}`).join('; ')
  const page: PageScript = {
    signedIn: async (send, { body }) => {
      const issued = JSON.parse(body) as Record<string, string>
      const headers = { ...issued, ...(cookie ? { cookie } : {}) }
      for (const page of app.pages ?? ['/api/me']) {
        const [path, method = 'GET'] = page.split(' ').reverse()
        await send(method, path!, headers, method === 'GET' ? undefined : '{}')
      }
    },
    cookies,
    ...(app.oneTimeCode ? { oneTimeCode: true } : {}),
  }
  const killSwitch = new GlobalKillSwitch()
  const manager = new ScriptedSignInManager(origin, page, {
    ...{ timeoutMs: 2_000, killSwitch },
    resolveHost: async () => ['127.0.0.1'],
  })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const ids = new Map<string, string>()
  /** The id of the persona `handle`, added on first use. */
  const idOf = (handle: string): string => {
    const id =
      ids.get(handle) ??
      createProjectPersona(storage, {
        ...{ requestId: randomUUID(), projectId, handle, roleLabel: 'Member' },
        ...{ originAllowlist: [origin], authKind: 'login', secret: LAB_PASSWORD },
        canaryMarkers: [],
        loginConfig: {
          ...{ adapter: 'browser_session', email: `${handle}@app-a.test` },
          ...app.login,
        },
      }).id
    ids.set(handle, id)
    return id
  }
  const personas = (handle = 'ada') => resolveRunPersonas(storage, projectId, [idOf(handle)])
  const persona = (handle = 'ada') => personas(handle).get(handle)!
  /** One sign-in, as the manager tells it. */
  const attempt = (
    handle = 'ada',
    options: { persist?: boolean; afterSignIn?: AfterSignIn; signal?: AbortSignal } = {},
  ) => {
    const { signal, ...rest } = options
    return manager.authenticatePersona(storage, projectId, idOf(handle), signal, undefined, rest)
  }
  return {
    ...{ origin, storage, projectId, manager, broker, killSwitch, requests, codes, idOf },
    ...{ personas, persona },
    /** Sign-in requests the app got in all. */
    signIns: () => count.all!,
    signIn: (...args: Parameters<typeof attempt>) => attempt(...args).then(succeeded),
    attempt,
    test: (path?: string) =>
      testPersonaAuth(
        ...([storage, broker] as const),
        { projectId, personaId: idOf('ada'), ...(path === undefined ? {} : { path }) },
        manager,
      ),
    header: (handle = 'ada') => buildPersonaHeader(persona(handle), requireCanonicalOrigin(origin)),
    companions: () => persona().session?.headerCustody?.companions[origin] ?? {},
    needles: () => personaSecrets(personas()).map(({ value }) => value),
    sessionFile: (handle = 'ada') => readFileSync(persona(handle).sessionPath!, 'utf8'),
    /** One brokered request of `ada`, and the headers the app got first. */
    send: async (path: string, headers: Record<string, string> = {}, followRedirects = false) => {
      const granted = personas()
      const before = requests.length
      const result = await broker.executeHttp(
        {
          ...{ origin, method: 'GET', pathAndQuery: path, headers, persona: 'ada' },
          ...{ followRedirects, hopCustody: 'shared_explore' },
          egress: { plane: 'script_http', roundId: null },
        },
        {
          ...{ origin, tier: 2, maxRpsPerOrigin: 50, allowLocalLab: true, personas: granted },
          ...{ secrets: personaSecrets(granted), canRead: () => true, audit: () => {} },
        },
        AbortSignal.timeout(5_000),
      )
      return { result, got: requests[before]!.headers }
    },
  }
}

/**
 * The sign-in side of a booted lab's `kovo-ext` service (`lab-external-host.ts`), when its lab file has `signIn`. The
 * plain OpenID Connect issuer is the host's own {@link MockOidcProvider}; Google, Microsoft and Auth0 sign-in, on their
 * real hosts, are more of them recording into that provider's issuance ledger. Each signs its tokens and refuses unknown
 * clients, wrong secrets, unregistered redirect URIs, forged or reused codes and tokens it did not sign. This module
 * adds only the vendors' paths and shapes (`lab-idp-shapes.ts`), the sign-in page, and its own part of the saved state.
 *
 * Nobody signs in without the account's password: `/authorize` sends the browser to {@link LAB_IDP_SIGN_IN_PATH} with a
 * sealed copy of the request, and only a valid {@link labIdpProof} mints the one-time consent ticket the provider
 * redeems for a code. The app's own `login_hint` is dropped, so a crafted link never picks the account.
 *
 * Each sealed request is its own, and good for one answer: a code, which the seal key derives from it, or an ID token. The
 * issuance ledger, which outlives a restart, says whether that was given out.
 *
 * Accounts are those of the lab file. Only Auth0's may change while the lab runs, when a client of the tenant has `management`: then
 * they are users of an {@link Auth0Directory}, saved with the rest, and each lab clone has a copy ({@link LabIdp.forClone}).
 */
import { createHmac, createPublicKey, randomBytes, timingSafeEqual } from 'node:crypto'
import { z } from 'zod'
import { isPreflight } from '../../../../packages/cli/assets/lab-ext/cross-origin.mjs'
import { labVendorOrigin } from '../../../domain/lab-vendor-routes.ts'
import {
  LAB_IDP_FIELDS,
  LAB_IDP_SIGN_IN_PATH,
  labIdpProof,
} from '../../core/auth/lab-idp-challenge.ts'
import { LAB_IDP_TOKEN_LIFETIME_SEC } from '../../core/budgets/run-safety-budgets-lab.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ExtHttpReply, ExtHttpRequest } from './ext-mock-http.ts'
import { MockOidcProvider } from './ext-mock-oidc.ts'
import { errorAtApp } from './ext-oidc-response.ts'
import {
  auth0PageHeaders,
  auth0Refusal,
  auth0Rules,
  auth0SignOut,
  auth0TokenRequest,
} from './lab-idp-auth0.ts'
import { Auth0Directory, auth0DirectorySchema } from './lab-idp-auth0-directory.ts'
import { auth0Management } from './lab-idp-auth0-management.ts'
import type { Auth0MailSender } from './lab-idp-auth0-management-answers.ts'
import { labIdpConfigSchema } from './lab-idp-config.ts'
import type {
  LabIdpAccount,
  LabIdpAuth0Config,
  LabIdpConfig,
  LabIdpProviderConfig,
  LabIdpVendorConfig,
} from './lab-idp-config.ts'
import {
  googleTokenInfo,
  LAB_AVATAR_SVG,
  labIdpClients,
  labIdpDiscovery,
  labIdpEndpoint,
  labIdpIssuer,
  labIdpProfile,
  labIdpRules,
  labIdpSubject,
} from './lab-idp-shapes.ts'
import type { LabIdpEndpoint } from './lab-idp-shapes.ts'

const sealedRequestSchema = z.strictObject({
  provider: z.enum(['google', 'microsoft', 'oidc', 'auth0']),
  query: z.string(),
  /** Tells two starts of the same sign-in apart. */
  start: z.string().min(1),
  /** Where the issuance ledger stood at the start: what this request gives out is recorded from there on. */
  since: z.number().int().nonnegative(),
})

/** One provider as `lab-idp.ts` drives it: `base` is the path prefix of its own routes (its issuer's path). */
interface Served {
  readonly kind: LabIdpProviderConfig['kind']
  readonly provider: MockOidcProvider
  readonly base: string
}
interface ServedVendor extends Served {
  readonly config: LabIdpVendorConfig
}

/** What a restart must keep: the settings, the key sealing open sign-in pages, and the vendors' own provider state. */
const labIdpStateSchema = z.strictObject({
  config: labIdpConfigSchema,
  sealKey: z.string().min(1),
  vendors: z.array(
    z.strictObject({ kind: z.enum(['google', 'microsoft', 'auth0']), state: z.unknown() }),
  ),
  /** The users and organizations of the Auth0 tenant; absent unless an app may change them. */
  directory: auth0DirectorySchema.optional(),
})
export type LabIdpState = z.infer<typeof labIdpStateSchema>

export interface LabIdpOptions {
  /** The lab's own provider: it serves the plain issuer and holds the one issuance ledger. */
  readonly primary: MockOidcProvider
  readonly grantBudgetBytes: number
  readonly nowMs: () => number
  /** One line of the service's own log; never a query, a header or a body. */
  readonly log: (line: string) => void
  /** Hands a mail of the Auth0 tenant to the lab's own mail catcher. */
  readonly sendMail: Auth0MailSender
}

const basePath = (issuer: string): string => {
  const { pathname } = new URL(issuer)
  return pathname.endsWith('/') ? pathname.slice(0, -1) : pathname
}

const reply = (status: number, type: string, body: string): ExtHttpReply => ({
  status,
  headers: [
    ['content-type', type],
    ['cache-control', 'no-store'],
  ],
  body,
})
const json = (status: number, value: unknown): ExtHttpReply =>
  reply(status, 'application/json', JSON.stringify(value))
const unreadJson = (): ExtHttpReply =>
  json(400, { error: 'invalid_request', error_description: 'the JSON body is not valid' })
const page = (status: number, body: string): ExtHttpReply =>
  reply(status, 'text/html; charset=utf-8', `<!doctype html><title>Kovo lab sign-in</title>${body}`)

const authorizeQuery = (req: ExtHttpRequest, url: URL): URLSearchParams =>
  req.method === 'POST' ? new URLSearchParams(req.body.toString('utf8')) : url.searchParams

/**
 * Google's userinfo also takes the access token as `?access_token=`. It becomes the bearer header the provider checks,
 * so both ways pass the same check; null for a request that sends more than one token (RFC 6750 section 2).
 */
function withQueryToken(req: ExtHttpRequest, url: URL): ExtHttpRequest | null {
  const [token, ...more] = url.searchParams.getAll('access_token')
  if (token === undefined) return req
  const hasHeader = req.headers.some(([name]) => name.toLowerCase() === 'authorization')
  if (hasHeader || more.length > 0) return null
  return { ...req, headers: [...req.headers, ['authorization', `Bearer ${token}`]] }
}

const bearerOf = ({ headers }: ExtHttpRequest): string | null => {
  const header = headers.find(([name]) => name.toLowerCase() === 'authorization')?.[1] ?? ''
  return header.toLowerCase().startsWith('bearer ') ? header.slice(7).trim() : null
}

function sameText(a: string, b: string): boolean {
  const [x, y] = [Buffer.from(a), Buffer.from(b)]
  return x.length === y.length && timingSafeEqual(x, y)
}

interface LabIdpParts {
  readonly config: LabIdpConfig
  readonly sealKey: Buffer
  readonly primary: Served
  readonly vendors: readonly ServedVendor[]
  /** Null: every account is as the settings have it. */
  readonly directory: Auth0Directory | null
  readonly nowMs: () => number
  readonly log: (line: string) => void
  readonly sendMail: Auth0MailSender
}

export class LabIdp {
  readonly #parts: LabIdpParts
  readonly #primary: Served
  readonly #vendors: readonly ServedVendor[]
  readonly #accounts: ReadonlyMap<string, LabIdpAccount>
  readonly #sealKey: Buffer
  readonly #config: LabIdpConfig
  readonly #directory: Auth0Directory | null
  readonly #nowMs: () => number
  readonly #log: (line: string) => void

  constructor(parts: LabIdpParts) {
    this.#parts = parts
    this.#log = parts.log
    this.#config = parts.config
    this.#nowMs = parts.nowMs
    this.#sealKey = parts.sealKey
    this.#accounts = new Map(parts.config.accounts.map(a => [a.email, a]))
    this.#primary = parts.primary
    this.#vendors = parts.vendors
    this.#directory = parts.directory
  }

  static #from(state: LabIdpState, options: LabIdpOptions): LabIdp {
    const { primary, nowMs, grantBudgetBytes, log, sendMail } = options
    let directory: Auth0Directory | null = null
    const vendors = state.config.providers.flatMap((config): ServedVendor[] => {
      if (config.kind === 'oidc') return []
      const issuer = labIdpIssuer(config)
      const saved = state.vendors.find(v => v.kind === config.kind)
      const kept = saved && MockOidcProvider.restore(saved.state, nowMs, primary)
      if (config.kind === 'auth0' && config.clients.some(c => c.management !== undefined))
        directory =
          state.directory !== undefined && kept?.issuer === issuer
            ? Auth0Directory.restore(config, state.directory)
            : Auth0Directory.first(config, state.config.accounts, nowMs())
      // Another tenant is another issuer: its tokens and keys start over.
      const provider =
        kept?.issuer === issuer
          ? kept
          : MockOidcProvider.create(
              { issuer, tokenLifetimeSec: LAB_IDP_TOKEN_LIFETIME_SEC, grantBudgetBytes },
              nowMs,
              primary,
            )
      return [{ kind: config.kind, config, provider, base: basePath(issuer) }]
    })
    for (const own of state.config.providers) {
      const provider = vendors.find(v => v.kind === own.kind)?.provider ?? primary
      provider.serveRules(labIdpRules(own, provider.userinfoEndpoint, directory, nowMs))
    }
    const sealKey = Buffer.from(state.sealKey, 'base64url')
    const own: Served = { kind: 'oidc', provider: primary, base: basePath(primary.issuer) }
    return new LabIdp({
      ...{ config: state.config, sealKey, primary: own, vendors, directory, nowMs, log, sendMail },
    })
  }

  /**
   * What a lab clone's app asks: a copy of every provider and of the users, roles and organizations, so that what the app does there
   * ends with the clone. `primary`: the clone's copy of the lab's own provider, whose ledger the others record into. `sendMail`: to
   * the clone's own mail catcher.
   */
  forClone(primary: MockOidcProvider, sendMail: Auth0MailSender): LabIdp {
    const directory = this.#directory?.copy() ?? null
    const vendors = this.#vendors.map(vendor => {
      const provider = vendor.provider.clone(primary)
      if (vendor.config.kind === 'auth0' && directory !== null)
        provider.serveRules(auth0Rules(vendor.config, directory, this.#nowMs))
      return { ...vendor, provider }
    })
    const own = { ...this.#primary, provider: primary }
    return new LabIdp({ ...this.#parts, primary: own, vendors, directory, sendMail })
  }

  static restore(raw: unknown, options: LabIdpOptions): LabIdp {
    return LabIdp.#from(labIdpStateSchema.parse(raw), options)
  }

  /**
   * Serve exactly `config`'s clients and accounts, on the lab's own issuer too. `previous` (the state this lab saved
   * before) keeps the signing keys, open grants and account bindings.
   */
  static configure(
    config: LabIdpConfig,
    previous: LabIdpState | null,
    options: LabIdpOptions,
  ): LabIdp {
    const sealKey = previous?.sealKey ?? randomBytes(32).toString('base64url')
    const kept = previous?.directory
    const idp = LabIdp.#from(
      {
        ...{ config, sealKey, vendors: previous?.vendors ?? [] },
        ...(kept === undefined ? {} : { directory: kept }),
      },
      options,
    )
    const register = (provider: MockOidcProvider, own: LabIdpProviderConfig | undefined): void =>
      provider.replaceRegistrations(
        own === undefined ? [] : labIdpClients(own),
        own === undefined
          ? []
          : config.accounts.map(account => {
              const { sub, claims } = labIdpSubject(own, account, config.claimNames)
              return [sub, claims] as const
            }),
      )
    register(
      options.primary,
      config.providers.find(p => p.kind === 'oidc'),
    )
    for (const vendor of idp.#vendors) register(vendor.provider, vendor.config)
    return idp
  }

  snapshot(): LabIdpState {
    return {
      config: this.#config,
      sealKey: this.#sealKey.toString('base64url'),
      vendors: this.#vendors.map(v => ({ kind: v.config.kind, state: v.provider.snapshot() })),
      ...(this.#directory === null ? {} : { directory: this.#directory.snapshot() }),
    }
  }

  /** Answer one request (`host`: the Host header without a port): the lab's own issuer's name, or a vendor's host. */
  handle(host: string, req: ExtHttpRequest): ExtHttpReply {
    if (!req.path.startsWith('/')) return json(404, { error: 'not_found' })
    const url = new URL(`https://lab.invalid${req.path}`)
    for (const { config } of this.#vendors)
      if (config.kind === 'auth0' && config.domain === host)
        return this.#auth0Answer(config, req, url)
    return this.#answer(host, req, url)
  }

  /** The tenant's answer, with what a page of a listed address needs to read it. */
  #auth0Answer(tenant: LabIdpAuth0Config, req: ExtHttpRequest, url: URL): ExtHttpReply {
    const path = url.pathname
    const origin = req.headers.find(([name]) => name.toLowerCase() === 'origin')?.[1]
    const asked = { method: req.method, origin }
    const forPage = auth0PageHeaders(tenant, path, asked)
    const own: ExtHttpReply =
      forPage !== null && isPreflight(asked)
        ? { status: 204, headers: [], body: '' }
        : this.#answer(tenant.domain, req, url)
    const answer = { ...own, headers: [...own.headers, ...(forPage ?? [])] }
    const line = auth0Refusal({ method: req.method, path }, answer)
    if (line !== null) this.#log(line)
    return answer
  }

  #answer(host: string, req: ExtHttpRequest, url: URL): ExtHttpReply {
    // A request that names no host is at none of the lab's.
    if (url.pathname === LAB_IDP_SIGN_IN_PATH && host !== '') return this.#signIn(host, req, url)
    if (host === new URL(this.#primary.provider.issuer).hostname) {
      return url.pathname === `${this.#primary.base}/authorize`
        ? this.#authorize(this.#primary, authorizeQuery(req, url))
        : this.#primary.provider.handle(req)
    }
    for (const served of this.#vendors) {
      const endpoint = labIdpEndpoint(served.config, host, url.pathname)
      if (endpoint !== null) return this.#serve(served, endpoint, req, url)
    }
    return json(404, {
      error: 'not_found',
      error_description: `Kovo's fake sign-in provider does not serve ${host}${url.pathname}`,
    })
  }

  #serve(
    served: ServedVendor,
    endpoint: LabIdpEndpoint,
    req: ExtHttpRequest,
    url: URL,
  ): ExtHttpReply {
    const { provider, base } = served
    switch (endpoint.kind) {
      case 'discovery':
        return json(200, labIdpDiscovery(served.config, endpoint))
      case 'jwks':
        return provider.handle({ ...req, path: `${base}/jwks.json` })
      case 'pem_keys': {
        const { kid, n, e } = provider.publicJwk
        const key = createPublicKey({ key: { kty: 'RSA', n, e }, format: 'jwk' })
        return json(200, { [kid]: key.export({ type: 'spki', format: 'pem' }) })
      }
      case 'token': {
        const asked = served.kind === 'auth0' ? auth0TokenRequest(req) : req
        return asked === null ? unreadJson() : provider.handle({ ...asked, path: `${base}/token` })
      }
      case 'revoke': {
        const asked = auth0TokenRequest(req)
        return asked === null ? unreadJson() : provider.revoke(asked)
      }
      case 'management': {
        const token = bearerOf(req)
        const read = token === null ? null : provider.readToken(token)
        const { tenant } = endpoint
        const [directory, nowMs, { sendMail }] = [this.#directory, this.#nowMs(), this.#parts]
        return auth0Management({ provider: tenant, directory, nowMs, sendMail }, req, url, read)
      }
      case 'sign_out':
        return this.#signOut(provider, endpoint, req, url)
      case 'userinfo': {
        const asked = served.kind === 'google' ? withQueryToken(req, url) : req
        if (asked === null)
          return json(400, {
            error: 'invalid_request',
            error_description: 'send the access token once: as a bearer header or as access_token',
          })
        const answer = provider.handle({ ...asked, path: `${base}/userinfo` })
        if (answer.status !== 200) return answer
        const claims = z.record(z.string(), z.unknown()).parse(JSON.parse(answer.body))
        return json(200, labIdpProfile(endpoint.profile, claims))
      }
      case 'avatar':
        return reply(200, 'image/svg+xml', LAB_AVATAR_SVG)
      case 'tokeninfo':
        return this.#tokenInfo(provider, endpoint.version, req, url)
      case 'authorize':
        return this.#authorize(served, authorizeQuery(req, url))
    }
  }

  /** Auth0's sign-out: the fake keeps no session, so it only sends the browser back to where the app may have it. */
  #signOut(
    provider: MockOidcProvider,
    { way, tenant }: Extract<LabIdpEndpoint, { kind: 'sign_out' }>,
    req: ExtHttpRequest,
    url: URL,
  ): ExtHttpReply {
    const takes = way === 'v2' ? ['GET'] : ['GET', 'POST']
    if (!takes.includes(req.method)) return page(405, `<p>Send ${takes.join(' or ')}.</p>`)
    const asked = authorizeQuery(req, url)
    const to = auth0SignOut(tenant, way, asked, token => provider.clientOfIdToken(token))
    switch (to.kind) {
      case 'leads_to':
        return {
          status: 302,
          headers: [
            ['location', to.href],
            ['cache-control', 'no-store'],
          ],
          body: '',
        }
      case 'stays':
        return page(200, '<p>You are signed out.</p>')
      case 'refused':
        return page(400, `<h1>Kovo lab: not a sign-out Auth0 would do</h1><p>${to.why}</p>`)
      default:
        return assertNever(to, 'Auth0SignOut')
    }
  }

  /** Google's token check: an ID token or an access token, each only under its own name (query, form or bearer header). */
  #tokenInfo(
    provider: MockOidcProvider,
    version: Extract<LabIdpEndpoint, { kind: 'tokeninfo' }>['version'],
    req: ExtHttpRequest,
    url: URL,
  ): ExtHttpReply {
    const form = new URLSearchParams(req.method === 'POST' ? req.body.toString('utf8') : '')
    const sent = (name: string) => url.searchParams.get(name) ?? form.get(name)
    const idToken = sent('id_token')
    const token = idToken ?? sent('access_token') ?? bearerOf(req)
    const refused = (description: string) =>
      json(400, { error: 'invalid_token', error_description: description })
    if (token === null) return refused('either access_token, id_token, or token_handle required')
    const checked = provider.checkToken(token)
    if (checked?.kind !== (idToken === null ? 'access_token' : 'id_token'))
      return refused('Invalid Value')
    return json(200, googleTokenInfo(version, checked, this.#nowMs()))
  }

  #authorize(served: Served, asked: URLSearchParams): ExtHttpReply {
    const query = new URLSearchParams(asked)
    query.delete('login_hint')
    const mode = query.get('response_mode')
    const takesMode = mode === 'query' || (mode === 'form_post' && served.provider.takesForms)
    if (mode !== null && !takesMode)
      return json(400, {
        error: 'invalid_request',
        error_description: `response_mode ${mode} is not supported by Kovo's fake sign-in provider`,
      })
    // Google adds `openid` itself when an app asks only for the email or profile scope.
    const scopes = (query.get('scope') ?? '').split(' ')
    if (served.kind === 'google' && !scopes.includes('openid'))
      query.set('scope', ['openid', ...scopes].join(' ').trim())
    // With no hint and no auto-consent subject, a request the provider would accept answers `login_required`.
    const answer = this.#providerAuthorize(served, query)
    if (errorAtApp(answer) !== 'login_required' || query.get('prompt') === 'none') return answer
    const request = this.#seal({
      provider: served.kind,
      query: query.toString(),
      start: randomBytes(16).toString('base64url'),
      since: this.#primary.provider.nextIssuance,
    })
    return {
      status: 302,
      headers: [
        ['location', `${LAB_IDP_SIGN_IN_PATH}?${new URLSearchParams({ request }).toString()}`],
        ['cache-control', 'no-store'],
      ],
      body: '',
    }
  }

  #providerAuthorize(served: Served, query: URLSearchParams): ExtHttpReply {
    return served.provider.handle({
      method: 'GET',
      path: `${served.base}/authorize?${query.toString()}`,
      headers: [],
      body: Buffer.alloc(0),
    })
  }

  #signIn(host: string, req: ExtHttpRequest, url: URL): ExtHttpReply {
    const request = url.searchParams.get('request') ?? ''
    const asked = this.#open(request)
    const served = [this.#primary, ...this.#vendors].find(s => s.kind === asked?.provider)
    const code = this.#mac(`code\n${request}`)
    const query = new URLSearchParams(asked?.query)
    if (
      asked === null ||
      served === undefined ||
      served.provider.mayHaveAnswered(query, code, asked.since)
    )
      return page(400, '<p>This sign-in link is not valid any more. Start again from the app.</p>')
    if (req.method !== 'POST')
      return page(
        200,
        '<h1>Kovo lab sign-in</h1><p>Only Kovo signs its lab test accounts in here.</p><form method="post">' +
          `<input name="${LAB_IDP_FIELDS.account}" autocomplete="off">` +
          `<input name="${LAB_IDP_FIELDS.proof}" autocomplete="off"><button type="submit">Sign in</button></form>`,
      )
    const form = new URLSearchParams(req.body.toString('utf8'))
    const own = this.#config.providers.find(p => p.kind === served.kind)
    if (own === undefined) return page(400, '<p>This lab does not sign in with this provider.</p>')
    const account = this.#accountOf(own, form.get(LAB_IDP_FIELDS.account) ?? '')
    const proof = form.get(LAB_IDP_FIELDS.proof) ?? ''
    const origin = labVendorOrigin(host)
    if (
      account === null ||
      !sameText(proof, labIdpProof(account.password, { origin, request }, account.email))
    )
      return page(403, '<p>No lab test account with this email and password.</p>')
    const { email, sub } = account
    if (this.#directory !== null && own.kind === 'auth0') served.provider.releaseConsent(email, sub)
    query.set('login_hint', served.provider.issueConsentTicket(email, sub))
    return served.provider.authorizeWithCode(query, code)
  }

  /** Who signs in at the provider with this address, as it was typed; null when nobody can. */
  #accountOf(
    own: LabIdpProviderConfig,
    email: string,
  ): { email: string; password: string; sub: string } | null {
    if (own.kind === 'auth0' && this.#directory !== null) {
      const user = this.#directory.byEmail(email)
      return user === null ? null : { email, password: user.password, sub: user.user_id }
    }
    const account = this.#accounts.get(email)
    if (account === undefined) return null
    const { sub } = labIdpSubject(own, account, this.#config.claimNames)
    return { email, password: account.password, sub }
  }

  #mac(payload: string): string {
    return createHmac('sha256', this.#sealKey).update(payload).digest('base64url')
  }

  #seal(request: z.infer<typeof sealedRequestSchema>): string {
    const payload = Buffer.from(JSON.stringify(request)).toString('base64url')
    return `${payload}.${this.#mac(payload)}`
  }

  /** A sign-in request this provider sealed; null for anything else, one that a version before this one sealed included. */
  #open(sealed: string): z.infer<typeof sealedRequestSchema> | null {
    const dot = sealed.indexOf('.')
    const payload = sealed.slice(0, Math.max(dot, 0))
    if (dot <= 0 || !sameText(sealed.slice(dot + 1), this.#mac(payload))) return null
    const sealedRequest: unknown = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
    return sealedRequestSchema.safeParse(sealedRequest).data ?? null
  }
}

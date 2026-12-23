/**
 * Kovo's fake sign-in provider inside a booted lab: the real hosts of Google and Microsoft sign-in, and a plain OpenID
 * Connect issuer, each over its own {@link MockOidcProvider} (`mock-idp`), which signs the tokens, keeps the issuance
 * ledger and refuses unknown clients, wrong secrets, unregistered redirect URIs, forged or reused codes and tokens it
 * did not sign. This module adds only the vendors' paths and shapes (`lab-idp-shapes.ts`) and the sign-in page.
 *
 * Nobody signs in without the account's password: `/authorize` sends the browser to {@link LAB_IDP_SIGN_IN_PATH} with a
 * sealed copy of the request, and only a valid {@link labIdpProof} mints the one-time consent ticket the provider
 * redeems for a code. The app's own `login_hint` is dropped, so a crafted link never picks the account.
 */
import { createHmac, createPublicKey, randomBytes, timingSafeEqual } from 'node:crypto'
import { z } from 'zod'
import {
  LAB_IDP_FIELDS,
  LAB_IDP_SIGN_IN_PATH,
  labIdpProof,
} from '../../core/auth/lab-idp-challenge.ts'
import type { ExtHttpReply, ExtHttpRequest } from './ext-mock-http.ts'
import { MockOidcProvider } from './ext-mock-oidc.ts'
import type { LabIdpAccount, LabIdpConfig, LabIdpProviderConfig } from './lab-idp-config.ts'
import {
  labIdpDiscovery,
  labIdpEndpoint,
  labIdpIssuer,
  labIdpProfile,
  labIdpSubject,
} from './lab-idp-shapes.ts'
import type { LabIdpEndpoint } from './lab-idp-shapes.ts'

const TOKEN_LIFETIME_SEC = 3600
/** How long a sign-in page stays answerable. */
const SIGN_IN_LIFETIME_MS = 10 * 60_000

const sealedRequestSchema = z.strictObject({
  provider: z.enum(['google', 'microsoft', 'oidc']),
  query: z.string(),
  expiresAtMs: z.number(),
})

interface Served {
  readonly config: LabIdpProviderConfig
  readonly provider: MockOidcProvider
  /** Path prefix of the provider's own routes (its issuer's path). */
  readonly base: string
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
const page = (status: number, body: string): ExtHttpReply =>
  reply(status, 'text/html; charset=utf-8', `<!doctype html><title>Kovo lab sign-in</title>${body}`)

const locationOf = (answer: ExtHttpReply): string | null =>
  answer.headers.find(([name]) => name === 'location')?.[1] ?? null

function sameText(a: string, b: string): boolean {
  const [x, y] = [Buffer.from(a), Buffer.from(b)]
  return x.length === y.length && timingSafeEqual(x, y)
}

export class LabIdp {
  readonly #served: readonly Served[]
  readonly #accounts: ReadonlyMap<string, LabIdpAccount>
  readonly #sealKey = randomBytes(32)
  readonly #config: LabIdpConfig
  readonly #nowMs: () => number

  constructor(
    config: LabIdpConfig,
    options: { readonly ledgerBudgetBytes: number; readonly nowMs: () => number },
  ) {
    this.#config = config
    this.#nowMs = options.nowMs
    this.#accounts = new Map(config.accounts.map(a => [a.email, a]))
    this.#served = config.providers.map(p => {
      const issuer = labIdpIssuer(p)
      const provider = MockOidcProvider.create(
        {
          issuer,
          tokenLifetimeSec: TOKEN_LIFETIME_SEC,
          grantBudgetBytes: options.ledgerBudgetBytes,
        },
        options.nowMs,
      )
      provider.upsertClient(p.client)
      for (const account of config.accounts) {
        const { sub, claims } = labIdpSubject(p, account, config.claimNames)
        provider.upsertSubject(sub, claims)
      }
      const { pathname } = new URL(issuer)
      return { config: p, provider, base: pathname === '/' ? '' : pathname }
    })
  }

  /** Answer one request to a routed host (`host`: the Host header without a port). */
  handle(host: string, req: ExtHttpRequest): ExtHttpReply {
    if (!req.path.startsWith('/')) return json(404, { error: 'not_found' })
    const url = new URL(`https://lab.invalid${req.path}`)
    if (url.pathname === LAB_IDP_SIGN_IN_PATH) return this.#signIn(req, url)
    for (const served of this.#served) {
      const endpoint = labIdpEndpoint(served.config, host, url.pathname)
      if (endpoint !== null) return this.#serve(served, endpoint, req, url)
    }
    return json(404, {
      error: 'not_found',
      error_description: `Kovo's fake sign-in provider does not serve ${host}${url.pathname}`,
    })
  }

  #serve(served: Served, endpoint: LabIdpEndpoint, req: ExtHttpRequest, url: URL): ExtHttpReply {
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
      case 'token':
        return provider.handle({ ...req, path: `${base}/token` })
      case 'userinfo': {
        const answer = provider.handle({ ...req, path: `${base}/userinfo` })
        if (answer.status !== 200) return answer
        const claims = z.record(z.string(), z.unknown()).parse(JSON.parse(answer.body))
        return json(200, labIdpProfile(endpoint.profile, claims))
      }
      case 'authorize':
        return this.#authorize(
          served,
          req.method === 'POST' ? new URLSearchParams(req.body.toString('utf8')) : url.searchParams,
        )
    }
  }

  #authorize(served: Served, asked: URLSearchParams): ExtHttpReply {
    const query = new URLSearchParams(asked)
    query.delete('login_hint')
    const mode = query.get('response_mode')
    if (mode !== null && mode !== 'query')
      return json(400, {
        error: 'invalid_request',
        error_description: `response_mode ${mode} is not supported by Kovo's fake sign-in provider`,
      })
    // Google adds `openid` itself when an app asks only for the email or profile scope.
    const scopes = (query.get('scope') ?? '').split(' ')
    if (served.config.kind === 'google' && !scopes.includes('openid'))
      query.set('scope', ['openid', ...scopes].join(' ').trim())
    // With no hint and no auto-consent subject, a request the provider would accept answers `login_required`.
    const answer = this.#providerAuthorize(served, query)
    const location = locationOf(answer)
    const error = location === null ? null : new URL(location).searchParams.get('error')
    if (error !== 'login_required' || query.get('prompt') === 'none') return answer
    const request = this.#seal({
      provider: served.config.kind,
      query: query.toString(),
      expiresAtMs: this.#nowMs() + SIGN_IN_LIFETIME_MS,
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

  #signIn(req: ExtHttpRequest, url: URL): ExtHttpReply {
    const request = url.searchParams.get('request') ?? ''
    const asked = this.#open(request)
    const served = this.#served.find(s => s.config.kind === asked?.provider)
    if (asked === null || served === undefined)
      return page(400, '<p>This sign-in link is not valid any more. Start again from the app.</p>')
    if (req.method !== 'POST')
      return page(
        200,
        '<h1>Kovo lab sign-in</h1><p>Only Kovo signs its lab test accounts in here.</p><form method="post">' +
          `<input name="${LAB_IDP_FIELDS.account}" autocomplete="off">` +
          `<input name="${LAB_IDP_FIELDS.proof}" autocomplete="off"><button type="submit">Sign in</button></form>`,
      )
    const form = new URLSearchParams(req.body.toString('utf8'))
    const account = this.#accounts.get(form.get(LAB_IDP_FIELDS.account) ?? '')
    const proof = form.get(LAB_IDP_FIELDS.proof) ?? ''
    if (
      account === undefined ||
      !sameText(proof, labIdpProof(account.password, request, account.email))
    )
      return page(403, '<p>No lab test account with this email and password.</p>')
    const { sub } = labIdpSubject(served.config, account, this.#config.claimNames)
    const query = new URLSearchParams(asked.query)
    query.set('login_hint', served.provider.issueConsentTicket(account.email, sub))
    return this.#providerAuthorize(served, query)
  }

  #mac(payload: string): string {
    return createHmac('sha256', this.#sealKey).update(payload).digest('base64url')
  }

  #seal(request: z.infer<typeof sealedRequestSchema>): string {
    const payload = Buffer.from(JSON.stringify(request)).toString('base64url')
    return `${payload}.${this.#mac(payload)}`
  }

  /** A sign-in request this provider sealed and that has not expired; null for anything else. */
  #open(sealed: string): z.infer<typeof sealedRequestSchema> | null {
    const dot = sealed.indexOf('.')
    const payload = sealed.slice(0, Math.max(dot, 0))
    if (dot <= 0 || !sameText(sealed.slice(dot + 1), this.#mac(payload))) return null
    const request = sealedRequestSchema.parse(
      JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')),
    )
    return request.expiresAtMs > this.#nowMs() ? request : null
  }
}

/**
 * c57 M2 controllable OIDC / OAuth2 identity provider for the local lab (host-side, in-process control only).
 *
 * Signs RS256 JWTs with an ephemeral RSA key whose private JWK is part of the persisted state, so a split-process
 * `seed apply` -> `scan` sequence keeps byte-identical signing keys, subjects, clients, pending codes and refresh
 * grants. Every discovery document and token carries the configured canonical `issuer` verbatim, independent of the
 * Host header a container back-channel, browser, or host client used to reach the listener.
 *
 * Target-facing routes are `/.well-known/openid-configuration`, `/jwks.json`, `/authorize`, `/token`, `/userinfo`
 * (relative to the issuer path). Subject / client registration is a host in-process API with no HTTP route.
 * Pending codes and refresh grants are minted by untrusted target traffic, so their serialized bytes are bounded by
 * the capture budget (oldest grant evicted first and counted in `grantsEvicted`).
 *
 * Consent (c66 W0-C): the host mints one-time consent tickets bound to exactly one `persona <-> sub` pair
 * ({@link MockOidcProvider.issueConsentTicket}); `/authorize?login_hint=<ticket>` redeems one exactly once. A raw
 * registered-subject `login_hint` still works but is stamped `legacy_hint`, and an unknown / replayed ticket is
 * refused, and no hint at all is `login_required`. Every code, token, and userinfo response is appended
 * to the secret-free issuance ledger (`ext-oidc-issuance-ledger.ts`) with that consent provenance.
 *
 * One lab, one ledger: a provider that answers under another issuer in the same lab (`lab-idp.ts`: Google, Microsoft)
 * is created `beside` the lab's own provider and records into that provider's ledger, so host `seq` stays contiguous.
 */
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  timingSafeEqual,
} from 'node:crypto'
import type { KeyObject } from 'node:crypto'
import { z } from 'zod'
import type { ExtHttpReply, ExtHttpRequest } from './ext-mock-http.ts'
import {
  appendIssuance,
  digestClaims,
  emailVerifiedOf,
  EMPTY_ISSUANCE_LEDGER,
  idpConsentSchema,
  issuanceLedgerSchema,
  sha256Hex,
} from './ext-oidc-issuance-ledger.ts'
import type {
  IdpConsent,
  IdpIssuanceLedger,
  IdpIssuanceRecord,
} from './ext-oidc-issuance-ledger.ts'
import { answerAtApp, readResponseAsk } from './ext-oidc-response.ts'
import {
  OPENID_SCOPES,
  openOidcToken,
  plainOidcRules,
  sealKeyOf,
  sealOidcToken,
  verifyOidcToken,
} from './ext-oidc-tokens.ts'
import type {
  OidcAdmission,
  OidcGranted,
  OidcOrganizationAsk,
  OidcRules,
  OidcTokenPlan,
  OidcVerifiedToken,
} from './ext-oidc-tokens.ts'

/** Prefix of host-minted consent tickets; an unredeemable hint carrying it is refused, never treated as a subject. */
const CONSENT_TICKET_PREFIX = 'oidc-ct.'

/** OAuth2 client; `clientSecret: null` is a public client that must use PKCE. */
export interface OidcClient {
  clientId: string
  clientSecret: string | null
  redirectUris: string[]
}

const claimsSchema = z.record(z.string(), z.json())
export type OidcClaims = z.infer<typeof claimsSchema>

/** RS256 public signing key exactly as served on `/jwks.json`. */
export interface OidcPublicJwk {
  kty: 'RSA'
  n: string
  e: string
  kid: string
  alg: 'RS256'
  use: 'sig'
}
const clientSchema = z.strictObject({
  clientId: z.string().min(1),
  clientSecret: z.string().min(1).nullable(),
  /** Empty for an app's server that signs nobody in. */
  redirectUris: z.array(z.url()),
})
const grantSchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('code'),
    token: z.string(),
    clientId: z.string(),
    sub: z.string(),
    redirectUri: z.string(),
    scope: z.string(),
    /** The API the request named, here and below; absent when it named none, as in every state saved before Auth0's. */
    audience: z.string().optional(),
    /** The number of the organization the account signed in to, here and below; absent when it is none. */
    organization: z.string().optional(),
    /** The number of the sign-in, here and below; absent when the provider gives none, as in every state saved before it did. */
    session: z.string().optional(),
    nonce: z.string().nullable(),
    codeChallenge: z
      .strictObject({ method: z.enum(['S256', 'plain']), value: z.string() })
      .nullable(),
    authTimeSec: z.number().int(),
    expiresAtMs: z.number(),
    consent: idpConsentSchema,
  }),
  z.strictObject({
    kind: z.literal('refresh'),
    token: z.string(),
    clientId: z.string(),
    sub: z.string(),
    scope: z.string(),
    audience: z.string().optional(),
    organization: z.string().optional(),
    session: z.string().optional(),
    /** When the account signed in, where a renewal still says so; absent: a renewal counts as a sign-in. */
    authTimeSec: z.number().int().optional(),
    consent: idpConsentSchema,
  }),
])
type OidcGrant = z.infer<typeof grantSchema>

/** Strips unknown keys: state files written before the auto-consent subject was removed still carry one. */
const oidcStateSchema = z.object({
  issuer: z.url(),
  tokenLifetimeSec: z.number().int().positive(),
  grantBudgetBytes: z.number().int().positive(),
  signingJwk: z.looseObject({ kty: z.literal('RSA'), n: z.string(), e: z.string(), d: z.string() }),
  subjects: z.array(z.tuple([z.string().min(1), claimsSchema])),
  clients: z.array(clientSchema),
  grants: z.array(grantSchema),
  grantsEvicted: z.number().int().nonnegative(),
  /** Outstanding one-time consent tickets (sha256 only; at most one per persona). */
  consentTickets: z.array(
    z.strictObject({
      ticketSha256: z.string(),
      persona: z.string().min(1),
      sub: z.string().min(1),
    }),
  ),
  /** `[persona, sub]` pairs; a persona is bound to exactly one subject and a subject to exactly one persona. */
  consentBindings: z.array(z.tuple([z.string().min(1), z.string().min(1)])),
  issuanceLedger: issuanceLedgerSchema,
})
export type OidcProviderState = z.infer<typeof oidcStateSchema>

/** One of a provider's own live tokens, with its subject's registered claims. */
export interface OidcCheckedToken extends OidcVerifiedToken {
  readonly subject: Readonly<Record<string, unknown>>
}

/** What the app is told when the account may not sign in. */
const NOT_ADMITTED: Readonly<
  Record<Exclude<OidcAdmission['kind'], 'admitted'>, { error: string; error_description: string }>
> = {
  no_member: {
    error: 'access_denied',
    error_description: 'the account is not a member of the organization',
  },
  not_invited: {
    error: 'access_denied',
    error_description: 'the invitation is not for this account and app, or is not good any more',
  },
  // Auth0's own words (https://auth0.com/docs/manage-users/user-accounts/block-and-unblock-users).
  blocked: { error: 'unauthorized', error_description: 'user is blocked' },
}

/** What the ledger says of a token beside its claims: whom it is for, and how it was asked for. */
type Provenance = Pick<IdpIssuanceRecord, 'sub' | 'clientId' | 'redirectUri' | 'hasPkce'> & {
  readonly consent: IdpConsent
}

const NO_STORE: Array<[string, string]> = [
  ['content-type', 'application/json'],
  ['cache-control', 'no-store'],
]

function json(status: number, value: unknown, extra: Array<[string, string]> = []): ExtHttpReply {
  return { status, headers: [...NO_STORE, ...extra], body: JSON.stringify(value) }
}

function oauthError(status: number, error: string, description: string): ExtHttpReply {
  return json(status, { error, error_description: description })
}

function b64url(value: string | Buffer): string {
  return Buffer.from(value).toString('base64url')
}

function digestEquals(a: string, b: string): boolean {
  return timingSafeEqual(
    createHash('sha256').update(a).digest(),
    createHash('sha256').update(b).digest(),
  )
}

function headerOf(req: ExtHttpRequest, name: string): string | null {
  const hit = req.headers.find(([key]) => key.toLowerCase() === name)
  return hit === undefined ? null : hit[1]
}

/** Form-urlencoded decode of one value (`+` -> space, `%XX`); malformed escapes stay literal instead of throwing. */
function formDecode(value: string): string {
  return new URLSearchParams(`v=${value.replace(/&/g, '%26')}`).get('v') ?? ''
}

/** RFC 7638 JWK thumbprint (SHA-256) of an RSA public key, used as the stable `kid`. */
function rsaThumbprint(n: string, e: string): string {
  return b64url(
    createHash('sha256')
      .update(JSON.stringify({ e, kty: 'RSA', n }))
      .digest(),
  )
}

export class MockOidcProvider {
  #state: OidcProviderState
  readonly #privateKey: KeyObject
  readonly #publicKey: KeyObject
  readonly #publicJwk: OidcPublicJwk
  readonly #basePath: string
  readonly #nowMs: () => number
  /** The provider whose state holds the issuance ledger: this one, or the lab's own provider it was created beside. */
  readonly #ledgerOwner: MockOidcProvider
  /** Never saved: the host derives them from its settings on every start ({@link serveRules}). */
  #rules: OidcRules
  readonly #sealKey: Buffer

  constructor(state: OidcProviderState, nowMs: () => number, beside: MockOidcProvider | null) {
    this.#ledgerOwner = beside ?? this
    this.#state = oidcStateSchema.parse(state)
    this.#privateKey = createPrivateKey({ key: this.#state.signingJwk, format: 'jwk' })
    this.#publicKey = createPublicKey(this.#privateKey)
    const pub = this.#publicKey.export({ format: 'jwk' })
    if (typeof pub.n !== 'string' || typeof pub.e !== 'string')
      throw new Error('oidc: signing key is not an RSA key')
    this.#publicJwk = {
      kty: 'RSA',
      n: pub.n,
      e: pub.e,
      kid: rsaThumbprint(pub.n, pub.e),
      alg: 'RS256',
      use: 'sig',
    }
    this.#basePath = new URL(this.#state.issuer).pathname.replace(/\/+$/, '')
    this.#nowMs = nowMs
    this.#rules = plainOidcRules(
      { audience: [this.userinfoEndpoint], scopes: OPENID_SCOPES },
      false,
    )
    this.#sealKey = sealKeyOf(this.#state.signingJwk.d)
  }

  /** Fresh provider with a newly generated RSA-2048 signing key (no subjects, no clients). */
  static create(
    input: { issuer: string; tokenLifetimeSec: number; grantBudgetBytes: number },
    nowMs: () => number,
    beside: MockOidcProvider | null = null,
  ): MockOidcProvider {
    const issuer = new URL(input.issuer)
    if (
      (issuer.protocol !== 'http:' && issuer.protocol !== 'https:') ||
      issuer.search !== '' ||
      issuer.hash !== ''
    ) {
      throw new Error(
        `oidc: issuer ${input.issuer} must be an http(s) URL without query or fragment`,
      )
    }
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const signingJwk = privateKey.export({ format: 'jwk' })
    const state = {
      ...input,
      subjects: [],
      clients: [],
      grants: [],
      grantsEvicted: 0,
      consentTickets: [],
      consentBindings: [],
      issuanceLedger: EMPTY_ISSUANCE_LEDGER,
    }
    return new MockOidcProvider(
      { ...state, signingJwk: oidcStateSchema.shape.signingJwk.parse(signingJwk) },
      nowMs,
      beside,
    )
  }

  static restore(
    raw: unknown,
    nowMs: () => number,
    beside: MockOidcProvider | null = null,
  ): MockOidcProvider {
    return new MockOidcProvider(oidcStateSchema.parse(raw), nowMs, beside)
  }

  get issuer(): string {
    return this.#state.issuer
  }

  get userinfoEndpoint(): string {
    return this.#endpoint('/userinfo')
  }

  /** Host-only: what requests may ask and what tokens say, from now on; open grants follow it too. */
  serveRules(rules: OidcRules): void {
    this.#rules = rules
  }

  /**
   * Host-only: a lab clone's copy, with the keys, clients, codes, renewal tokens and ledger as they are now. From then on neither
   * sees what the other gives out, redeems or ends. `beside`: the clone's copy of the provider that holds the ledger; null for that one.
   */
  clone(beside: MockOidcProvider | null): MockOidcProvider {
    const copy = new MockOidcProvider(this.snapshot(), this.#nowMs, beside)
    copy.#rules = this.#rules
    return copy
  }

  /** Whether it answers a sign-in in a form that posts itself (`response_mode=form_post`). */
  get takesForms(): boolean {
    return this.#rules.takesForms
  }

  /** Public signing key as served on `/jwks.json`. */
  get publicJwk(): OidcPublicJwk {
    return { ...this.#publicJwk }
  }

  get grantsEvicted(): number {
    return this.#state.grantsEvicted
  }

  /** Host-only: register or replace a subject's claims (e.g. flip `email_verified`). `sub` is always the key. */
  upsertSubject(sub: string, claims: OidcClaims): void {
    const parsed = claimsSchema.parse(claims)
    const rest = this.#state.subjects.filter(([existing]) => existing !== sub)
    this.#state.subjects = [...rest, [z.string().min(1).parse(sub), parsed]]
  }

  /** Host-only: drop a subject; its outstanding codes and refresh grants stop working immediately. */
  removeSubject(sub: string): void {
    this.#state.subjects = this.#state.subjects.filter(([existing]) => existing !== sub)
    this.#state.consentTickets = this.#state.consentTickets.filter(t => t.sub !== sub)
  }

  /**
   * Host-only: mints a one-time consent ticket bound to `persona -> sub`, redeemed by `/authorize?login_hint=<ticket>`.
   * A persona is bound to one subject (and a subject to one persona) for the provider's lifetime; re-issuing for the
   * same persona revokes its previous outstanding ticket. Only the ticket's sha256 is stored or persisted.
   */
  issueConsentTicket(persona: string, sub: string): string {
    const handle = z.string().min(1).parse(persona)
    if (this.#claimsOf(sub) === null)
      throw new Error(`oidc: consent subject ${sub} is not registered`)
    for (const [boundPersona, boundSub] of this.#state.consentBindings) {
      if (boundPersona === handle && boundSub !== sub)
        throw new Error(`oidc: persona ${handle} is already bound to another subject`)
      if (boundSub === sub && boundPersona !== handle)
        throw new Error(`oidc: subject ${sub} is already bound to another persona`)
    }
    if (!this.#state.consentBindings.some(([p]) => p === handle))
      this.#state.consentBindings = [...this.#state.consentBindings, [handle, sub]]
    const ticket = `${CONSENT_TICKET_PREFIX}${b64url(randomBytes(32))}`
    this.#state.consentTickets = [
      ...this.#state.consentTickets.filter(t => t.persona !== handle),
      { ticketSha256: sha256Hex(ticket), persona: handle, sub },
    ]
    return ticket
  }

  /**
   * Host-only: frees `persona` and `sub` of every other binding, where an app may give an address to another account: it changed one, or
   * deleted a user and made a new one.
   */
  releaseConsent(persona: string, sub: string): void {
    this.#state.consentBindings = this.#state.consentBindings.filter(
      ([p, s]) => (p === persona) === (s === sub),
    )
  }

  /** Host-only immutable copy of the append-only issuance ledger (secret-free digests). */
  snapshotIssuanceLedger(): IdpIssuanceLedger {
    return structuredClone(this.#ledgerOwner.#state.issuanceLedger)
  }

  /** Host-only: the place in the lab's ledger that its next issuance gets. */
  get nextIssuance(): number {
    return this.#ledgerOwner.#state.issuanceLedger.nextSeq
  }

  /**
   * Host-only: whether the request `asked` may have got its answer since the ledger stood at `since`: `code`, or an ID token with
   * its nonce. Also true when records from then on are evicted: nobody can tell any more.
   */
  mayHaveAnswered(asked: URLSearchParams, code: string, since: number): boolean {
    const { evicted, records } = this.#ledgerOwner.#state.issuanceLedger
    const wants = readResponseAsk(asked, this.takesForms)
    const codeSha256 = sha256Hex(code)
    const [nonce] = digestClaims(wants.kind === 'id_token' ? { nonce: wants.nonce } : {})
    const isAnswer = (r: IdpIssuanceRecord): boolean =>
      nonce === undefined
        ? r.artifactSha256 === codeSha256
        : r.kind === 'id_token' &&
          r.issuer === this.issuer &&
          r.clientId === asked.get('client_id') &&
          r.claims.some(([name, value]) => name === nonce[0] && value === nonce[1])
    return evicted > since || records.slice(since - evicted).some(isAnswer)
  }

  /** Host-only: `/authorize` as {@link handle} answers it, with `code` as the one it gives when the app asked for one. */
  authorizeWithCode(params: URLSearchParams, code: string): ExtHttpReply {
    return this.#authorize(params, code)
  }

  upsertClient(client: OidcClient): void {
    const parsed = clientSchema.parse(client)
    this.#state.clients = [
      ...this.#state.clients.filter(c => c.clientId !== parsed.clientId),
      parsed,
    ]
  }

  /**
   * Host-only: make `clients` and `subjects` the only registered ones. Keys, grants, the ledger and the bindings of
   * subjects that stay are kept; what belonged to a removed subject stops working.
   */
  replaceRegistrations(
    clients: readonly OidcClient[],
    subjects: ReadonlyArray<readonly [sub: string, claims: OidcClaims]>,
  ): void {
    const kept = new Set(subjects.map(([sub]) => sub))
    for (const [sub] of this.#state.subjects) if (!kept.has(sub)) this.removeSubject(sub)
    this.#state.consentBindings = this.#state.consentBindings.filter(([, sub]) => kept.has(sub))
    this.#state.clients = []
    for (const client of clients) this.upsertClient(client)
    for (const [sub, claims] of subjects) this.upsertSubject(sub, claims)
  }

  snapshot(): OidcProviderState {
    return structuredClone(this.#state)
  }

  /** Target-facing request handler (data plane only). */
  handle(req: ExtHttpRequest): ExtHttpReply {
    if (!req.path.startsWith('/')) return json(404, { error: 'not_found' })
    const url = new URL(`http://lab.invalid${req.path}`)
    if (!url.pathname.startsWith(`${this.#basePath}/`)) return json(404, { error: 'not_found' })
    const route = url.pathname.substring(this.#basePath.length)
    const form =
      req.method === 'POST' ? new URLSearchParams(req.body.toString('utf8')) : url.searchParams
    switch (route) {
      case '/.well-known/openid-configuration':
        return json(200, this.#discovery())
      case '/jwks.json':
        return json(200, { keys: [this.#publicJwk] })
      case '/authorize':
        return this.#authorize(form, b64url(randomBytes(32)))
      case '/token':
        return req.method === 'POST'
          ? this.#token(req, form)
          : oauthError(405, 'invalid_request', 'token endpoint requires POST')
      case '/userinfo':
        return this.#userinfo(req)
      default:
        return json(404, { error: 'not_found' })
    }
  }

  #endpoint(path: string): string {
    return `${this.#state.issuer.replace(/\/+$/, '')}${path}`
  }

  #discovery(): Record<string, unknown> {
    return {
      issuer: this.#state.issuer,
      authorization_endpoint: this.#endpoint('/authorize'),
      token_endpoint: this.#endpoint('/token'),
      userinfo_endpoint: this.userinfoEndpoint,
      jwks_uri: this.#endpoint('/jwks.json'),
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
      code_challenge_methods_supported: ['S256', 'plain'],
      scopes_supported: this.#rules.scopes,
      claims_supported: [
        'sub',
        'iss',
        'aud',
        'exp',
        'iat',
        'auth_time',
        'nonce',
        ...new Set(this.#state.subjects.flatMap(([, c]) => Object.keys(c))),
      ],
    }
  }

  #claimsOf(sub: string): Readonly<Record<string, unknown>> | null {
    const hit = this.#state.subjects.find(([existing]) => existing === sub)
    return this.#rules.account(sub, hit === undefined ? null : hit[1])
  }

  #authorize(params: URLSearchParams, code: string): ExtHttpReply {
    const client = this.#state.clients.find(c => c.clientId === params.get('client_id'))
    const redirectUri = params.get('redirect_uri')
    if (client === undefined) return oauthError(400, 'invalid_client', 'unknown client_id')
    if (redirectUri === null || !client.redirectUris.includes(redirectUri))
      return oauthError(400, 'invalid_request', 'redirect_uri is not registered')
    const state = params.get('state')
    const wants = readResponseAsk(params, this.takesForms)
    const back = (values: Readonly<Record<string, string>>): ExtHttpReply =>
      answerAtApp(redirectUri, wants.mode, { ...values, ...(state === null ? {} : { state }) })
    if (wants.kind === 'refused') return back(wants.refusal)
    // Only a code is redeemed, so only a code needs PKCE.
    const needsPkce = wants.kind === 'code' && client.clientSecret === null
    const asks = this.#rules.checkRequest(params, needsPkce)
    if (asks.kind === 'refused')
      return back({ error: asks.error, error_description: asks.description })
    const consent = this.#resolveConsent(params.get('login_hint'))
    if (!consent.ok) return back(consent.refusal)
    const { sub } = consent
    const challenge = params.get('code_challenge')
    const method = params.get('code_challenge_method') ?? 'plain'
    if (challenge !== null && method !== 'S256' && method !== 'plain')
      return back({ error: 'invalid_request', error_description: 'bad code_challenge_method' })
    if (challenge === null && needsPkce)
      return back({ error: 'invalid_request', error_description: 'public clients require PKCE' })
    // Only now: before the account has proved itself, the answer would tell a stranger who is a member.
    const admission = this.#rules.admission(sub, asks.organization)
    if (admission.kind !== 'admitted') return back(NOT_ADMITTED[admission.kind])
    const { organization } = admission
    const { ticketSha256 } = consent
    if (ticketSha256 !== null)
      this.#state.consentTickets = this.#state.consentTickets.filter(
        t => t.ticketSha256 !== ticketSha256,
      )
    const nowMs = this.#nowMs()
    const authTimeSec = Math.floor(nowMs / 1000)
    const session = this.#rules.newSession()
    if (wants.kind === 'id_token') {
      const { clientId } = client
      const { scope, audience } = asks
      const { idToken = null } =
        this.#plan({ clientId, sub, audience, organization, session, scope }, authTimeSec) ?? {}
      if (idToken === null)
        return back({ error: 'access_denied', error_description: 'the lab gives no ID token' })
      const id_token = this.#idToken(
        { sub, clientId, redirectUri, hasPkce: null, consent: consent.consent },
        idToken,
        { iat: authTimeSec, authTimeSec, nonce: wants.nonce },
      )
      return back({ id_token })
    }
    this.#admitGrant({
      kind: 'code',
      token: code,
      clientId: client.clientId,
      sub,
      redirectUri,
      scope: asks.scope,
      ...(asks.audience === null ? {} : { audience: asks.audience }),
      ...(organization === null ? {} : { organization }),
      ...(session === null ? {} : { session }),
      nonce: params.get('nonce'),
      codeChallenge:
        challenge === null
          ? null
          : { method: method === 'S256' ? 'S256' : 'plain', value: challenge },
      authTimeSec,
      expiresAtMs: nowMs + this.#state.tokenLifetimeSec * 1000,
      consent: consent.consent,
    })
    this.#record({
      kind: 'code',
      sub,
      clientId: client.clientId,
      claims: this.#claimsOf(sub) ?? {},
      redirectUri,
      hasPkce: challenge !== null,
      consent: consent.consent,
      artifact: code,
      signature: null,
    })
    return back({ code })
  }

  /**
   * Subject `/authorize` consents as: a live consent ticket (consumed by the caller once every other check passes),
   * else a registered raw `login_hint` (stamped `legacy_hint`), else the auto-consent subject. An unknown or replayed
   * ticket and a ticket whose subject is gone are refused instead of falling back.
   */
  #resolveConsent(
    hint: string | null,
  ):
    | { ok: true; sub: string; consent: IdpConsent; ticketSha256: string | null }
    | { ok: false; refusal: Record<string, string> } {
    if (hint !== null) {
      const ticketSha256 = sha256Hex(hint)
      const ticket = this.#state.consentTickets.find(t => t.ticketSha256 === ticketSha256)
      if (ticket !== undefined && this.#claimsOf(ticket.sub) !== null) {
        const consent: IdpConsent = { kind: 'consent_ticket', persona: ticket.persona }
        return { ok: true, sub: ticket.sub, consent, ticketSha256 }
      }
      if (ticket === undefined && this.#claimsOf(hint) !== null)
        return {
          ok: true,
          sub: hint,
          consent: { kind: 'legacy_hint', persona: null },
          ticketSha256: null,
        }
      if (ticket !== undefined || hint.startsWith(CONSENT_TICKET_PREFIX))
        return {
          ok: false,
          refusal: {
            error: 'access_denied',
            error_description:
              'consent ticket is unknown, already redeemed, or its subject is gone',
          },
        }
    }
    return {
      ok: false,
      refusal: {
        error: 'login_required',
        error_description: 'no login_hint names a registered subject',
      },
    }
  }

  /** Appends one secret-free record to the issuance ledger (bounded by the capture budget, oldest evicted). */
  #record(input: {
    kind: IdpIssuanceRecord['kind']
    sub: string
    clientId: string
    claims: Record<string, unknown>
    redirectUri: string | null
    hasPkce: boolean | null
    consent: IdpConsent
    artifact: string
    signature: string | null
  }): void {
    const ledger = this.#ledgerOwner.#state
    ledger.issuanceLedger = appendIssuance(
      ledger.issuanceLedger,
      {
        issuer: this.#state.issuer,
        kind: input.kind,
        sub: input.sub,
        clientId: input.clientId,
        claims: digestClaims(input.claims),
        emailVerified: emailVerifiedOf(input.claims),
        redirectUri: input.redirectUri,
        hasPkce: input.hasPkce,
        consent: input.consent.kind,
        consentPersona: input.consent.persona,
        artifactSha256: sha256Hex(input.artifact),
        signatureSha256: input.signature === null ? null : sha256Hex(input.signature),
      },
      ledger.grantBudgetBytes,
    )
  }

  /** Byte-bounded grant store: untrusted `/authorize` traffic can never grow it past the budget (FIFO, counted). */
  #admitGrant(grant: OidcGrant): void {
    const nowMs = this.#nowMs()
    const live = this.#state.grants.filter(g => g.kind === 'refresh' || g.expiresAtMs > nowMs)
    const bytesOf = (g: OidcGrant): number => Buffer.byteLength(JSON.stringify(g))
    let total = live.reduce((sum, g) => sum + bytesOf(g), bytesOf(grant))
    while (total > this.#state.grantBudgetBytes && live.length > 0) {
      const evicted = live.shift()
      if (evicted !== undefined) total -= bytesOf(evicted)
      this.#state.grantsEvicted += 1
    }
    this.#state.grants = [...live, grant]
  }

  #authenticateClient(req: ExtHttpRequest, form: URLSearchParams): OidcClient | ExtHttpReply {
    const basic = headerOf(req, 'authorization')
    let clientId = form.get('client_id')
    let secret = form.get('client_secret')
    if (basic !== null && basic.toLowerCase().startsWith('basic ')) {
      const decoded = Buffer.from(basic.substring(6).trim(), 'base64').toString('utf8')
      const colon = decoded.indexOf(':')
      if (colon === -1) return oauthError(401, 'invalid_client', 'malformed basic credentials')
      // RFC 6749 §2.3.1: both halves are form-urlencoded; URLSearchParams decodes without throwing on bad escapes.
      clientId = formDecode(decoded.substring(0, colon))
      secret = formDecode(decoded.substring(colon + 1))
    }
    const client = this.#state.clients.find(c => c.clientId === clientId)
    if (client === undefined) return oauthError(401, 'invalid_client', 'unknown client')
    if (
      client.clientSecret !== null &&
      (secret === null || !digestEquals(secret, client.clientSecret))
    ) {
      return oauthError(401, 'invalid_client', 'client authentication failed')
    }
    return client
  }

  #token(req: ExtHttpRequest, form: URLSearchParams): ExtHttpReply {
    const client = this.#authenticateClient(req, form)
    if ('status' in client) return client
    const grantType = form.get('grant_type')
    if (grantType === 'authorization_code') {
      const at = this.#state.grants.findIndex(
        g => g.kind === 'code' && g.token === form.get('code'),
      )
      const code = this.#state.grants[at]
      if (code === undefined || code.kind !== 'code')
        return oauthError(400, 'invalid_grant', 'unknown or used code')
      this.#state.grants.splice(at, 1)
      if (code.clientId !== client.clientId)
        return oauthError(400, 'invalid_grant', 'code was issued to another client')
      if (code.redirectUri !== form.get('redirect_uri'))
        return oauthError(400, 'invalid_grant', 'redirect_uri mismatch')
      if (code.expiresAtMs <= this.#nowMs()) return oauthError(400, 'invalid_grant', 'code expired')
      if (code.codeChallenge !== null) {
        const verifier = form.get('code_verifier') ?? ''
        const derived =
          code.codeChallenge.method === 'S256'
            ? b64url(createHash('sha256').update(verifier).digest())
            : verifier
        if (!digestEquals(derived, code.codeChallenge.value))
          return oauthError(400, 'invalid_grant', 'PKCE verification failed')
      }
      return this.#issue(
        client.clientId,
        {
          ...code,
          audience: code.audience ?? null,
          organization: code.organization ?? null,
          session: code.session ?? null,
          hasPkce: code.codeChallenge !== null,
        },
        { kind: 'mint' },
      )
    }
    if (grantType === 'refresh_token') {
      const grant = this.#state.grants.find(
        g => g.kind === 'refresh' && g.token === form.get('refresh_token'),
      )
      if (grant === undefined || grant.clientId !== client.clientId)
        return oauthError(400, 'invalid_grant', 'unknown refresh_token')
      const audience = grant.audience ?? null
      const organization = grant.organization ?? null
      const session = grant.session ?? null
      const { clientId, sub } = grant
      const scope = this.#rules.renewedScope(
        { clientId, sub, audience, organization, session, scope: grant.scope },
        form,
      )
      if (scope === null)
        return oauthError(400, 'invalid_grant', 'the refresh_token is for another audience')
      return this.#issue(
        client.clientId,
        {
          sub,
          scope,
          audience,
          organization,
          session,
          nonce: null,
          authTimeSec: grant.authTimeSec ?? Math.floor(this.#nowMs() / 1000),
          consent: grant.consent,
          redirectUri: null,
          hasPkce: null,
        },
        { kind: 'reuse', token: grant.token },
      )
    }
    if (grantType === 'client_credentials') return this.#issueToServer(client.clientId, form)
    return oauthError(
      400,
      'unsupported_grant_type',
      `grant_type ${grantType ?? '(missing)'} is not supported`,
    )
  }

  /** A token of the client's own server: no account, no ID token and nothing to renew. */
  #issueToServer(clientId: string, form: URLSearchParams): ExtHttpReply {
    const grant = this.#rules.serverGrant(clientId, form)
    if (grant.kind === 'refused') return oauthError(grant.status, grant.error, grant.description)
    const { sub, scope, lifetimeSec } = grant
    const iat = Math.floor(this.#nowMs() / 1000)
    const claims = { ...grant.claims, iss: this.#state.issuer, sub, iat, exp: iat + lifetimeSec }
    const token = this.#signJwt(claims)
    this.#record({
      kind: 'access_token',
      sub,
      clientId,
      claims,
      redirectUri: null,
      hasPkce: null,
      consent: { kind: 'unattributed', persona: null },
      artifact: token,
      signature: token.substring(token.lastIndexOf('.') + 1),
    })
    const body = { access_token: token, token_type: 'Bearer', expires_in: lifetimeSec, scope }
    return json(200, body, [['pragma', 'no-cache']])
  }

  #issue(
    clientId: string,
    grant: {
      sub: string
      scope: string
      audience: string | null
      organization: string | null
      session: string | null
      nonce: string | null
      authTimeSec: number
      consent: IdpConsent
      redirectUri: string | null
      hasPkce: boolean | null
    },
    refresh: { kind: 'mint' } | { kind: 'reuse'; token: string },
  ): ExtHttpReply {
    const { sub, audience, organization, session, nonce, authTimeSec, consent } = grant
    if (this.#claimsOf(sub) === null)
      return oauthError(400, 'invalid_grant', 'subject is no longer registered')
    const asked: OidcOrganizationAsk =
      organization === null ? { kind: 'none' } : { kind: 'named', named: organization }
    const admission = this.#rules.admission(sub, asked)
    if (admission.kind !== 'admitted')
      return oauthError(400, 'invalid_grant', NOT_ADMITTED[admission.kind].error_description)
    const iat = Math.floor(this.#nowMs() / 1000)
    const given = { clientId, sub, audience, organization, session, scope: grant.scope }
    const plan = this.#plan(given, iat)
    if (plan === null) return oauthError(400, 'invalid_grant', 'the audience is no longer served')
    const { scope } = plan
    const provenance: Provenance = {
      sub,
      clientId,
      redirectUri: grant.redirectUri,
      hasPkce: grant.hasPkce,
      consent,
    }
    const accessToken = this.#mint(provenance, 'access_token', plan.accessToken.kind, {
      ...this.#live(sub, iat, plan.accessToken.lifetimeSec),
      ...plan.accessToken.claims,
    })
    let refreshToken = refresh.kind === 'reuse' ? refresh.token : null
    if (refresh.kind === 'mint' && plan.refreshToken !== 'never') {
      refreshToken = b64url(randomBytes(32))
      this.#admitGrant({
        kind: 'refresh',
        token: refreshToken,
        clientId,
        sub,
        scope,
        ...(audience === null ? {} : { audience }),
        ...(organization === null ? {} : { organization }),
        ...(session === null ? {} : { session }),
        ...(plan.refreshToken === 'once' ? { authTimeSec } : {}),
        consent,
      })
    }
    const showsRefreshToken = refresh.kind === 'mint' || plan.refreshToken === 'always'
    const body: Record<string, unknown> = {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: plan.accessToken.lifetimeSec,
      ...(showsRefreshToken && refreshToken !== null ? { refresh_token: refreshToken } : {}),
      scope,
    }
    if (plan.idToken !== null)
      body['id_token'] = this.#idToken(provenance, plan.idToken, { iat, authTimeSec, nonce })
    return json(200, body, [['pragma', 'no-cache']])
  }

  /** What the grant gives now; null when its account or its API is gone. */
  #plan(grant: OidcGranted, iat: number): OidcTokenPlan | null {
    const subject = this.#claimsOf(grant.sub)
    if (subject === null) return null
    const { tokenLifetimeSec: lifetimeSec } = this.#state
    return this.#rules.plan(grant, { iat, subject, lifetimeSec, jti: b64url(randomBytes(16)) })
  }

  #live(sub: string, iat: number, lifetimeSec: number) {
    return { iss: this.#state.issuer, sub, iat, exp: iat + lifetimeSec }
  }

  /** The planned ID token, for the app itself. */
  #idToken(
    provenance: Provenance,
    { lifetimeSec, claims }: NonNullable<OidcTokenPlan['idToken']>,
    at: { readonly iat: number; readonly authTimeSec: number; readonly nonce: string | null },
  ): string {
    return this.#mint(provenance, 'id_token', 'signed', {
      ...claims,
      ...this.#live(provenance.sub, at.iat, lifetimeSec),
      aud: provenance.clientId,
      auth_time: at.authTimeSec,
      ...(at.nonce === null ? {} : { nonce: at.nonce }),
    })
  }

  /** Makes one token and records it. */
  #mint(
    provenance: Provenance,
    kind: 'access_token' | 'id_token',
    form: 'signed' | 'sealed',
    payload: Record<string, unknown>,
  ): string {
    const isSigned = form === 'signed'
    const token = isSigned ? this.#signJwt(payload) : sealOidcToken(payload, this.#sealKey)
    const signature = isSigned ? token.substring(token.lastIndexOf('.') + 1) : null
    this.#record({ ...provenance, kind, claims: payload, artifact: token, signature })
    return token
  }

  #userinfo(req: ExtHttpRequest): ExtHttpReply {
    const challenge: Array<[string, string]> = [
      ['www-authenticate', 'Bearer error="invalid_token"'],
    ]
    const auth = headerOf(req, 'authorization')
    const token =
      auth !== null && auth.toLowerCase().startsWith('bearer ') ? auth.substring(7).trim() : null
    const verified = token === null ? null : this.#verifyToken(token)
    // OpenID Connect Core 5.3.1: this endpoint takes access tokens, so an ID token is refused like any other text.
    if (token === null || verified?.kind !== 'access_token')
      return json(401, { error: 'invalid_token' }, challenge)
    const { payload, clientId } = verified
    const claims = this.#claimsOf(payload.sub)
    if (claims === null)
      return json(
        401,
        { error: 'invalid_token', error_description: 'subject is no longer registered' },
        challenge,
      )
    const profile = this.#rules.profile(claims, payload)
    if (profile === null) return json(401, { error: 'invalid_token' }, challenge)
    const response = { ...profile, sub: payload.sub }
    const reply = json(200, response)
    // Consent provenance comes from the access token's own issuance record; evicted -> `unattributed`.
    const tokenSha256 = sha256Hex(token)
    const minted = this.#ledgerOwner.#state.issuanceLedger.records.find(
      r => r.kind === 'access_token' && r.artifactSha256 === tokenSha256,
    )
    this.#record({
      kind: 'userinfo',
      sub: payload.sub,
      clientId,
      claims: response,
      redirectUri: null,
      hasPkce: null,
      consent:
        minted === undefined
          ? { kind: 'unattributed', persona: null }
          : { kind: minted.consent, persona: minted.consentPersona },
      artifact: reply.body,
      signature: null,
    })
    return reply
  }

  /** Check a token for a token-check endpoint; null unless this provider signed it, it is live and its subject remains. */
  checkToken(token: string): OidcCheckedToken | null {
    const verified = this.#verifyToken(token)
    const subject = verified === null ? null : this.#claimsOf(verified.payload.sub)
    return verified === null || subject === null ? null : { ...verified, subject }
  }

  /** Host-only: one of this provider's own live tokens, whether or not it was given to an account; null for any other text. */
  readToken(token: string): OidcVerifiedToken | null {
    return this.#verifyToken(token)
  }

  /** Host-only: the client one of this provider's own ID tokens was given to, an expired one's too; null for any other text. */
  clientOfIdToken(token: string): string | null {
    const { issuer } = this.#state
    // Every token is still live at the start of time.
    const signer = {
      issuer,
      kid: this.#publicJwk.kid,
      publicKey: this.#publicKey,
      nowMs: 0,
    }
    const read = verifyOidcToken(token, signer)
    return read?.kind === 'id_token' ? read.clientId : null
  }

  /**
   * Host-only: ends a refresh token of the client that asks (RFC 7009). A text that is no refresh token here is answered as
   * one that has ended; another client's is refused and stays. Access tokens live on until their end.
   */
  revoke(req: ExtHttpRequest): ExtHttpReply {
    if (req.method !== 'POST') return oauthError(405, 'invalid_request', 'revocation requires POST')
    const form = new URLSearchParams(req.body.toString('utf8'))
    const client = this.#authenticateClient(req, form)
    if ('status' in client) return client
    const token = form.get('token')
    if (!token) return oauthError(400, 'invalid_request', 'token is missing')
    const grant = this.#state.grants.find(g => g.kind === 'refresh' && g.token === token)
    if (grant !== undefined && grant.clientId !== client.clientId)
      return oauthError(400, 'invalid_grant', 'the token was issued to another client')
    this.#state.grants = this.#state.grants.filter(g => g !== grant)
    return { status: 200, headers: [['cache-control', 'no-store']], body: '' }
  }

  #signJwt(payload: Record<string, unknown>): string {
    const head = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: this.#publicJwk.kid }))
    const input = `${head}.${b64url(JSON.stringify(payload))}`
    return `${input}.${b64url(sign('sha256', Buffer.from(input), this.#privateKey))}`
  }

  /** One of this provider's own live tokens, signed or sealed; null for anything else. */
  #verifyToken(token: string): OidcVerifiedToken | null {
    const { issuer } = this.#state
    const { kid } = this.#publicJwk
    const signer = { issuer, kid, publicKey: this.#publicKey, nowMs: this.#nowMs() }
    return verifyOidcToken(token, signer) ?? openOidcToken(token, signer, this.#sealKey)
  }
}

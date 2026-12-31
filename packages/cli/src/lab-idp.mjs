// Sign-in for a lab app through the lab's own fake provider (`lab-ext.mjs`): Google, Microsoft, or a plain OpenID Connect
// issuer. The lab file `.kovo/lab.json` opts in per provider and lists the test accounts with the roles and groups they carry:
//
//   { "signIn": { "google": { "redirectUris": ["/auth/google/callback"] },
//                 "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada", "roles": ["admin"] }] } }
//
//   run      the lab's `kovo-ext` service serves these clients and accounts (every lab has that service; without `signIn`
//            it knows no client and refuses every sign-in).
//   route    Google's and Microsoft's real hosts (`SIGN_IN_PROVIDERS`, the one list) join the faked vendor hosts, so the
//            app's containers and Kovo's browsers reach the fake through the lab gate and never the real provider. The
//            plain issuer is a name of the lab itself, `http://mock-idp:8080`.
//   client   Kovo makes up the app's client id and secret once, in `.kovo/.env`, and never prints them.
//   probe    before the lab counts as ready, Kovo asks every routed endpoint, through that same gate, to accept a
//            forged token, a forged code, a wrong secret, an unknown client and an unregistered redirect URI. Anything
//            but a refusal fails the boot (`probeLabIdp`).
//
// An app that signs in only with a link or a code it mails has no provider and no password. `signIn.mail` marks its accounts,
// and nothing is served for them: Kovo reads each mail from the lab's own catcher (`src/server/boundary/auth/sign-in-mail.ts`).
//
//   { "signIn": { "mail": [{ "email": "ada@app-a.test", "via": "mail-link" }] } }
//
// An account's password is a made-up lab value the lab file commits, like a seeded one. Kovo's sign-in browser proves it
// to the fake without sending it (`src/server/core/auth/lab-idp-challenge.ts`).
import { randomBytes, randomInt, randomUUID } from 'node:crypto'
import { GATE_PORT } from './lab-egress.mjs'
import { LAB_EXT_SERVICE, LAB_OIDC_ISSUER } from './lab-ext.mjs'
import { lastLine } from './lab-network.mjs'
import { MAIL_SIGN_INS, parsePersonaLabels } from './lab-persona-labels.mjs'
import { readLabSecrets, readManifestObject } from './lab-repo-config.mjs'
import { saveLabSecret } from './lab-vendors.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-vendors.mjs').FakeRoute} FakeRoute
 * @typedef {'google' | 'microsoft' | 'oidc'} SignInKind
 * @typedef {{ email: string, password: string, name: string, roles: string[], groups: string[], hd: string | null }}
 *   IdpAccount what the fake serves
 * @typedef {IdpAccount & { provider: SignInKind | null }} SignInAccount `provider`: the one it signs in through; null:
 *   whichever the sign-in page's first control leads to
 * @typedef {{ audience?: string[], scopes?: string[] }} ApiAccess whom the plain issuer's access tokens are for (`client`: the
 *   app's own client id) and the rights they may hold beside OpenID's own; only what the lab file sets
 * @typedef {{ kind: SignInKind, redirectUris: string[], access: ApiAccess }} SignInProvider `redirectUris`: as the lab file
 *   gives them, absolute or a path on the lab app's origin
 * @typedef {{ email: string, via: 'mail-link' | 'mail-code', hint: string | null }} MailAccount `hint`: which link or code,
 *   when the mail offers several: a part of the link, or the words right before the code
 * @typedef {{ kind: 'off' } | { kind: 'invalid', reason: string }
 *   | { kind: 'on', providers: SignInProvider[], accounts: SignInAccount[], claimNames: { roles: string, groups: string } }}
 *   LabSignIn
 * @typedef {{ clientId: string, clientSecret: string, redirectUris: string[] }} SignInClient
 * @typedef {{ kind: 'google', client: SignInClient } | { kind: 'oidc', client: SignInClient } & ApiAccess
 *   | { kind: 'microsoft', client: SignInClient, tenantId: string }} IdpProvider
 * @typedef {{ providers: IdpProvider[], accounts: IdpAccount[], claimNames: { roles: string, groups: string } }}
 *   LabIdpConfig `labIdpConfigSchema` on the server side
 * @typedef {{ code: 'google_sends_no_roles', message: string }} SignInWarning accounts whose roles or groups the app never sees
 * @typedef {{ name: string, scheme: 'http' | 'https', host: string, port: number, method: 'GET' | 'POST', path: string,
 *   headers: Record<string, string>, body: string | null }} IdpCheck one request the fake must refuse
 */

/** Vendor id of the routed hosts (one of `LAB_IDP_VENDORS` in `src/server/core/auth/lab-idp-challenge.ts`). */
const IDP_VENDOR = 'mock-idp'
/** The tenant a Microsoft-shaped fake signs for, in URLs that take the tenant id. */
const TENANT = '{tenant}'

/**
 * Every provider: the outside hosts its client libraries call for a sign-in, Google's profile pictures, and nothing else
 * (none for the plain issuer, a name of the lab itself), the endpoints Kovo probes there,
 * and the prefix of its variables in `.kovo/.env`.
 */
const SIGN_IN_PROVIDERS = Object.freeze({
  google: {
    label: 'Google sign-in',
    env: 'KOVO_GOOGLE',
    hosts: [
      'accounts.google.com', 'oauth2.googleapis.com', 'openidconnect.googleapis.com', 'www.googleapis.com',
      'lh3.googleusercontent.com',
    ],
    issuer: 'https://accounts.google.com',
    authorize: ['https://accounts.google.com/o/oauth2/v2/auth', 'https://accounts.google.com/o/oauth2/auth'],
    token: ['https://oauth2.googleapis.com/token', 'https://www.googleapis.com/oauth2/v4/token'],
    userinfo: [
      'https://openidconnect.googleapis.com/v1/userinfo', 'https://www.googleapis.com/oauth2/v3/userinfo',
      'https://www.googleapis.com/oauth2/v2/userinfo', 'https://www.googleapis.com/oauth2/v1/userinfo',
      'https://www.googleapis.com/userinfo/v2/me',
    ],
    tokeninfo: [
      'https://oauth2.googleapis.com/tokeninfo', 'https://www.googleapis.com/oauth2/v3/tokeninfo',
      'https://www.googleapis.com/oauth2/v2/tokeninfo', 'https://www.googleapis.com/oauth2/v1/tokeninfo',
    ],
    clientId: () => `${randomInt(1e11, 1e12)}-${randomBytes(16).toString('hex')}.apps.googleusercontent.com`,
  },
  microsoft: {
    label: 'Microsoft sign-in',
    env: 'KOVO_MICROSOFT',
    hosts: ['login.microsoftonline.com', 'graph.microsoft.com'],
    issuer: `https://login.microsoftonline.com/${TENANT}/v2.0`,
    authorize: ['common', TENANT].map(t => `https://login.microsoftonline.com/${t}/oauth2/v2.0/authorize`),
    token: ['common', TENANT].map(t => `https://login.microsoftonline.com/${t}/oauth2/v2.0/token`),
    userinfo: ['https://graph.microsoft.com/v1.0/me', 'https://graph.microsoft.com/oidc/userinfo'],
    tokeninfo: [],
    clientId: () => randomUUID(),
  },
  oidc: {
    label: 'OpenID Connect sign-in',
    env: 'KOVO_OIDC',
    hosts: [],
    issuer: LAB_OIDC_ISSUER,
    authorize: [`${LAB_OIDC_ISSUER}/authorize`],
    token: [`${LAB_OIDC_ISSUER}/token`],
    userinfo: [`${LAB_OIDC_ISSUER}/userinfo`],
    tokeninfo: [],
    clientId: () => `kovo-lab-${randomBytes(8).toString('hex')}`,
  },
})
const KINDS = /** @type {SignInKind[]} */ (Object.keys(SIGN_IN_PROVIDERS))
const SIGN_IN_KEYS = [...KINDS, 'accounts', 'claimNames', 'mail']
const MAIL_ACCOUNT_KEYS = ['email', 'via', 'hint', 'persona']
const ACCOUNT_KEYS = ['email', 'password', 'name', 'roles', 'groups', 'hd', 'provider', 'persona']

const isText = v => typeof v === 'string' && v.trim() !== ''
const isTextList = v => Array.isArray(v) && v.every(isText)
const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)
/** One right of a `scope` value (RFC 6749 section 3.3): no space, quote or backslash. */
const isScope = v => typeof v === 'string' && /^[\x21\x23-\x5B\x5D-\x7E]+$/.test(v)
/** A path on the lab app, or an absolute http(s) URL. */
const isRedirect = v =>
  isText(v) && ((v.startsWith('/') && !v.startsWith('//')) || (URL.canParse(v) && /^https?:$/.test(new URL(v).protocol)))

/** The providers this fake serves to the lab's Supabase Auth, by Supabase's name for each (`supabase.auth.external`). */
export const SUPABASE_PROVIDERS = Object.freeze(/** @type {const} */ ({ google: 'google', azure: 'microsoft' }))
/** @param {any} supabase the lab file's `supabase` block, not checked yet @param {SignInKind} kind */
const signsInThrough = (supabase, kind) => {
  const external = supabase?.auth?.external
  return Array.isArray(external) && external.some(name => Object.hasOwn(SUPABASE_PROVIDERS, name) && SUPABASE_PROVIDERS[name] === kind)
}

/** @param {any} raw `signIn.mail`, not checked yet @returns {{ kind: 'mail', accounts: MailAccount[] } | { kind: 'wrong', why: string }} */
function parseMailAccounts(raw) {
  const wrong = why => ({ kind: /** @type {const} */ ('wrong'), why })
  if (raw === undefined) return { kind: 'mail', accounts: [] }
  if (!Array.isArray(raw) || raw.length === 0) return wrong('.mail must list the test accounts that sign in with a mailed link or code')
  /** @type {MailAccount[]} */
  const accounts = []
  for (const [i, a] of raw.entries()) {
    const at = `.mail[${i}]`
    if (!isObject(a) || !isText(a.email) || !a.email.includes('@') || !MAIL_SIGN_INS.includes(a.via))
      return wrong(`${at} needs an \`email\` and a \`via\` of ${MAIL_SIGN_INS.join(' or ')}`)
    const unknown = Object.keys(a).find(k => !MAIL_ACCOUNT_KEYS.includes(k))
    if (unknown !== undefined) return wrong(`${at} has "${unknown}"; such an account takes ${MAIL_ACCOUNT_KEYS.join(', ')}`)
    const { email, via, hint = null } = a
    if (hint !== null && !isText(hint)) return wrong(`${at}.hint must be a part of the link, or the words right before the code`)
    const labels = parsePersonaLabels(a.persona)
    if (labels.kind === 'wrong') return wrong(`${at}${labels.why}`)
    if (accounts.some(b => b.email === email)) return wrong(`.mail lists ${email} twice`)
    accounts.push({ email, via, hint })
  }
  return { kind: 'mail', accounts }
}

/**
 * The accounts `signIn.mail` of `.kovo/lab.json` marks; none when the file is invalid, which `readLabSignIn` reports.
 * @param {string} repo @returns {MailAccount[]}
 */
export function readLabMailAccounts(repo) {
  const read = readManifestObject(repo)
  const mail = read.kind === 'object' ? parseMailAccounts(read.value.signIn?.mail) : null
  return mail?.kind === 'mail' ? mail.accounts : []
}

/**
 * `audience` and `scopes` of one provider in `signIn`. Google's and Microsoft's own access tokens name neither an app's API
 * nor its rights, so only the plain issuer takes them.
 * @param {SignInKind} kind @param {any} raw @returns {{ kind: 'access', access: ApiAccess } | { kind: 'wrong', why: string }}
 */
function parseApiAccess(kind, raw) {
  const wrong = why => ({ kind: /** @type {const} */ ('wrong'), why: `.${kind}${why}` })
  const { audience, scopes } = raw ?? {}
  if (kind !== 'oidc') {
    const set = ['audience', 'scopes'].find(key => raw?.[key] !== undefined)
    return set === undefined ? { kind: 'access', access: {} } : wrong(` has "${set}"; only signIn.oidc takes it`)
  }
  const names = isText(audience) ? [audience] : audience
  if (names !== undefined && !isTextList(names))
    return wrong('.audience must be the audience the app\'s API checks, or a list of them ("client" is the app\'s client id)')
  if (scopes !== undefined && !(Array.isArray(scopes) && scopes.every(isScope)))
    return wrong('.scopes must list the rights the app\'s API checks, one name each (such as "orders:read")')
  return { kind: 'access', access: { ...(names && { audience: names }), ...(scopes && { scopes }) } }
}

/**
 * `signIn` of `.kovo/lab.json`, checked. @param {string} repo @returns {LabSignIn}
 */
export function readLabSignIn(repo) {
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const { signIn, externalServices, supabase } = read.value
  if (signIn === undefined) return { kind: 'off' }
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), reason: `.kovo/lab.json signIn${why}. Fix it, then retry.` })
  if (!isObject(signIn)) return invalid(' must be an object')
  const extra = Object.keys(signIn).find(k => !SIGN_IN_KEYS.includes(k))
  if (extra !== undefined) return invalid(` has "${extra}"; it takes ${SIGN_IN_KEYS.join(', ')}`)
  const mail = parseMailAccounts(signIn.mail)
  if (mail.kind === 'wrong') return invalid(mail.why)
  // Mail alone turns no provider on.
  if (Object.keys(signIn).join() === 'mail') return { kind: 'off' }
  /** @type {SignInProvider[]} */
  const providers = []
  for (const kind of KINDS.filter(k => signIn[k] !== undefined)) {
    // An app that signs in through the lab's Supabase has no callback of its own: boot adds the gateway's.
    const viaSupabase = signsInThrough(supabase, kind)
    const { redirectUris = viaSupabase ? [] : null } = signIn[kind] ?? {}
    if (!Array.isArray(redirectUris) || (redirectUris.length === 0 && !viaSupabase) || !redirectUris.every(isRedirect))
      return invalid(`.${kind}.redirectUris must list the app's callback paths (such as /auth/${kind}/callback) or full URLs`)
    const api = parseApiAccess(kind, signIn[kind])
    if (api.kind === 'wrong') return invalid(api.why)
    providers.push({ kind, redirectUris, access: api.access })
  }
  if (providers.length === 0) return invalid(` names no provider: add one of ${KINDS.join(', ')}`)
  const raw = signIn.accounts
  if (!Array.isArray(raw) || raw.length === 0) return invalid('.accounts must list the test accounts that sign in')
  /** @type {SignInAccount[]} */
  const accounts = []
  for (const [i, a] of raw.entries()) {
    const at = `.accounts[${i}]`
    if (!isObject(a) || !isText(a.email) || !a.email.includes('@') || !isText(a.password))
      return invalid(`${at} needs an \`email\` and a made-up lab \`password\``)
    const unknown = Object.keys(a).find(k => !ACCOUNT_KEYS.includes(k))
    if (unknown !== undefined) return invalid(`${at} has "${unknown}"; an account takes ${ACCOUNT_KEYS.join(', ')}`)
    const { email, password, name = email.split('@')[0], roles = [], groups = [], hd = null, provider = null } = a
    if (!isTextList(roles) || !isTextList(groups)) return invalid(`${at} needs \`roles\` and \`groups\` to be lists of names`)
    if (!isText(name) || (hd !== null && !isText(hd))) return invalid(`${at} needs \`name\` and \`hd\` to be text`)
    const kinds = providers.map(p => p.kind)
    if (provider !== null && !kinds.includes(provider))
      return invalid(`${at}.provider must be one signIn turns on (${kinds.join(', ')})`)
    const labels = parsePersonaLabels(a.persona)
    if (labels.kind === 'wrong') return invalid(`${at}${labels.why}`)
    if (accounts.some(b => b.email === email)) return invalid(`.accounts lists ${email} twice`)
    if (mail.accounts.some(b => b.email === email))
      return invalid(` lists ${email} in both \`accounts\` and \`mail\`: keep the one it signs in with`)
    accounts.push({ email, password, name, roles, groups, hd, provider })
  }
  const claimNames = { roles: 'roles', groups: 'groups', ...(isObject(signIn.claimNames) ? signIn.claimNames : {}) }
  const named = Object.keys(claimNames).length === 2 && isText(claimNames.roles) && isText(claimNames.groups)
  if (!named || claimNames.roles === claimNames.groups || (signIn.claimNames !== undefined && !isObject(signIn.claimNames)))
    return invalid('.claimNames takes `roles` and `groups`, two different claim names')
  const routed = providers.flatMap(p => SIGN_IN_PROVIDERS[p.kind].hosts)
  const listed = (Array.isArray(externalServices) ? externalServices : []).find(s => routed.includes(s?.host))
  if (listed !== undefined)
    return invalid(` fakes ${listed.host}, which externalServices also lists; Kovo never forwards a faked host. Remove one`)
  return { kind: 'on', providers, accounts, claimNames }
}

const envNames = kind => {
  const { env } = SIGN_IN_PROVIDERS[kind]
  return { clientId: `${env}_CLIENT_ID`, clientSecret: `${env}_CLIENT_SECRET`, tenantId: `${env}_TENANT_ID` }
}

/**
 * Make sure `.kovo/.env` holds a client id and secret for each provider (and Microsoft's tenant id), making up the ones
 * it lacks. Call before the lab file is read, so its variables resolve on the first boot. @param {string} repo
 * @param {LabSignIn} signIn
 */
export function mintSignInClients(repo, signIn) {
  if (signIn.kind !== 'on') return
  const have = new Set(readLabSecrets(repo).map(s => s.name))
  const keep = (name, value) => {
    if (!have.has(name)) saveLabSecret(repo, name, value)
  }
  for (const { kind } of signIn.providers) {
    const names = envNames(kind)
    keep(names.clientId, SIGN_IN_PROVIDERS[kind].clientId())
    keep(names.clientSecret, `kovo-lab-${randomBytes(24).toString('hex')}`)
    if (kind === 'microsoft') keep(names.tenantId, randomUUID())
  }
}

/**
 * The clients and accounts the lab's `kovo-ext` serves, each callback path resolved on the lab app's possible origins.
 * @param {string} repo @param {Extract<LabSignIn, { kind: 'on' }>} signIn @param {string[]} origins
 * @returns {LabIdpConfig}
 */
export function planLabIdp(repo, signIn, origins) {
  const env = new Map(readLabSecrets(repo).map(s => [s.name, s.value]))
  const providers = signIn.providers.map(({ kind, redirectUris, access }) => {
    const names = envNames(kind)
    const read = name => {
      const value = env.get(name)
      if (value === undefined) throw new Error(`.kovo/.env has no ${name}`)
      return value
    }
    const client = {
      clientId: read(names.clientId),
      clientSecret: read(names.clientSecret),
      redirectUris: [...new Set(redirectUris.flatMap(u => (u.startsWith('/') ? origins.map(o => `${o}${u}`) : [u])))],
    }
    switch (kind) {
      case 'microsoft':
        return { kind, client, tenantId: read(names.tenantId) }
      case 'oidc':
        return { kind, client, ...access }
      case 'google':
        return { kind, client }
    }
  })
  const accounts = signIn.accounts.map(({ provider: _browserOnly, ...account }) => account)
  return { providers, accounts, claimNames: signIn.claimNames }
}

/** The routed sign-in hosts, served by the lab's `kovo-ext`. @param {LabSignIn} signIn @returns {FakeRoute[]} */
export function signInRoutes(signIn) {
  if (signIn.kind !== 'on') return []
  return signIn.providers.flatMap(({ kind }) => {
    const { hosts, label } = SIGN_IN_PROVIDERS[kind]
    return hosts.map(host => ({ host, vendor: IDP_VENDOR, label, composeService: LAB_EXT_SERVICE }))
  })
}

/**
 * The lab's own issuer as a host Kovo's browsers may visit (no certificate, no outside name), when an app signs in there.
 * @param {LabSignIn} signIn @returns {{ host: string, vendor: string, label: string }[]}
 */
export function labIssuerHosts(signIn) {
  if (signIn.kind !== 'on' || !signIn.providers.some(p => p.kind === 'oidc')) return []
  return [{ host: new URL(LAB_OIDC_ISSUER).hostname, vendor: IDP_VENDOR, label: SIGN_IN_PROVIDERS.oidc.label }]
}

/**
 * The sign-in fake every lab has, for the ready envelope: one line per provider the lab file turns on, else one that says
 * how to. @param {LabSignIn} signIn @returns {import('./lab-vendors.mjs').VendorReport[]}
 */
export function signInReports(signIn) {
  if (signIn.kind !== 'on') {
    const { label } = SIGN_IN_PROVIDERS.oidc
    const note = `${label}: Kovo fake at ${LAB_OIDC_ISSUER}, off until \`signIn\` in .kovo/lab.json turns it on`
    return [{ vendor: 'oidc', use: 'fake', decidedBy: 'kovo', untested: [], note, routes: [] }]
  }
  return signIn.providers.map(({ kind }) => {
    const { label, hosts, issuer } = SIGN_IN_PROVIDERS[kind]
    const { clientId, clientSecret } = envNames(kind)
    return {
      vendor: kind, use: 'fake', decidedBy: 'kovo', untested: [],
      note: `${label}: using Kovo fake; the app's client id and secret are ${clientId} and ${clientSecret} in .kovo/.env`,
      routes: (hosts.length === 0 ? [issuer] : hosts).map(at => `${at} -> Kovo fake ${label}`),
    }
  })
}

/**
 * Where a browser signs in at each provider these reports turn on: only the lab's own network answers there as the fake.
 * @param {import('./lab-vendors.mjs').VendorReport[]} reports @returns {{ label: string, origin: string }[]}
 */
export function signInOrigins(reports) {
  return KINDS.filter(kind => reports.some(r => r.vendor === kind && r.routes.length > 0)).map(kind => {
    const { label, issuer } = SIGN_IN_PROVIDERS[kind]
    return { label, origin: new URL(issuer).origin }
  })
}

/**
 * Accounts that can only sign in through Google although they list roles or groups: Google's ID token and userinfo carry
 * neither, so the app would silently see an account without them. @param {LabSignIn} signIn @returns {SignInWarning[]}
 */
export function signInWarnings(signIn) {
  if (signIn.kind !== 'on') return []
  const googleOnly = signIn.providers.every(p => p.kind === 'google')
  const unseen = signIn.accounts.filter(a =>
    (googleOnly || a.provider === 'google') && a.roles.length + a.groups.length > 0)
  if (unseen.length === 0) return []
  const message = `Google sends no roles or groups, so the app never sees the ones .kovo/lab.json signIn.accounts gives `
    + `${unseen.map(a => a.email).join(', ')}. Set them in the app's own data (the lab seed), or sign these accounts in `
    + 'through microsoft or oidc if the app offers it.'
  return [{ code: 'google_sends_no_roles', message }]
}

/**
 * A token shaped like the provider's own, signed by nobody. An access token names its app in `client_id`, so that only the
 * signature can be why it is refused. @param {'id_token' | 'access_token'} kind @param {string} issuer @param {string} clientId
 */
function forgedToken(kind, issuer, clientId) {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const now = Math.floor(Date.now() / 1000)
  const app = kind === 'id_token' ? { aud: clientId } : { aud: issuer, client_id: clientId, scope: 'openid' }
  const claims = { iss: issuer, sub: 'kovo-bogus', ...app, iat: now, exp: now + 3600 }
  return `${part({ alg: 'RS256', typ: 'JWT' })}.${part(claims)}.${randomBytes(256).toString('base64url')}`
}

/** Every request the provider's routed endpoints must refuse. @param {IdpProvider} provider @returns {IdpCheck[]} */
export function idpChecks(provider) {
  const spec = SIGN_IN_PROVIDERS[provider.kind]
  const at = url => new URL(provider.kind === 'microsoft' ? url.replaceAll(TENANT, provider.tenantId) : url)
  const { clientId, clientSecret, redirectUris } = provider.client
  const [redirectUri] = redirectUris
  const bogus = `kovo-bogus-${randomBytes(18).toString('hex')}`
  const where = url => {
    const scheme = /** @type {'http' | 'https'} */ (url.protocol.slice(0, -1))
    return { scheme, host: url.hostname, port: Number(url.port || (scheme === 'https' ? 443 : 80)) }
  }
  /** @returns {IdpCheck} */
  const get = (name, url, headers) => ({ name, ...where(url), method: 'GET', path: url.pathname + url.search, headers, body: null })
  const ask = (name, url, query) => {
    const full = at(url)
    full.search = new URLSearchParams({ response_type: 'code', scope: 'openid email', state: 'kovo', ...query }).toString()
    return get(name, full, {})
  }
  /** @returns {IdpCheck} */
  const redeem = (name, url, id, secret) => ({
    name, ...where(at(url)), method: 'POST', path: at(url).pathname,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code', code: bogus, redirect_uri: redirectUri, client_id: id, client_secret: secret,
    }).toString(),
  })
  const forged = kind => forgedToken(kind, at(spec.issuer).href.replace(/\/$/, ''), clientId)
  return [
    ...spec.userinfo.map(u => get('a forged token', at(u), { authorization: `Bearer ${forged('access_token')}` })),
    ...spec.tokeninfo.flatMap(u => /** @type {const} */ (['id_token', 'access_token']).map(name =>
      get(`a forged ${name}`, new URL(`?${new URLSearchParams({ [name]: forged(name) })}`, u), {}))),
    ...spec.token.flatMap(u => [
      redeem('a forged code', u, clientId, clientSecret),
      redeem('a wrong client secret', u, clientId, bogus),
      redeem('an unknown client id', u, bogus, bogus),
    ]),
    ...spec.authorize.flatMap(u => [
      ask('an unknown client id', u, { client_id: bogus, redirect_uri: redirectUri }),
      ask('an unregistered redirect URI', u, { client_id: clientId, redirect_uri: `https://${bogus}.test/callback` }),
    ]),
  ]
}

/**
 * `node -e` probe run inside the Kovo server container: reads `{ proxy, ca, checks }` on stdin (so no secret is on a
 * command line), sends each check through the lab gate as Kovo's browsers do, and prints each status, or 0 for no answer.
 */
export const IDP_PROBE_SCRIPT = [
  "const http=process.getBuiltinModule('node:http'),tls=process.getBuiltinModule('node:tls');",
  "let raw='';process.stdin.on('data',d=>raw+=d).on('end',async()=>{",
  'const{proxy,ca,timeoutMs,checks}=JSON.parse(raw);',
  'const ask=c=>new Promise(done=>{',
  'const fail=()=>done(0);',
  "const tunnel=http.request({...proxy,method:'CONNECT',path:c.host+':'+c.port,timeout:timeoutMs});",
  "tunnel.on('error',fail).on('timeout',()=>tunnel.destroy(new Error('timeout')));",
  "tunnel.on('response',fail).on('connect',(res,socket)=>{",
  'if(res.statusCode!==200){socket.destroy();return fail()}',
  'const send=stream=>{',
  "const headers={host:c.scheme==='https'?c.host:c.host+':'+c.port,connection:'close',...c.headers};",
  "if(c.body!==null)headers['content-length']=Buffer.byteLength(c.body);",
  'const req=http.request({createConnection:()=>stream,method:c.method,path:c.path,headers,timeout:timeoutMs},r=>{',
  'r.resume();done(r.statusCode)});',
  "req.on('error',fail).on('timeout',()=>req.destroy(new Error('timeout')));req.end(c.body??undefined)};",
  "if(c.scheme==='http')return send(socket.on('error',fail));",
  "const secure=tls.connect({socket,servername:c.host,ca:[ca]},()=>send(secure));secure.on('error',fail)});tunnel.end()});",
  'const statuses=[];for(const c of checks)statuses.push(await ask(c));',
  'process.stdout.write(JSON.stringify(statuses),()=>process.exit(0))})',
].join('')

/** The statuses an OAuth endpoint refuses with (RFC 6749 5.2, RFC 6750 3.1). */
const REFUSALS = Object.freeze([400, 401, 403])
/** @param {number} status 0 for no answer @returns {import('./lab-emulate.mjs').CredentialCheck['result']} */
const resultOf = status => {
  if (REFUSALS.includes(status)) return 'refused'
  return status >= 200 && status < 400 ? 'accepted' : 'unproven'
}

/**
 * Prove through the lab gate that no routed sign-in endpoint accepts anything forged. Any answer but a refusal, no
 * answer included, fails the boot: against a fake that accepts anything, every cross-account finding would be fabricated.
 * @param {LabEngine} engine @param {{ kovoId: string, config: LabIdpConfig, gateAddress: string, caPem: string | null,
 *   timeoutMs: number }} where
 * @returns {Promise<{ checks: import('./lab-emulate.mjs').CredentialCheck[] } & ({ kind: 'refuses_bogus' }
 *   | { kind: 'failed', reason: string })>}
 */
export async function probeLabIdp(engine, { kovoId, config, gateAddress, caPem, timeoutMs }) {
  const asked = config.providers.flatMap(p => idpChecks(p).map(check => ({ service: SIGN_IN_PROVIDERS[p.kind].label, check })))
  const checks = asked.map(a => a.check)
  const input = Buffer.from(JSON.stringify({ proxy: { host: gateAddress, port: GATE_PORT }, ca: caPem, timeoutMs, checks }))
  const res = await engine.docker(['exec', '-i', kovoId, 'node', '-e', IDP_PROBE_SCRIPT], { input })
  const unread = why => ({ kind: /** @type {const} */ ('failed'), checks: [], reason: `Kovo could not check its fake sign-in provider: ${why}` })
  if (res.code !== 0) return unread(lastLine(res))
  let statuses
  try {
    statuses = JSON.parse(res.stdout)
  } catch {
    return unread('the check printed no result')
  }
  if (!Array.isArray(statuses) || statuses.length !== checks.length) return unread('the check did not answer every request')
  const shown = check => {
    const port = check.scheme === 'https' ? '' : `:${check.port}`
    return `${check.method} ${check.scheme}://${check.host}${port}${check.path.split('?')[0]}`
  }
  const results = asked.map(({ service, check }, i) => ({ service, tried: `${check.name}: ${shown(check)}`, result: resultOf(statuses[i]) }))
  for (const [i, check] of checks.entries()) {
    if (results[i].result === 'refused') continue
    const answer = statuses[i] === 0 ? 'gave no answer' : `answered ${statuses[i]}`
    return {
      kind: 'failed',
      checks: results,
      reason: `Kovo's fake sign-in provider did not refuse ${check.name}: ${shown(check)} ${answer}. Kovo stops here, because findings ` +
        'against a provider that accepts forged credentials would be fabricated. This is a Kovo problem, not your lab file.',
    }
  }
  return { kind: 'refuses_bogus', checks: results }
}

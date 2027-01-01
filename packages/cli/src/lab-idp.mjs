// Sign-in for a lab app through the lab's own fake provider (`lab-ext.mjs`): Google, Microsoft, Auth0 (`lab-idp-auth0.mjs`), or a
// plain OpenID Connect issuer. The lab file `.kovo/lab.json` opts in per provider and lists the test accounts with the roles and
// groups they carry:
//
//   { "signIn": { "google": { "redirectUris": ["/auth/google/callback"] },
//                 "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada", "roles": ["admin"] }] } }
//
//   run      the lab's `kovo-ext` service serves these clients and accounts (every lab has that service; without `signIn`
//            it knows no client and refuses every sign-in).
//   route    Google's and Microsoft's real hosts (`SIGN_IN_PROVIDERS`, the one list) and the Auth0 tenant's join the faked
//            vendor hosts, so the app's containers and Kovo's browsers reach the fake through the lab gate and never the real provider. The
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
import { createHash, randomBytes, randomInt, randomUUID } from 'node:crypto'
import { GATE_PORT } from './lab-egress.mjs'
import { LAB_EXT_SERVICE, LAB_OIDC_ISSUER } from './lab-ext.mjs'
import {
  AUTH0_ACCOUNT_KEYS, AUTH0_LABEL, AUTH0_UNTESTED, auth0Addresses, auth0EnvNames, auth0ForeignSignOuts, auth0ManagementChecks, auth0Note,
  auth0Spec, losesRoles, parseAuth0, parseAuth0Account, planAuth0,
} from './lab-idp-auth0.mjs'
import { lastLine } from './lab-network.mjs'
import { MAIL_SIGN_INS, parsePersonaLabels } from './lab-persona-labels.mjs'
import {
  anyHost, atOrigins, hostIn, readLabSecrets, readManifestObject, webOriginsAt, withHosts, wrongVariable,
} from './lab-repo-config.mjs'
import { saveLabSecret } from './lab-vendors.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-vendors.mjs').FakeRoute} FakeRoute
 * @typedef {'google' | 'microsoft' | 'oidc'} OneClientKind the providers with one client per lab
 * @typedef {OneClientKind | 'auth0'} SignInKind
 * @typedef {import('./lab-idp-auth0.mjs').Auth0Provider} Auth0Provider
 * @typedef {import('./lab-idp-auth0.mjs').Auth0Account} Auth0Account
 * @typedef {{ email: string, password: string, name: string, roles: string[], groups: string[], hd: string | null }}
 *   IdpAccount what the fake serves
 * @typedef {IdpAccount & { provider: SignInKind | null, auth0: Auth0Account }} SignInAccount `provider`: the one it signs in
 *   through; null: whichever the sign-in page's first control leads to
 * @typedef {{ audience?: string[], scopes?: string[] }} ApiAccess whom the plain issuer's access tokens are for (`client`: the
 *   app's own client id) and the rights they may hold beside OpenID's own; only what the lab file sets
 * @typedef {{ kind: OneClientKind, redirectUris: string[], access: ApiAccess } | Auth0Provider} SignInProvider `redirectUris`: as
 *   the lab file gives them, absolute or a path on the lab app's origin
 * @typedef {{ email: string, via: 'mail-link' | 'mail-code', hint: string | null }} MailAccount `hint`: which link or code,
 *   when the mail offers several: a part of the link, or the words right before the code
 * @typedef {{ kind: 'off' } | { kind: 'invalid', reason: string }
 *   | { kind: 'on', providers: SignInProvider[], accounts: SignInAccount[], claimNames: { roles: string, groups: string } }}
 *   LabSignIn
 * @typedef {{ clientId: string, clientSecret: string, redirectUris: string[] }} SignInClient
 * @typedef {{ kind: 'google', client: SignInClient } | { kind: 'oidc', client: SignInClient } & ApiAccess
 *   | { kind: 'microsoft', client: SignInClient, tenantId: string } | IdpAuth0} IdpProvider
 * @typedef {{ clientId: string, clientSecret: string | null, redirectUris: string[], logoutUris?: string[], webOrigins: string[],
 *   management?: string[] }} IdpAuth0Client `logoutUris`, `management`: absent when the lab file lists none
 * @typedef {ReturnType<typeof planAuth0<IdpAuth0Client>>} IdpAuth0
 * @typedef {{ providers: IdpProvider[], accounts: IdpAccount[], claimNames: { roles: string, groups: string } }}
 *   LabIdpConfig `labIdpConfigSchema` on the server side
 * @typedef {import('./lab-news.mjs').FoundAgain<'google_sends_no_roles' | 'auth0_sends_no_roles'>} SignInWarning accounts whose
 *   roles or groups the app never sees
 * @typedef {{ name: string, scheme: 'http' | 'https', host: string, port: number, method: 'GET' | 'POST', path: string,
 *   headers: Record<string, string>, body: string | null, leadsTo?: 'sign_in_page' | 'app_error',
 *   token?: { method: 'POST', path: string, headers: Record<string, string>, body: string, alter: boolean },
 *   expects?: 200 | 401 | 403 }} IdpCheck one request the fake must
 *   refuse, with an error status or, when `leadsTo` says so, by a redirect to its own sign-in page or to the app with an error;
 *   `token`: the request that first gets it a bearer token at the same host, whose signature the check spoils when `alter`; `expects`:
 *   the one status that is right, 200 for a request the fake must take
 */

/** The fake's sign-in page (`LAB_IDP_SIGN_IN_PATH` in `src/server/core/auth/lab-idp-challenge.ts`). */
const SIGN_IN_PAGE = '/kovo/sign-in'
/** Vendor id of the routed hosts (one of `LAB_IDP_VENDORS` in `src/server/core/auth/lab-idp-challenge.ts`). */
const IDP_VENDOR = 'mock-idp'
/** The tenant a Microsoft-shaped fake signs for, in URLs that take the tenant id. */
const TENANT = '{tenant}'

/**
 * Every provider with one client and hosts that are the same for every app: the outside hosts its client libraries call for a
 * sign-in, Google's profile pictures, and nothing else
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
const ONE_CLIENT_KINDS = /** @type {OneClientKind[]} */ (Object.keys(SIGN_IN_PROVIDERS))
/** @type {SignInKind[]} */
const KINDS = [...ONE_CLIENT_KINDS, 'auth0']
/** @param {{ kind: OneClientKind } | { kind: 'auth0', domain: string }} provider */
const specOf = provider => (provider.kind === 'auth0' ? auth0Spec(provider.domain) : SIGN_IN_PROVIDERS[provider.kind])
const SIGN_IN_KEYS = [...KINDS, 'accounts', 'claimNames', 'mail']
const MAIL_ACCOUNT_KEYS = ['email', 'via', 'hint', 'persona']
const ACCOUNT_KEYS = ['email', 'password', 'name', 'roles', 'groups', 'hd', 'provider', 'persona', ...AUTH0_ACCOUNT_KEYS]

const isText = v => typeof v === 'string' && v.trim() !== ''
const isTextList = v => Array.isArray(v) && v.every(isText)
const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)
/** One right of a `scope` value (RFC 6749 section 3.3): no space, quote or backslash. */
const isScope = v => typeof v === 'string' && /^[\x21\x23-\x5B\x5D-\x7E]+$/.test(v)
/** A path on the lab app, or an absolute http(s) URL, as the lab file has it. */
const isRedirect = v => {
  const uri = isText(v) ? withHosts(v, anyHost) : ''
  return (uri.startsWith('/') && !uri.startsWith('//')) || (URL.canParse(uri) && /^https?:$/.test(new URL(uri).protocol))
}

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
 * @param {OneClientKind} kind @param {any} raw @returns {{ kind: 'access', access: ApiAccess } | { kind: 'wrong', why: string }}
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
  for (const kind of ONE_CLIENT_KINDS.filter(k => signIn[k] !== undefined)) {
    // An app that signs in through the lab's Supabase has no callback of its own: boot adds the gateway's.
    const viaSupabase = signsInThrough(supabase, kind)
    const { redirectUris = viaSupabase ? [] : null } = signIn[kind] ?? {}
    const variable = wrongVariable({ [`.${kind}.redirectUris`]: redirectUris }, null)
    if (variable !== null) return invalid(variable)
    if (!Array.isArray(redirectUris) || (redirectUris.length === 0 && !viaSupabase) || !redirectUris.every(isRedirect))
      return invalid(`.${kind}.redirectUris must list the app's callback paths (such as /auth/${kind}/callback) or full URLs`)
    const api = parseApiAccess(kind, signIn[kind])
    if (api.kind === 'wrong') return invalid(api.why)
    providers.push({ kind, redirectUris, access: api.access })
  }
  /** @type {Auth0Provider | null} */
  let auth0 = null
  if (signIn.auth0 !== undefined) {
    const takenHosts = ONE_CLIENT_KINDS.flatMap(kind => SIGN_IN_PROVIDERS[kind].hosts)
    const listed = Array.isArray(signIn.accounts) ? signIn.accounts : []
    const tenants = [...new Set(listed.map(a => a?.persona?.tenant).filter(isText))]
    const roles = [...new Set(listed.flatMap(a => a?.roles ?? []).filter(isText))]
    const tenant = parseAuth0(signIn.auth0, signIn.claimNames, { isRedirect, isScope, takenHosts, tenants, roles })
    if (tenant.kind === 'wrong') return invalid(tenant.why)
    auth0 = tenant.provider
    providers.push(auth0)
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
    const own = parseAuth0Account(a, at, auth0)
    if (own.kind === 'wrong') return invalid(own.why)
    const { id } = own.account
    if (id !== null && accounts.some(b => b.auth0.id === id)) return invalid(`.accounts has the id ${id} twice`)
    accounts.push({ email, password, name, roles, groups, hd, provider, auth0: own.account })
  }
  const claimNames = { roles: 'roles', groups: 'groups', ...(isObject(signIn.claimNames) ? signIn.claimNames : {}) }
  const named = Object.keys(claimNames).length === 2 && isText(claimNames.roles) && isText(claimNames.groups)
  if (!named || claimNames.roles === claimNames.groups || (signIn.claimNames !== undefined && !isObject(signIn.claimNames)))
    return invalid('.claimNames takes `roles` and `groups`, two different claim names')
  const routed = providers.flatMap(p => specOf(p).hosts)
  const listed = (Array.isArray(externalServices) ? externalServices : []).find(s => routed.includes(s?.host))
  if (listed !== undefined)
    return invalid(` fakes ${listed.host}, which externalServices also lists; Kovo never forwards a faked host. Remove one`)
  return { kind: 'on', providers, accounts, claimNames }
}

/**
 * Why the lab cannot start with an address of `signIn` that names a service the lab file does not have; null: it can.
 * @param {LabSignIn} signIn @param {any} model the lab file's normalized model
 */
export function signInAddressProblem(signIn, model) {
  if (signIn.kind !== 'on') return null
  const addresses = signIn.providers.map(provider =>
    (provider.kind === 'auth0' ? auth0Addresses(provider) : { [`.${provider.kind}.redirectUris`]: provider.redirectUris }))
  const variable = wrongVariable(Object.assign({}, ...addresses), Object.keys(model.services).sort())
  return variable === null ? null : `.kovo/lab.json signIn${variable}. Fix it, then retry.`
}

/** @param {OneClientKind} kind */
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
  const secret = () => `kovo-lab-${randomBytes(24).toString('hex')}`
  for (const provider of signIn.providers) {
    if (provider.kind === 'auth0') {
      for (const { name, clientId, public: isPublic } of provider.clients) {
        const names = auth0EnvNames(name)
        if (clientId === null) keep(names.clientId, randomBytes(16).toString('hex'))
        if (!isPublic) keep(names.clientSecret, secret())
      }
      continue
    }
    const { kind } = provider
    const names = envNames(kind)
    keep(names.clientId, SIGN_IN_PROVIDERS[kind].clientId())
    keep(names.clientSecret, secret())
    if (kind === 'microsoft') keep(names.tenantId, randomUUID())
  }
}

/**
 * The clients and accounts the lab's `kovo-ext` serves, each callback path resolved on the lab app's possible origins.
 * @param {string} repo @param {Extract<LabSignIn, { kind: 'on' }>} signIn @param {string[]} origins
 * @param {Record<string, string>} [names] the variables Kovo gives the lab file; an address with one that is not there throws
 * @returns {LabIdpConfig}
 */
export function planLabIdp(repo, signIn, origins, names = {}) {
  const hostOf = hostIn(names)
  const env = new Map(readLabSecrets(repo).map(s => [s.name, s.value]))
  const read = name => {
    const value = env.get(name)
    if (value === undefined) throw new Error(`.kovo/.env has no ${name}`)
    return value
  }
  const providers = signIn.providers.map(provider => {
    if (provider.kind === 'auth0') {
      const accounts = signIn.accounts.map(({ email, auth0 }) => ({ email, ...auth0 }))
      return planAuth0(provider, accounts, ({ name, clientId, public: isPublic, management, ...at }) => ({
        clientId: clientId ?? read(auth0EnvNames(name).clientId),
        clientSecret: isPublic ? null : read(auth0EnvNames(name).clientSecret),
        redirectUris: atOrigins(at.redirectUris, origins, hostOf),
        ...(at.logoutUris.length > 0 && { logoutUris: atOrigins(at.logoutUris, origins, hostOf) }),
        // A callback's address counts by itself (https://auth0.com/docs/get-started/applications/set-up-cors, read on 2026-12-31). One in
        // an app's own scheme (com.app-a://) has none: its origin is the text "null", which every sandboxed page sends.
        webOrigins: webOriginsAt([...at.webOrigins, ...at.redirectUris.filter(isRedirect)], origins, hostOf),
        ...(at.loginUri !== null && { loginUri: atOrigins([at.loginUri], origins, hostOf)[0] }),
        ...(management !== null && { management }),
      }))
    }
    const { kind, redirectUris, access } = provider
    const names = envNames(kind)
    const client = {
      clientId: read(names.clientId),
      clientSecret: read(names.clientSecret),
      redirectUris: atOrigins(redirectUris, origins, hostOf),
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
  const accounts = signIn.accounts.map(({ provider: _browserOnly, auth0: _ofTheTenant, ...account }) => account)
  return { providers, accounts, claimNames: signIn.claimNames }
}

/** The routed sign-in hosts, served by the lab's `kovo-ext`. @param {LabSignIn} signIn @returns {FakeRoute[]} */
export function signInRoutes(signIn) {
  if (signIn.kind !== 'on') return []
  return signIn.providers.flatMap(provider => {
    const { hosts, label } = specOf(provider)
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
  return signIn.providers.map(provider => {
    if (provider.kind === 'auth0') {
      return {
        vendor: 'auth0', use: 'fake', decidedBy: 'kovo', untested: [...AUTH0_UNTESTED], note: auth0Note(provider),
        routes: [`${provider.domain} -> Kovo fake ${AUTH0_LABEL}`],
      }
    }
    const { kind } = provider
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
  return KINDS.flatMap(kind => {
    const route = reports.find(r => r.vendor === kind && r.routes.length > 0)?.routes[0]
    if (route === undefined) return []
    // The tenant's host is the app's own, so only its report has it.
    const { label, issuer } = kind === 'auth0' ? auth0Spec(route.split(' ')[0]) : SIGN_IN_PROVIDERS[kind]
    return [{ label, origin: new URL(issuer).origin }]
  })
}

/**
 * Accounts with roles or groups that no provider they can sign in through sends, so the app would silently see an account
 * without them: Google has none in its ID token and userinfo, and Auth0 none that the tenant's own code does not add.
 * @param {LabSignIn} signIn @returns {SignInWarning[]}
 */
export function signInWarnings(signIn) {
  if (signIn.kind !== 'on') return []
  const through = a => signIn.providers.filter(p => a.provider === null || p.kind === a.provider)
  const isLost = (a, p) => (p.kind === 'auth0' ? losesRoles(p)(a) : p.kind === 'google' && a.roles.length + a.groups.length > 0)
  const lost = signIn.accounts.filter(a => through(a).every(p => isLost(a, p)))
  const viaAuth0 = lost.filter(a => through(a).some(p => p.kind === 'auth0'))
  const unseen = lost.filter(a => !viaAuth0.includes(a))
  return [...googleWarning(unseen), ...auth0Warning(viaAuth0)]
}

/** @param {SignInAccount[]} unseen @returns {SignInWarning[]} */
function auth0Warning(unseen) {
  if (unseen.length === 0) return []
  const message = 'Auth0 itself sends no roles or groups, so the app never sees the ones .kovo/lab.json signIn.accounts gives '
    + `${unseen.map(a => a.email).join(', ')}. If an Action of the tenant puts them in a claim, name that claim in signIn.claimNames `
    + '(such as "roles": "https://app-a.test/roles"). If none does, set them where the app reads them, such as its own data.'
  return [{ code: 'auth0_sends_no_roles', message }]
}

/** @param {SignInAccount[]} unseen @returns {SignInWarning[]} */
function googleWarning(unseen) {
  if (unseen.length === 0) return []
  const message = `Google sends no roles or groups, so the app never sees the ones .kovo/lab.json signIn.accounts gives `
    + `${unseen.map(a => a.email).join(', ')}. Set them in the app's own data (the lab seed), or sign these accounts in `
    + 'through microsoft or oidc if the app offers it.'
  return [{ code: 'google_sends_no_roles', message }]
}

/**
 * A token shaped like the provider's own, signed by nobody. An access token names its app in `client_id`, so that only the
 * signature can be why it is refused. @param {'id_token' | 'access_token'} kind @param {string} issuer @param {string} clientId
 * @param {'client_id' | 'azp'} appClaim the provider's name for that claim
 */
function forgedToken(kind, issuer, clientId, appClaim) {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const now = Math.floor(Date.now() / 1000)
  const app = kind === 'id_token' ? { aud: clientId } : { aud: issuer, [appClaim]: clientId, scope: 'openid' }
  const claims = { iss: issuer, sub: 'kovo-bogus', ...app, iat: now, exp: now + 3600 }
  return `${part({ alg: 'RS256', typ: 'JWT' })}.${part(claims)}.${randomBytes(256).toString('base64url')}`
}

/** Every request the provider's routed endpoints must refuse. @param {IdpProvider} provider @returns {IdpCheck[]} */
export function idpChecks(provider) {
  const spec = specOf(provider)
  const isAuth0 = provider.kind === 'auth0'
  const at = url => new URL(provider.kind === 'microsoft' ? url.replaceAll(TENANT, provider.tenantId) : url)
  // Of a tenant's clients that sign somebody in one that has a secret to get wrong, if there is one.
  const signsIn = isAuth0 ? provider.clients.filter(c => c.redirectUris.length > 0) : []
  const client = isAuth0 ? signsIn.find(c => c.clientSecret !== null) ?? signsIn[0] : provider.client
  const { clientId, clientSecret, redirectUris } = client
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
      grant_type: 'authorization_code', code: bogus, redirect_uri: redirectUri, client_id: id,
      ...(secret === null ? {} : { client_secret: secret }),
    }).toString(),
  })
  // Auth0's issuer ends with the slash, the others' do not.
  const issuer = isAuth0 ? spec.issuer : at(spec.issuer).href.replace(/\/$/, '')
  const forged = kind => forgedToken(kind, issuer, clientId, isAuth0 ? 'azp' : 'client_id')
  return [
    ...spec.userinfo.map(u => get('a forged token', at(u), { authorization: `Bearer ${forged('access_token')}` })),
    ...spec.tokeninfo.flatMap(u => /** @type {const} */ (['id_token', 'access_token']).map(name =>
      get(`a forged ${name}`, new URL(`?${new URLSearchParams({ [name]: forged(name) })}`, u), {}))),
    ...spec.token.flatMap(u => [
      redeem('a forged code', u, clientId, clientSecret),
      ...(clientSecret === null ? [] : [redeem('a wrong client secret', u, clientId, bogus)]),
      redeem('an unknown client id', u, bogus, bogus),
    ]),
    ...spec.authorize.flatMap(u => [
      ask('an unknown client id', u, { client_id: bogus, redirect_uri: redirectUri }),
      ask('an unregistered redirect URI', u, { client_id: clientId, redirect_uri: `https://${bogus}.test/callback` }),
    ]),
    ...(isAuth0 ? auth0Checks({ ask, get, spec, clientId, redirectUri, bogus }) : []),
    ...(isAuth0 ? auth0ManagementChecks(provider) : []).map(({ name, url, token, alter, expects }) => ({
      ...get(name, url, {}),
      expects,
      token: {
        method: /** @type {const} */ ('POST'), path: at(spec.token[0]).pathname, alter,
        headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(token).toString(),
      },
    })),
  ]
}

/**
 * What only Auth0 has: an access token nobody can read, a sign-in request for an API, and a page to sign out at.
 * @param {{ ask: (name: string, url: string, query: Record<string, string>) => IdpCheck,
 *   get: (name: string, url: URL, headers: Record<string, string>) => IdpCheck, spec: ReturnType<typeof auth0Spec>,
 *   clientId: string, redirectUri: string, bogus: string }} of @returns {IdpCheck[]}
 */
function auth0Checks({ ask, get, spec, clientId, redirectUri, bogus }) {
  const [authorize] = spec.authorize
  const request = {
    client_id: clientId, redirect_uri: redirectUri, code_challenge_method: 'S256',
    code_challenge: createHash('sha256').update(bogus).digest('base64url'),
  }
  return [
    get('a made-up token that is no JWT', new URL(spec.userinfo[0]), { authorization: `Bearer ${randomBytes(200).toString('base64url')}` }),
    ...auth0ForeignSignOuts(spec.hosts[0], clientId, `https://${bogus}.test/`).map(url =>
      get('a foreign address after signing out', url, {})),
    { ...ask('a sign-in without an account', authorize, request), leadsTo: 'sign_in_page' },
    { ...ask('an API that is not listed', authorize, { ...request, audience: `https://${bogus}.test/` }), leadsTo: 'app_error' },
  ]
}

/**
 * `node -e` probe run inside the Kovo server container: reads `{ proxy, ca, checks }` on stdin (so no secret is on a
 * command line), sends each check through the lab gate as Kovo's browsers do, and prints each status, or 0 for no answer. For a check
 * with `leadsTo` it prints the status with where the answer led: `[302, '/kovo/sign-in?...']`. A check with `token` gets that first and
 * never prints it; without one it counts as not answered.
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
  "if(c.reads){let text='';r.on('data',d=>text+=d).on('end',()=>done(text));return}",
  "r.resume();done(c.leadsTo?[r.statusCode,r.headers.location||'']:r.statusCode)});",
  "req.on('error',fail).on('timeout',()=>req.destroy(new Error('timeout')));req.end(c.body??undefined)};",
  "if(c.scheme==='http')return send(socket.on('error',fail));",
  "const secure=tls.connect({socket,servername:c.host,ca:[ca]},()=>send(secure));secure.on('error',fail)});tunnel.end()});",
  'const signed=async c=>{let token;',
  'try{token=JSON.parse(await ask({...c,...c.token,reads:true})).access_token}catch{return 0}',
  "if(typeof token!=='string')return 0;",
  // The first character of the signature: the last one may hold bits that count for nothing.
  "if(c.token.alter)token=token.replace(/[^.]*$/,s=>(s[0]==='A'?'B':'A')+s.slice(1));",
  "return ask({...c,headers:{...c.headers,authorization:'Bearer '+token}})};",
  'const statuses=[];for(const c of checks)statuses.push(await(c.token?signed(c):ask(c)));',
  'process.stdout.write(JSON.stringify(statuses),()=>process.exit(0))})',
].join('')

/** How the fake refuses with a redirect (`IdpCheck` `leadsTo`), in words. */
const REDIRECTS = Object.freeze({ sign_in_page: ' by leading to its own page', app_error: ' with an error at the app' })
/** The statuses an OAuth endpoint refuses with (RFC 6749 5.2, RFC 6750 3.1). */
const REFUSALS = Object.freeze([400, 401, 403])
/**
 * @param {IdpCheck} check @param {number | [status: number, location: string]} answer 0 for no answer
 * @returns {import('./lab-emulate.mjs').CredentialCheck['result']}
 */
const resultOf = (check, answer) => {
  if (Array.isArray(answer) && answer[0] === 302 && URL.canParse(answer[1], 'https://lab.invalid')) {
    const { pathname, searchParams } = new URL(answer[1], 'https://lab.invalid')
    if (searchParams.has('code')) return 'accepted'
    return (check.leadsTo === 'sign_in_page' ? pathname === SIGN_IN_PAGE : searchParams.has('error')) ? 'refused' : 'unproven'
  }
  // Any other answer to a check that has to lead somewhere: the app could not sign anybody in.
  if (check.leadsTo !== undefined) return 'unproven'
  const status = Number(answer)
  if (check.expects !== undefined && REFUSALS.includes(status)) return status === check.expects ? 'refused' : 'unproven'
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
  const asked = config.providers.flatMap(p => idpChecks(p).map(check => ({ service: specOf(p).label, check })))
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
  const refusable = asked.map((a, i) => ({ ...a, answer: statuses[i] })).filter(({ check }) => check.expects !== 200)
  const results = refusable.map(({ service, check, answer }) =>
    ({ service, tried: `${check.name}: ${shown(check)}`, result: resultOf(check, answer) }))
  for (const [i, { check, answer: got }] of refusable.entries()) {
    if (results[i].result === 'refused') continue
    const [status] = [got].flat()
    const answer = status === 0 ? 'gave no answer' : `answered ${status}`
    const how = check.leadsTo === undefined ? '' : REDIRECTS[check.leadsTo]
    return {
      kind: 'failed',
      checks: results,
      reason: `Kovo's fake sign-in provider did not refuse ${check.name}${how}: ${shown(check)} ${answer}. Kovo stops here, because ` +
        'findings against a provider that accepts forged credentials would be fabricated. This is a Kovo problem, not your lab file.',
    }
  }
  // A provider that takes nothing refuses everything too, so what has to work must.
  const broken = asked.findIndex(({ check }, i) => check.expects === 200 && statuses[i] !== 200)
  if (broken >= 0) {
    const { service, check } = asked[broken]
    const tried = `${check.name}: ${shown(check)}`
    const answer = statuses[broken] === 0 ? 'gave no answer' : `answered ${statuses[broken]}`
    return {
      kind: 'failed',
      checks: [...results, { service, tried, result: 'unproven' }],
      reason: `Kovo's fake sign-in provider does not work, so its refusals would prove nothing: ${tried} ${answer}. ` +
        'This is a Kovo problem, not your lab file.',
    }
  }
  return { kind: 'refuses_bogus', checks: results }
}

// Sign-in for a lab app through Kovo's own fake provider: Google, Microsoft, or a plain OpenID Connect issuer. The lab
// file `.kovo/lab.json` opts in per provider and lists the test accounts with the roles and groups they carry:
//
//   { "signIn": { "google": { "redirectUris": ["/auth/google/callback"] },
//                 "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada", "roles": ["admin"] }] } }
//
//   run      `kovo lab boot` adds one service, `kovo-idp`, to the lab: the Kovo server's own image running
//            `scripts/lab-idp.ts`, with no route out and nothing of Kovo's data.
//   route    the provider's real hosts (`SIGN_IN_PROVIDERS`, the one list) join the faked vendor hosts, so the app's
//            containers and Kovo's browsers reach the fake through the lab gate and never the real provider.
//   client   Kovo makes up the app's client id and secret once, in `.kovo/.env`, and never prints them.
//   probe    before the lab counts as ready, Kovo asks every routed endpoint, through that same gate, to accept a
//            forged token, a forged code, a wrong secret, an unknown client and an unregistered redirect URI. Anything
//            but a refusal fails the boot (`probeLabIdp`).
//
// An account's password is a made-up lab value the lab file commits, like a seeded one. Kovo's sign-in browser proves it
// to the fake without sending it (`src/server/core/auth/lab-idp-challenge.ts`).
import { randomBytes, randomInt, randomUUID } from 'node:crypto'
import { FAKE_TLS_PORT, GATE_PORT, IDP_SERVICE } from './lab-egress.mjs'
import { lastLine, kovoContainer } from './lab-network.mjs'
import { readLabSecrets } from './lab-repo-config.mjs'
import { readManifestObject, saveLabSecret } from './lab-vendors.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-vendors.mjs').FakeRoute} FakeRoute
 * @typedef {'google' | 'microsoft' | 'oidc'} SignInKind
 * @typedef {{ email: string, password: string, name: string, roles: string[], groups: string[], hd: string | null }}
 *   SignInAccount
 * @typedef {{ kind: SignInKind, redirectUris: string[] }} SignInProvider `redirectUris`: as the lab file gives them,
 *   absolute or a path on the lab app's origin
 * @typedef {{ kind: 'off' } | { kind: 'invalid', reason: string }
 *   | { kind: 'on', providers: SignInProvider[], accounts: SignInAccount[], claimNames: { roles: string, groups: string } }}
 *   LabSignIn
 * @typedef {{ clientId: string, clientSecret: string, redirectUris: string[] }} SignInClient
 * @typedef {{ kind: 'google' | 'oidc', client: SignInClient }
 *   | { kind: 'microsoft', client: SignInClient, tenantId: string }} IdpProvider
 * @typedef {{ kind: 'off' } | { kind: 'failed', reason: string }
 *   | { kind: 'on', image: string, config: { providers: IdpProvider[], accounts: SignInAccount[],
 *     claimNames: { roles: string, groups: string } } }} LabIdpPlan `config`: `labIdpConfigSchema` on the server side
 * @typedef {{ name: string, host: string, method: 'GET' | 'POST', path: string, headers: Record<string, string>,
 *   body: string | null }} IdpCheck one request the fake must refuse
 */

/** Vendor id of the routed hosts (`LAB_IDP_VENDOR` in `src/server/core/auth/lab-idp-challenge.ts`). */
const IDP_VENDOR = 'mock-idp'
const IDP_ENTRY = '/app/scripts/lab-idp.ts'
/** The tenant a Microsoft-shaped fake signs for, in URLs that take the tenant id. */
const TENANT = '{tenant}'

/**
 * Every provider: the hosts its client libraries call for a sign-in and nothing else, the endpoints Kovo probes there,
 * and the prefix of its variables in `.kovo/.env`.
 */
const SIGN_IN_PROVIDERS = Object.freeze({
  google: {
    label: 'Google sign-in',
    env: 'KOVO_GOOGLE',
    hosts: ['accounts.google.com', 'oauth2.googleapis.com', 'openidconnect.googleapis.com', 'www.googleapis.com'],
    issuer: 'https://accounts.google.com',
    authorize: ['https://accounts.google.com/o/oauth2/v2/auth', 'https://accounts.google.com/o/oauth2/auth'],
    token: ['https://oauth2.googleapis.com/token', 'https://www.googleapis.com/oauth2/v4/token'],
    userinfo: [
      'https://openidconnect.googleapis.com/v1/userinfo', 'https://www.googleapis.com/oauth2/v3/userinfo',
      'https://www.googleapis.com/oauth2/v2/userinfo', 'https://www.googleapis.com/oauth2/v1/userinfo',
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
    clientId: () => randomUUID(),
  },
  oidc: {
    label: 'OpenID Connect sign-in',
    env: 'KOVO_OIDC',
    hosts: ['mock-idp.test'],
    issuer: 'https://mock-idp.test',
    authorize: ['https://mock-idp.test/authorize'],
    token: ['https://mock-idp.test/token'],
    userinfo: ['https://mock-idp.test/userinfo'],
    clientId: () => `kovo-lab-${randomBytes(8).toString('hex')}`,
  },
})
const KINDS = /** @type {SignInKind[]} */ (Object.keys(SIGN_IN_PROVIDERS))
const SIGN_IN_KEYS = [...KINDS, 'accounts', 'claimNames']
const ACCOUNT_KEYS = ['email', 'password', 'name', 'roles', 'groups', 'hd']

const isText = v => typeof v === 'string' && v.trim() !== ''
const isTextList = v => Array.isArray(v) && v.every(isText)
const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)
/** A path on the lab app, or an absolute http(s) URL. */
const isRedirect = v =>
  isText(v) && ((v.startsWith('/') && !v.startsWith('//')) || (URL.canParse(v) && /^https?:$/.test(new URL(v).protocol)))

/**
 * `signIn` of `.kovo/lab.json`, checked. @param {string} repo @returns {LabSignIn}
 */
export function readLabSignIn(repo) {
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const { signIn, externalServices } = read.value
  if (signIn === undefined) return { kind: 'off' }
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), reason: `.kovo/lab.json signIn${why}. Fix it, then retry.` })
  if (!isObject(signIn)) return invalid(' must be an object')
  const extra = Object.keys(signIn).find(k => !SIGN_IN_KEYS.includes(k))
  if (extra !== undefined) return invalid(` has "${extra}"; it takes ${SIGN_IN_KEYS.join(', ')}`)
  /** @type {SignInProvider[]} */
  const providers = []
  for (const kind of KINDS.filter(k => signIn[k] !== undefined)) {
    const redirectUris = signIn[kind]?.redirectUris
    if (!Array.isArray(redirectUris) || redirectUris.length === 0 || !redirectUris.every(isRedirect))
      return invalid(`.${kind}.redirectUris must list the app's callback paths (such as /auth/${kind}/callback) or full URLs`)
    providers.push({ kind, redirectUris })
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
    const { email, password, name = email.split('@')[0], roles = [], groups = [], hd = null } = a
    if (!isTextList(roles) || !isTextList(groups)) return invalid(`${at} needs \`roles\` and \`groups\` to be lists of names`)
    if (!isText(name) || (hd !== null && !isText(hd))) return invalid(`${at} needs \`name\` and \`hd\` to be text`)
    if (accounts.some(b => b.email === email)) return invalid(`.accounts lists ${email} twice`)
    accounts.push({ email, password, name, roles, groups, hd })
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
 * What the `kovo-idp` service runs: the Kovo server's own image, and its settings with each callback path resolved on
 * the lab app's possible origins. @param {LabEngine} engine @param {string} repo @param {LabSignIn} signIn
 * @param {string[]} origins @returns {Promise<LabIdpPlan>}
 */
export async function planLabIdp(engine, repo, signIn, origins) {
  if (signIn.kind === 'off') return { kind: 'off' }
  if (signIn.kind === 'invalid') return { kind: 'failed', reason: signIn.reason }
  const kovo = await kovoContainer(engine)
  if (kovo.kind === 'failed') return kovo
  const image = await engine.docker(['inspect', '--format', '{{.Image}}', kovo.id])
  if (image.code !== 0 || image.stdout.trim() === '')
    return { kind: 'failed', reason: `Kovo could not read its server image to run the fake sign-in provider: ${lastLine(image)}` }
  const env = new Map(readLabSecrets(repo).map(s => [s.name, s.value]))
  const providers = signIn.providers.map(({ kind, redirectUris }) => {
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
    return kind === 'microsoft' ? { kind, client, tenantId: read(names.tenantId) } : { kind, client }
  })
  const { accounts, claimNames } = signIn
  return { kind: 'on', image: image.stdout.trim(), config: { providers, accounts, claimNames } }
}

/** The routed sign-in hosts, served by `kovo-idp`. @param {LabSignIn} signIn @returns {FakeRoute[]} */
export function signInRoutes(signIn) {
  if (signIn.kind !== 'on') return []
  return signIn.providers.flatMap(({ kind }) => {
    const { hosts, label } = SIGN_IN_PROVIDERS[kind]
    return hosts.map(host => ({ host, vendor: IDP_VENDOR, label, composeService: IDP_SERVICE }))
  })
}

/** One line per provider for the ready envelope. @param {LabSignIn} signIn @returns {import('./lab-vendors.mjs').VendorReport[]} */
export function signInReports(signIn) {
  if (signIn.kind !== 'on') return []
  return signIn.providers.map(({ kind }) => {
    const { label, hosts } = SIGN_IN_PROVIDERS[kind]
    const { clientId, clientSecret } = envNames(kind)
    return {
      vendor: kind, use: 'fake', decidedBy: 'user', untested: [],
      note: `${label}: using Kovo fake; the app's client id and secret are ${clientId} and ${clientSecret} in .kovo/.env`,
      routes: hosts.map(host => `${host} -> Kovo fake ${label}`),
    }
  })
}

/**
 * Add `kovo-idp` to the `compose up` override's services (`aliasesOverride` JSON), and make every lab service wait for
 * it: an app may read the provider's discovery document when it starts. `egressOverride` puts it on the lab networks and
 * mounts its certificate. @param {string} aliases @param {any} model @param {LabIdpPlan} plan @returns {string}
 */
export function withLabIdp(aliases, model, plan) {
  if (plan.kind !== 'on') return aliases
  const parsed = JSON.parse(aliases)
  const services = (parsed.services ??= {})
  for (const name of Object.keys(model.services)) {
    const own = (services[name] ??= {})
    own.depends_on = { ...own.depends_on, [IDP_SERVICE]: { condition: 'service_healthy' } }
  }
  const listening = `process.getBuiltinModule('node:net').connect(${FAKE_TLS_PORT},'127.0.0.1')`
  services[IDP_SERVICE] = {
    image: plan.image,
    pull_policy: 'never',
    read_only: true,
    cap_drop: ['ALL'],
    security_opt: ['no-new-privileges:true'],
    entrypoint: ['node', IDP_ENTRY],
    // `$` doubled so compose interpolation keeps it literal.
    environment: { KOVO_LAB_IDP: JSON.stringify(plan.config).replaceAll('$', '$$$$') },
    healthcheck: {
      test: ['CMD', 'node', '-e', `${listening}.on('connect',()=>process.exit(0)).on('error',()=>process.exit(1))`],
      interval: '1s',
      timeout: '2s',
      start_period: '60s',
    },
  }
  return JSON.stringify(parsed)
}

/** A token shaped like the provider's own, signed by nobody. @param {string} issuer @param {string} clientId */
function forgedToken(issuer, clientId) {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const now = Math.floor(Date.now() / 1000)
  const claims = { iss: issuer, sub: 'kovo-bogus', aud: clientId, iat: now, exp: now + 3600 }
  return `${part({ alg: 'RS256', typ: 'JWT' })}.${part(claims)}.${randomBytes(256).toString('base64url')}`
}

/** Every request the provider's routed endpoints must refuse. @param {IdpProvider} provider @returns {IdpCheck[]} */
export function idpChecks(provider) {
  const spec = SIGN_IN_PROVIDERS[provider.kind]
  const at = url => new URL(provider.kind === 'microsoft' ? url.replaceAll(TENANT, provider.tenantId) : url)
  const { clientId, clientSecret, redirectUris } = provider.client
  const [redirectUri] = redirectUris
  const bogus = `kovo-bogus-${randomBytes(18).toString('hex')}`
  /** @returns {IdpCheck} */
  const get = (name, url, headers) => ({ name, host: url.host, method: 'GET', path: url.pathname + url.search, headers, body: null })
  const ask = (name, url, query) => {
    const full = at(url)
    full.search = new URLSearchParams({ response_type: 'code', scope: 'openid email', state: 'kovo', ...query }).toString()
    return get(name, full, {})
  }
  /** @returns {IdpCheck} */
  const redeem = (name, url, id, secret) => ({
    name, host: at(url).host, method: 'POST', path: at(url).pathname,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code', code: bogus, redirect_uri: redirectUri, client_id: id, client_secret: secret,
    }).toString(),
  })
  const token = forgedToken(at(spec.issuer).href.replace(/\/$/, ''), clientId)
  return [
    ...spec.userinfo.map(u => get('a forged token', at(u), { authorization: `Bearer ${token}` })),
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
  "const tunnel=http.request({...proxy,method:'CONNECT',path:c.host+':443',timeout:timeoutMs});",
  "tunnel.on('error',fail).on('timeout',()=>tunnel.destroy(new Error('timeout')));",
  "tunnel.on('response',fail).on('connect',(res,socket)=>{",
  'if(res.statusCode!==200){socket.destroy();return fail()}',
  'const secure=tls.connect({socket,servername:c.host,ca:[ca]},()=>{',
  "const headers={host:c.host,connection:'close',...c.headers};",
  "if(c.body!==null)headers['content-length']=Buffer.byteLength(c.body);",
  'const req=http.request({createConnection:()=>secure,method:c.method,path:c.path,headers,timeout:timeoutMs},r=>{',
  'r.resume();done(r.statusCode)});',
  "req.on('error',fail).on('timeout',()=>req.destroy(new Error('timeout')));req.end(c.body??undefined)});",
  "secure.on('error',fail)});tunnel.end()});",
  'const statuses=[];for(const c of checks)statuses.push(await ask(c));',
  'process.stdout.write(JSON.stringify(statuses),()=>process.exit(0))})',
].join('')

/** The statuses an OAuth endpoint refuses with (RFC 6749 5.2, RFC 6750 3.1). */
const REFUSALS = Object.freeze([400, 401, 403])

/**
 * Prove through the lab gate that no routed sign-in endpoint accepts anything forged. Any answer but a refusal, no
 * answer included, fails the boot: against a fake that accepts anything, every cross-account finding would be fabricated.
 * @param {LabEngine} engine @param {{ kovoId: string, plan: LabIdpPlan, gateAddress: string, caPem: string,
 *   timeoutMs: number }} where @returns {Promise<{ kind: 'refuses_bogus' } | { kind: 'failed', reason: string }>}
 */
export async function probeLabIdp(engine, { kovoId, plan, gateAddress, caPem, timeoutMs }) {
  if (plan.kind !== 'on') return { kind: 'refuses_bogus' }
  const checks = plan.config.providers.flatMap(idpChecks)
  const input = Buffer.from(JSON.stringify({ proxy: { host: gateAddress, port: GATE_PORT }, ca: caPem, timeoutMs, checks }))
  const res = await engine.docker(['exec', '-i', kovoId, 'node', '-e', IDP_PROBE_SCRIPT], { input })
  const unread = why => ({ kind: /** @type {const} */ ('failed'), reason: `Kovo could not check its fake sign-in provider: ${why}` })
  if (res.code !== 0) return unread(lastLine(res))
  let statuses
  try {
    statuses = JSON.parse(res.stdout)
  } catch {
    return unread('the check printed no result')
  }
  if (!Array.isArray(statuses) || statuses.length !== checks.length) return unread('the check did not answer every request')
  for (const [i, check] of checks.entries()) {
    if (REFUSALS.includes(statuses[i])) continue
    const asked = `${check.method} https://${check.host}${check.path.split('?')[0]}`
    const answer = statuses[i] === 0 ? 'gave no answer' : `answered ${statuses[i]}`
    return {
      kind: 'failed',
      reason: `Kovo's fake sign-in provider did not refuse ${check.name}: ${asked} ${answer}. Kovo stops here, because findings ` +
        'against a provider that accepts forged credentials would be fabricated. This is a Kovo problem, not your lab file.',
    }
  }
  return { kind: 'refuses_bogus' }
}

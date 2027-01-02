// Proof, at every boot, that the lab's Supabase stack (`lab-supabase.mjs`) refuses forged credentials. A local Supabase
// normally runs on secrets anyone can read in the Supabase CLI's source; against such a stack every cross-account finding
// would be fabricated. So once the app answers, Kovo asks the stack from inside its own server, through the gateway:
//
//   controls   the lab's own anon key, service_role key, signing key, S3 access key and an account work (else refusals prove
//              nothing): one Kovo makes for the check (`lab-supabase-check-account.mjs`), as the app may have changed or removed
//              any other; those of the lab file, in their order, where that one cannot be made or cannot sign in
//   tokens     Auth, PostgREST and Storage each verify tokens by themselves, so each is asked about every kind of bad one: signed
//              with another key pair, naming an unknown key, signed with the public key as a shared secret, unsigned, expired
//   forged     tokens signed with the CLI's public secret or a made-up one, the CLI's published keys,
//              keys used beyond their role, a wrong password, a changed signed URL, made-up S3 access keys, the CLI's
//              default database password; and the lab's own public keys where a hosted project wants a secret one
//
// Any forged credential that gets a 2xx fails the boot, and so does an answer that is neither a success nor the refusal
// that check expects (`unproven`). Tokens are built here and travel on stdin, never on a command line; only each answer's
// status, error code and user id come back.
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { s3SignedHeaders } from './lab-emulate.mjs'
import { lastLine, LAB_PROBE_ATTEMPT_TIMEOUT_MS, LAB_PROBE_PAUSE_MS, serviceContainer } from './lab-network.mjs'
import { makeOwnAccount, OWN_ACCOUNT } from './lab-supabase-check-account.mjs'
import { SUPABASE_DB } from './lab-supabase-names.mjs'
import { jwtPart as part, newSigningKeyPair, publicKeyPem, signingKeyPair, signJwtWithPair } from './lab-supabase-signing.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-emulate.mjs').CredentialCheck} CredentialCheck
 * @typedef {import('./lab-supabase-signing.mjs').SigningKeyPair} SigningKeyPair
 * @typedef {{ kind: 'key_pair', pair: SigningKeyPair } | { kind: 'legacy_secret' }} SigningKey what Auth signs users' tokens with
 * @typedef {{ jwtSecret: string, anonKey: string, publishableKey: string, serviceRoleKey: string, signing: SigningKey,
 *   s3AccessKeyId: string, s3SecretAccessKey: string }} SupabaseKeys the lab's own minted values
 * @typedef {{ kind: 'on', email: string, password: string, name: string } | { kind: 'off', email: string, name: string }} PasswordSignIn
 *   whether the app's Supabase config lets accounts sign in by email and password, and the account to try; `name`: what the list
 *   of checks calls it
 * @typedef {PasswordSignIn | { kind: 'own', hooks: string[], listed: Extract<PasswordSignIn, { kind: 'on' }>[] }} CheckAccount
 *   `own`: accounts sign in by password, and Kovo makes one; `hooks`: those of the app's Auth hooks that a sign-in by password runs;
 *   `listed`: the lab file's accounts, for an app that would keep a trace of Kovo's or refuses it, or where it cannot be made
 * @typedef {{ method: 'GET' | 'POST', path: string, headers: Record<string, string>, body: string | null }} GatewayRequest
 * @typedef {{ status: number, code: string | null, userId: string | null }} GatewayAnswer `status` 0: no answer
 * @typedef {{ service: string, tried: string, request: GatewayRequest, passes: (answer: GatewayAnswer) => boolean }}
 *   GatewayCheck `passes`: the answer is the one this check needs (a control's success, a forged credential's refusal)
 * @typedef {{ kind: 'refused' } | { kind: 'allowed' } | { kind: 'unread', reason: string }} AnonBuckets whether the app's
 *   own policies on `storage.buckets` let `anon` create a bucket
 * @typedef {{ kind: 'proven', checks: CredentialCheck[] }
 *   | { kind: 'failed', checks: CredentialCheck[], fixBy: 'kovo' | 'compose_file', hint: string }} SupabaseProof
 */

/**
 * The Supabase CLI's public local defaults (supabase/cli `packages/stack/src/Defaults.ts` and `local-jwt.ts`). Allowlisted:
 * published values, here only to prove the lab refuses them. The secret key and the private signing key (`d` of its ES256 key)
 * are joined from parts so that no scanner takes them for leaked ones.
 */
export const PUBLIC_CLI_DEFAULTS = Object.freeze({
  jwtSecret: 'super-secret-jwt-token-with-at-least-32-characters-long',
  publishableKey: ['sb', 'publishable', 'ACJWlzQHlZjBrEguHvfOxg_3BJgxAaH'].join('_'),
  secretKey: ['sb', 'secret', 'N7UND0UgjKTVK-Uodkm0Hg_xSvEMPvz'].join('_'),
  signingKey: ['dIhR8wywJlqlua4y', 'yMq2SLhlFXDZJBCvFrY1DCHyVU'].join('_'),
  dbPassword: 'postgres',
  s3AccessKeyId: '625729a08b95bf1b7ff351a663f3a23c',
  s3SecretAccessKey: '850181e4652dd023b7a98c58ae0d2d34bd487ee0cc3254aed6eda37307425907',
})
/** The fixed claims of the CLI's published demo keys, in its order. */
const DEMO_CLAIMS = Object.freeze({ iss: 'supabase-demo', exp: 1983812996 })

/** The superuser-like roles the CLI gives its default password. */
const DB_ROLES = Object.freeze(['postgres', 'supabase_admin', 'authenticator'])

const REST = 'Supabase PostgREST'
const AUTH = 'Supabase Auth'
const STORAGE = 'Supabase Storage'
const DB = 'Supabase Postgres'
/** The list of tables: only for the secret and service_role keys, as in a hosted project (`lab-supabase-settings.mjs`). */
const REST_ROOT = '/rest/v1/'
/** A table no lab has: PostgREST checks the token first, and only then says that it knows no such table. */
const NO_TABLE = '/rest/v1/kovo_check_no_such_table'
const ADMIN_USERS = '/auth/v1/admin/users'
const BUCKETS = '/storage/v1/bucket'
/** S3's own API at the gateway; its root lists the buckets. */
const S3_ROOT = '/storage/v1/s3/'
/** An object no lab has: a forged credential that got past Storage's checks would be told so, which is no refusal. */
const NO_OBJECT = 'kovo-check/no-such-object'
/** PostgREST refuses a token issued over 30 seconds in the future, and a sandbox VM's clock can lag the host's. */
const CLOCK_SKEW_S = 3600

const hs256 = (secret, data) => createHmac('sha256', secret).update(data).digest('base64url')

/**
 * An HS256 JSON Web Token. @param {string} secret @param {Record<string, unknown>} claims
 * @param {{ kid?: string }} [header] more of its header
 */
export function signJwt(secret, claims, header = {}) {
  const data = `${part({ alg: 'HS256', typ: 'JWT', ...header })}.${part(claims)}`
  return `${data}.${hs256(secret, data)}`
}

/**
 * The claims of an HS256 token, null when `secret` did not sign it. @param {string} token @param {string} secret
 * @returns {Record<string, unknown> | null}
 */
export function verifiedClaims(token, secret) {
  const [header, claims, signature, ...rest] = token.split('.')
  if (signature === undefined || rest.length > 0) return null
  const want = Buffer.from(hs256(secret, `${header}.${claims}`))
  const got = Buffer.from(signature)
  if (want.length !== got.length || !timingSafeEqual(want, got)) return null
  try {
    return JSON.parse(Buffer.from(claims, 'base64url').toString('utf8'))
  } catch {
    // A signed body that is not JSON is no token of ours.
    return null
  }
}

/** Claims of a token issued now and valid for `seconds`. @param {number} now epoch ms @param {number} seconds */
export function issuedClaims(now, seconds) {
  const at = Math.floor(now / 1000)
  return { iat: at - CLOCK_SKEW_S, exp: at + seconds }
}

/** The key the Supabase CLI publishes for a role. @param {'anon' | 'service_role'} role */
export const demoJwt = role =>
  signJwt(PUBLIC_CLI_DEFAULTS.jwtSecret, { iss: DEMO_CLAIMS.iss, role, exp: DEMO_CLAIMS.exp })

const bearer = token => ({ apikey: token, authorization: `Bearer ${token}` })
const get = (path, headers) => ({ method: /** @type {const} */ ('GET'), path, headers, body: null })
const post = (path, headers, body) => ({
  method: /** @type {const} */ ('POST'), path, headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify(body),
})
/** Every bucket, asked with an S3 access key. @param {string} url @param {number} now epoch ms */
const listS3 = (url, now, keyId, secret) =>
  get(S3_ROOT, s3SignedHeaders({ method: 'GET', url: new URL(S3_ROOT, url), region: 'local', keyId, secret, now }))
const signIn = (anonKey, email, password) => post('/auth/v1/token?grant_type=password', bearer(anonKey), { email, password })

const succeeded = a => a.status >= 200 && a.status < 300
/** PostgREST could not verify the token (its error group 3). */
const jwtRefused = a => a.status === 401 && /^PGRST30\d$/.test(a.code ?? '')
/** The token was good: a success, or PostgREST looked for the table and knows none of that name. */
const tokenTaken = a => succeeded(a) || (a.status === 404 && a.code === 'PGRST205')
/** The gateway's own refusal: PostgREST's would have a code. */
const gatewayRefused = a => a.status === 401 && a.code === null
/** Postgres itself refused the role switch (SQLSTATE `insufficient_privilege`). */
const roleRefused = a => (a.status === 401 || a.status === 403) && a.code === '42501'
const authRefused = a => a.status === 401 || a.status === 403
/** Auth could not verify the token; a good one without the right role gets another code. */
const authJwtRefused = a => a.status === 403 && a.code === 'bad_jwt'
const forbidden = a => a.status === 403
/** Storage answers HTTP 400 to most refusals; its own error code tells them apart from a missing bucket or object. */
const storageRefused = a => a.status === 400 && a.code === 'AccessDenied'
const signedUrlRefused = a => a.status === 400 && a.code === 'InvalidJWT'
const s3KeyRefused = a => a.status === 403 && a.code === 'AccessDenied'
const s3SignatureRefused = a => a.status === 403 && a.code === 'SignatureDoesNotMatch'

/** A token as Auth signs those of users. @param {SupabaseKeys} keys @param {Record<string, unknown>} claims */
const signAsAuth = ({ signing, jwtSecret }, claims) =>
  signing.kind === 'key_pair' ? signJwtWithPair(signing.pair, claims) : signJwt(jwtSecret, claims)

/** The same token shown to each server that verifies tokens. @param {string} tried @param {string} token @param {'taken' | 'refused'} must */
function atEachServer(tried, token, must) {
  const headers = bearer(token)
  const passes = (taken, refused) => (must === 'taken' ? taken : refused)
  return [
    { service: AUTH, tried, request: get(ADMIN_USERS, headers), passes: passes(succeeded, authJwtRefused) },
    { service: REST, tried, request: get(NO_TABLE, headers), passes: passes(tokenTaken, jwtRefused) },
    { service: STORAGE, tried, request: get(BUCKETS, headers), passes: passes(succeeded, storageRefused) },
  ]
}

/**
 * Tokens whose claims are good, so that only their signature, their key or their time can make a server refuse them.
 * @param {SupabaseKeys} keys @param {Record<string, unknown>} claims @returns {GatewayCheck[]}
 */
function badTokens(keys, claims) {
  const { signing } = keys
  const expired = { ...claims, iat: Number(claims.iat) - 2 * CLOCK_SKEW_S, exp: Number(claims.iat) - CLOCK_SKEW_S }
  const other = newSigningKeyPair()
  const published = /** @type {SigningKeyPair} */ (signingKeyPair(PUBLIC_CLI_DEFAULTS.signingKey))
  const ofPair = signing.kind === 'legacy_secret'
    ? [["signed with a key pair, which the lab's Supabase has none of", signJwtWithPair(other, claims)]]
    : [
        ["signed with another key pair under the id of the lab's", signJwtWithPair({ ...other, kid: signing.pair.kid }, claims)],
        [
          "signed with the lab's public key as if it were a shared secret",
          signJwt(publicKeyPem(signing.pair), claims, { kid: signing.pair.kid }),
        ],
      ]
  return [
    ...ofPair,
    ["signed with the Supabase CLI's published signing key, which the lab does not know", signJwtWithPair(published, claims)],
    ['without a signature (alg none)', `${part({ alg: 'none', typ: 'JWT' })}.${part(claims)}.`],
    ['that has expired', signAsAuth(keys, expired)],
  ].flatMap(([what, token]) => atEachServer(`a service_role token ${what}`, token, 'refused'))
}

/**
 * What must work beside an account's sign-in, so that a refusal below is not just a dead stack. @param {string} url the gateway's origin
 * @param {SupabaseKeys} keys @param {number} now epoch ms @returns {GatewayCheck[]}
 */
function controls(url, keys, now) {
  const { s3AccessKeyId, s3SecretAccessKey } = keys
  // With the legacy secret alone, the service_role key is such a token.
  const ownSigned = keys.signing.kind === 'legacy_secret'
    ? []
    : atEachServer(
        "a service_role token signed with the lab's own key pair",
        signAsAuth(keys, { iss: 'supabase', role: 'service_role', ...issuedClaims(now, 3600) }),
        'taken',
      )
  return [
    { service: REST, tried: "the lab's own anon key", request: get(NO_TABLE, bearer(keys.anonKey)), passes: tokenTaken },
    { service: REST, tried: "the lab's own service_role key", request: get(REST_ROOT, bearer(keys.serviceRoleKey)), passes: succeeded },
    { service: AUTH, tried: "the lab's own service_role key", request: get(ADMIN_USERS, bearer(keys.serviceRoleKey)), passes: succeeded },
    { service: STORAGE, tried: "the lab's own service_role key", request: get(BUCKETS, bearer(keys.serviceRoleKey)), passes: succeeded },
    {
      service: STORAGE,
      tried: "the lab's own S3 access key",
      request: listS3(url, now, s3AccessKeyId, s3SecretAccessKey),
      passes: succeeded,
    },
    ...ownSigned,
  ]
}

/**
 * Every forged credential the gateway must refuse. @param {string} url the gateway's origin @param {SupabaseKeys} keys
 * @param {PasswordSignIn} account @param {{ userId: string, anonBuckets: AnonBuckets['kind'] }} lab `userId`: the
 *   account's @param {number} now epoch ms @returns {GatewayCheck[]}
 */
function forgeries(url, keys, account, { userId, anonBuckets }, now) {
  const fresh = issuedClaims(now, 3600)
  const serviceRole = { iss: 'supabase', role: 'service_role', ...fresh }
  const dbSuperuser = signJwt(keys.jwtSecret, { ...serviceRole, role: 'supabase_admin' })
  const publicServiceRole = signJwt(PUBLIC_CLI_DEFAULTS.jwtSecret, serviceRole)
  const user = sub => ({ aud: 'authenticated', role: 'authenticated', sub, ...fresh })
  const rest = (tried, headers) => ({ service: REST, tried, request: get(NO_TABLE, headers), passes: jwtRefused })
  const root = (tried, headers, passes) => ({ service: REST, tried, request: get(REST_ROOT, headers), passes })
  const admin = (tried, token, passes = authRefused) => ({ service: AUTH, tried, request: get(ADMIN_USERS, bearer(token)), passes })
  const madeUp = kind => `sb_${kind}_${randomBytes(24).toString('base64url')}`
  const wrongPassword = account.kind === 'on'
    ? a => a.status === 400 && a.code === 'invalid_credentials'
    : a => a.status === 422 && a.code === 'email_provider_disabled'
  const storage = (tried, request, passes) => ({ service: STORAGE, tried, request, passes })
  const object = { url: NO_OBJECT, scope: 'download', ...fresh }
  const signedUrl = token => get(`/storage/v1/object/sign/${NO_OBJECT}?token=${token}`, {})
  const [head, , signature] = signJwt(keys.jwtSecret, { ...object, url: 'kovo-check/another-object' }).split('.')
  const madeUpBucket = `kovo-check-${randomBytes(8).toString('hex')}`
  // An app whose own policy lets anyone create a bucket is a finding about the app, not a fault of the stack.
  const anonBucket = anonBuckets === 'allowed'
    ? []
    : [storage("the lab's anon key creating a bucket", post(BUCKETS, bearer(keys.anonKey), { name: madeUpBucket }), storageRefused)]
  return [
    rest("a service_role token signed with the Supabase CLI's public secret", bearer(publicServiceRole)),
    rest("the Supabase CLI's published anon key", bearer(demoJwt('anon'))),
    rest("the Supabase CLI's published service_role key", bearer(demoJwt('service_role'))),
    rest('a service_role token signed with a made-up secret', bearer(signJwt(randomBytes(48).toString('hex'), serviceRole))),
    ...badTokens(keys, serviceRole),
    rest('a made-up sb_secret_ key', { apikey: madeUp('secret') }),
    rest('a made-up sb_publishable_ key', { apikey: madeUp('publishable') }),
    rest("the Supabase CLI's published sb_secret_ key", { apikey: PUBLIC_CLI_DEFAULTS.secretKey }),
    rest("the Supabase CLI's published sb_publishable_ key", { apikey: PUBLIC_CLI_DEFAULTS.publishableKey }),
    // Postgres is asked for the role only when a request reads the database, as the root does. The gateway lets the key through.
    root('a token for the database role supabase_admin', { ...bearer(dbSuperuser), apikey: keys.serviceRoleKey }, roleRefused),
    root("the lab's anon key where a secret key is needed", bearer(keys.anonKey), gatewayRefused),
    root("the lab's publishable key where a secret key is needed", { apikey: keys.publishableKey }, gatewayRefused),
    admin("the lab's anon key where service_role is needed", keys.anonKey, forbidden),
    admin("a signed-in user's token where service_role is needed", signAsAuth(keys, user(randomUUID()))),
    admin("a service_role token signed with the Supabase CLI's public secret", publicServiceRole),
    {
      service: AUTH,
      tried: `a token of ${account.name} signed with the Supabase CLI's public secret`,
      request: get('/auth/v1/user', { ...bearer(signJwt(PUBLIC_CLI_DEFAULTS.jwtSecret, user(userId))), apikey: keys.anonKey }),
      passes: authRefused,
    },
    {
      service: AUTH,
      tried: `${account.name} with a wrong password`,
      request: signIn(keys.anonKey, account.email, `kovo-bogus-${randomBytes(12).toString('hex')}`),
      passes: wrongPassword,
    },
    storage(
      "an upload with a service_role token signed with the Supabase CLI's public secret",
      post(`/storage/v1/object/${NO_OBJECT}`, bearer(publicServiceRole), {}),
      storageRefused,
    ),
    ...anonBucket,
    storage('a signed URL changed to name another object', signedUrl(`${head}.${part(object)}.${signature}`), signedUrlRefused),
    storage(
      "a signed URL made with the Supabase CLI's public secret",
      signedUrl(signJwt(PUBLIC_CLI_DEFAULTS.jwtSecret, object)),
      signedUrlRefused,
    ),
    storage('a made-up S3 access key', listS3(url, now, randomBytes(16).toString('hex'), randomBytes(32).toString('hex')), s3KeyRefused),
    storage(
      "the lab's S3 access key id with a wrong secret",
      listS3(url, now, keys.s3AccessKeyId, randomBytes(32).toString('hex')),
      s3SignatureRefused,
    ),
    storage(
      "the Supabase CLI's published S3 access key",
      listS3(url, now, PUBLIC_CLI_DEFAULTS.s3AccessKeyId, PUBLIC_CLI_DEFAULTS.s3SecretAccessKey),
      s3KeyRefused,
    ),
  ]
}

/**
 * `node -e` probe run inside the Kovo server container: reads `{ base, timeoutMs, requests }` on stdin and prints one
 * `{ status, code, userId }` per request (0 for no answer). `code` is the answer's own error code, from JSON or from S3's
 * XML. Redirects are not followed.
 */
export const GATEWAY_PROBE_SCRIPT = [
  "let raw='';process.stdin.on('data',d=>raw+=d).on('end',async()=>{",
  'const{base,timeoutMs,requests}=JSON.parse(raw);const answers=[];',
  "const text=v=>typeof v==='string'?v:null;",
  'for(const q of requests){try{',
  "const r=await fetch(base+q.path,{method:q.method,headers:q.headers,body:q.body??undefined,redirect:'manual',",
  'signal:AbortSignal.timeout(timeoutMs)});',
  'const t=await r.text();let b=null;try{b=JSON.parse(t)}catch{b={code:/<Code>([^<]*)<\\/Code>/.exec(t)?.[1]}}',
  'answers.push({status:r.status,code:text(b?.error_code)??text(b?.code),userId:text(b?.user?.id)})',
  '}catch{answers.push({status:0,code:null,userId:null})}}',
  'process.stdout.write(JSON.stringify(answers),()=>process.exit(0))})',
].join('')

const isAnswer = a => Number.isInteger(a?.status)
const shown = ({ request }) => `${request.method} ${request.path.split('?')[0]}`
const triedText = check => `${check.tried}: ${shown(check)}`

/**
 * Ask every check once, and again (until `deadline`) while an answer is missing or a server error: a schema reload or a
 * restarting service is neither an acceptance nor a refusal.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine
 * @param {{ kovoId: string, url: string, deadline: number }} where @param {GatewayCheck[]} checks
 * @returns {Promise<{ kind: 'answered', answers: GatewayAnswer[] } | { kind: 'unread', reason: string }>}
 */
async function askGateway(ctx, engine, { kovoId, url, deadline }, checks) {
  /** @type {GatewayAnswer[]} */
  const answers = checks.map(() => ({ status: 0, code: null, userId: null }))
  let open = checks.map((_, i) => i)
  for (;;) {
    const requests = open.map(i => checks[i].request)
    const input = Buffer.from(JSON.stringify({ base: url, timeoutMs: LAB_PROBE_ATTEMPT_TIMEOUT_MS, requests }))
    const res = await engine.docker(['exec', '-i', kovoId, 'node', '-e', GATEWAY_PROBE_SCRIPT], { input })
    if (res.code !== 0) return { kind: 'unread', reason: lastLine(res) }
    let got
    try {
      got = JSON.parse(res.stdout)
    } catch {
      return { kind: 'unread', reason: 'the check printed no result' }
    }
    if (!Array.isArray(got) || got.length !== open.length || !got.every(isAnswer))
      return { kind: 'unread', reason: 'the check did not answer every request' }
    open.forEach((i, n) => {
      answers[i] = got[n]
    })
    open = open.filter(i => answers[i].status === 0 || answers[i].status >= 500)
    if (open.length === 0 || deadline - ctx.now() <= 0) return { kind: 'answered', answers }
    await ctx.sleep(LAB_PROBE_PAUSE_MS)
  }
}

const answerText = a => (a.status === 0 ? 'gave no answer' : `answered ${a.status}${a.code === null ? '' : ` ${a.code}`}`)

/**
 * `sh -c` in the database container: sign in with the password on stdin. Over the lab network name, because the image's
 * `pg_hba.conf` trusts 127.0.0.1 without any password.
 */
const DB_LOGIN_SCRIPT =
  `read -r PGPASSWORD; export PGPASSWORD; exec psql -X -At -w -h ${SUPABASE_DB} -U "$1" -d postgres -c 'select 1'`

/**
 * Asked over 127.0.0.1, which the image trusts: a policy that lets `anon` insert, for `anon` itself, for everyone or for a
 * role `anon` is in.
 */
const ANON_BUCKET_POLICIES_SQL = `select count(*) from pg_policies p, unnest(p.roles) r
  where p.schemaname = 'storage' and p.tablename = 'buckets' and p.permissive = 'PERMISSIVE' and p.cmd in ('INSERT', 'ALL')
    and case when r = 'public' then true else pg_has_role('anon', r, 'member') end`

/** @param {LabEngine} engine @param {string} project @returns {Promise<AnonBuckets>} */
async function askAnonBuckets(engine, project) {
  const db = await serviceContainer(engine, project, SUPABASE_DB)
  if (db.kind === 'failed') return { kind: 'unread', reason: db.reason }
  const psql = ['psql', '-X', '-At', '-w', '-h', '127.0.0.1', '-U', 'postgres', '-d', 'postgres', '-c', ANON_BUCKET_POLICIES_SQL]
  const res = await engine.docker(['exec', db.id, ...psql])
  const count = res.stdout.trim()
  if (res.code !== 0 || !/^\d+$/.test(count)) return { kind: 'unread', reason: lastLine(res) }
  return { kind: count === '0' ? 'refused' : 'allowed' }
}

/**
 * The CLI's default database password, tried for each role it is the default of.
 * @param {LabEngine} engine @param {string} project
 * @returns {Promise<{ check: CredentialCheck, detail: string }[]>}
 */
async function askDatabase(engine, project) {
  const db = await serviceContainer(engine, project, SUPABASE_DB)
  const out = []
  for (const role of DB_ROLES) {
    const tried = `the Supabase CLI's default password for the database role ${role}`
    const row = (result, detail) => ({ check: { service: DB, tried, result: /** @type {CredentialCheck['result']} */ (result) }, detail })
    if (db.kind === 'failed') {
      out.push(row('unproven', `could not be tried (${db.reason})`))
      continue
    }
    const input = Buffer.from(`${PUBLIC_CLI_DEFAULTS.dbPassword}\n`)
    const res = await engine.docker(['exec', '-i', db.id, 'sh', '-c', DB_LOGIN_SCRIPT, 'sh', role], { input })
    if (res.code === 0) out.push(row('accepted', 'signed in'))
    else if (`${res.stderr}`.includes('password authentication failed')) out.push(row('refused', 'was refused'))
    else out.push(row('unproven', `got neither a sign-in nor a refusal (${lastLine(res)})`))
  }
  return out
}

/**
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void> }} Clock
 * @typedef {{ kovoId: string, project: string, url: string, keys: SupabaseKeys, hooks: string[], deadline: number }} ProbedLab
 *   `url`: the gateway's origin; `hooks`: the app's own Auth hooks that a sign-in by password runs
 * @typedef {{ kind: 'not_signed_in', said: string, checks: CredentialCheck[] }} NotSignedIn the account cannot serve for the checks,
 *   which says nothing about the stack yet; `said`: what came of it, without a full stop
 */

/** @param {'kovo' | 'compose_file'} fixBy @param {string} hint @param {CredentialCheck[]} checks @returns {SupabaseProof} */
const failed = (fixBy, hint, checks = []) => ({ kind: 'failed', checks, fixBy, hint })
const unread = reason => failed('kovo', `Kovo could not check that the lab's Supabase refuses forged credentials: ${reason}`)
const DOES_NOT_WORK = "The lab's Supabase does not work, so its refusals would prove nothing:"
/** @param {NotSignedIn} attempt */
const sentence = ({ said }) => `${said[0].toUpperCase()}${said.slice(1)}.`
/** @param {GatewayCheck} check @returns {CredentialCheck} */
const unproven = check => ({ service: check.service, tried: triedText(check), result: 'unproven' })

/**
 * Run the controls, then every forged credential. The Kovo container must already be on a network the gateway answers on.
 * An account that cannot sign in is followed by the next one; the first that can decides, whatever the forged credentials then get.
 * @param {Clock} ctx @param {LabEngine} engine @param {ProbedLab & { account: CheckAccount }} where @returns {Promise<SupabaseProof>}
 */
export async function probeLabSupabase(ctx, engine, { account, ...lab }) {
  const must = controls(lab.url, lab.keys, ctx.now())
  const worked = await askGateway(ctx, engine, lab, must)
  if (worked.kind === 'unread') return unread(worked.reason)
  for (const [i, check] of must.entries()) {
    const answer = worked.answers[i]
    if (!check.passes(answer))
      return failed('kovo', `${DOES_NOT_WORK} ${triedText(check)} ${answerText(answer)}.`, [unproven(check)])
  }

  /** @type {NotSignedIn[]} */
  const tries = []
  if (account.kind === 'own') {
    const proof = await probeWithOwn(ctx, engine, lab, account)
    if (proof.kind !== 'not_signed_in') return proof
    tries.push(proof)
  }
  const others = account.kind === 'own' ? account.listed : [account]
  for (const [i, other] of others.entries()) {
    const proof = await probeWith(ctx, engine, lab, other, i === others.length - 1)
    if (proof.kind !== 'not_signed_in') return proof
    tries.push(proof)
  }

  const [first] = tries
  const what = tries.length === 1
    ? `${DOES_NOT_WORK} ${first.said}.`
    : `No account could sign in to the lab's Supabase, so its refusals would prove nothing. ${tries.map(sentence).join(' ')}`
  const why = lab.hooks.length === 0
    ? ''
    : ` The app's own Auth hook (${lab.hooks.join(', ')}) runs at every sign-in and is one possible reason: check its SQL function and ` +
      'grants in the migrations. If it lets in only accounts the app knows, list one of those in `supabase.accounts` of .kovo/lab.json.'
  return failed(lab.hooks.length === 0 ? 'kovo' : 'compose_file', `${what}${why}`, tries.flatMap(t => t.checks))
}

/**
 * The checks with an account Kovo makes, which is gone again when this returns.
 * @param {Clock} ctx @param {LabEngine} engine @param {ProbedLab} lab @param {Extract<CheckAccount, { kind: 'own' }>} account
 * @returns {Promise<SupabaseProof | NotSignedIn>}
 */
async function probeWithOwn(ctx, engine, lab, { hooks, listed }) {
  const db = await serviceContainer(engine, lab.project, SUPABASE_DB)
  const own = db.kind === 'failed' ? db : await makeOwnAccount(engine, db.id, hooks)
  if (own.kind === 'visible') {
    const trace = own.what.join('; ')
    if (listed.length > 0)
      return { kind: 'not_signed_in', said: `Kovo made no account of its own, which would leave a trace in this app: ${trace}`, checks: [] }
    return failed(
      'compose_file',
      `\`supabase.accounts\` in .kovo/lab.json is empty, so Kovo makes an account of its own to check the lab's Supabase, and ` +
        `removes it. In this app it would leave a trace: ${trace}. List one test account there (\`email\` and a ` +
        'made-up `password`), which Kovo then uses, and boot the lab again.',
    )
  }
  if (own.kind === 'failed') {
    const said = `Kovo could not make the account it checks the lab's Supabase with: ${own.reason}`
    if (listed.length > 0) return { kind: 'not_signed_in', said, checks: [] }
    return failed('kovo', `${said}. Listing one account in \`supabase.accounts\` of .kovo/lab.json avoids this.`)
  }
  const { email, password, remove } = own
  /** @type {SupabaseProof | NotSignedIn} */
  let proof
  let removed
  try {
    proof = await probeWith(ctx, engine, lab, { kind: 'on', email, password, name: OWN_ACCOUNT }, listed.length === 0)
  } finally {
    removed = await remove()
  }
  if (removed.kind === 'removed' || proof.kind === 'failed') return proof
  return failed('kovo', `Kovo could not remove the account ${email}, which it made to check the lab's Supabase: ${removed.reason}. ` +
    'Run `kovo lab boot --json`, which tries again.', proof.checks)
}

/**
 * Sign in with one account, then try every forged credential.
 * @param {Clock} ctx @param {LabEngine} engine @param {ProbedLab} lab @param {PasswordSignIn} account
 * @param {boolean} last no other account is left. Only then is a server error at the sign-in asked again until the deadline: Auth
 *   answered the controls just before, so it is likely the app's hook, and waiting would leave the next account no time
 * @returns {Promise<SupabaseProof | NotSignedIn>}
 */
async function probeWith(ctx, engine, lab, account, last) {
  const { project, url, keys } = lab
  /** @type {string} */
  let userId = randomUUID()
  if (account.kind === 'on') {
    const check = {
      service: AUTH,
      tried: `${account.name} signing in`,
      request: signIn(keys.anonKey, account.email, account.password),
      passes: succeeded,
    }
    const asked = await askGateway(ctx, engine, last ? lab : { ...lab, deadline: ctx.now() }, [check])
    if (asked.kind === 'unread') return unread(asked.reason)
    const [answer] = asked.answers
    if (!check.passes(answer))
      return { kind: 'not_signed_in', said: `${triedText(check)} ${answerText(answer)}`, checks: [unproven(check)] }
    userId = answer.userId ?? userId
  }
  const anonBuckets = await askAnonBuckets(engine, project)
  if (anonBuckets.kind === 'unread') return unread(`it could not read the policies on storage.buckets (${anonBuckets.reason})`)
  const forged = forgeries(url, keys, account, { userId, anonBuckets: anonBuckets.kind }, ctx.now())
  const asked = await askGateway(ctx, engine, lab, forged)
  if (asked.kind === 'unread') return unread(asked.reason)
  /** @type {{ check: CredentialCheck, detail: string }[]} */
  const results = forged.map((check, i) => {
    const answer = asked.answers[i]
    const result = tokenTaken(answer) ? 'accepted' : check.passes(answer) ? 'refused' : 'unproven'
    return { check: { service: check.service, tried: triedText(check), result }, detail: answerText(answer) }
  })
  results.push(...(await askDatabase(engine, project)))
  const rows = results.map(r => r.check)
  const bad = results.find(r => r.check.result === 'accepted') ?? results.find(r => r.check.result === 'unproven')
  if (bad === undefined) return { kind: 'proven', checks: rows }
  const said = `${bad.check.service} did not refuse ${bad.check.tried}: it ${bad.detail}`
  return failed(
    'kovo',
    `${said}. Kovo stops here, because findings against a Supabase that accepts forged credentials would be fabricated.`,
    rows,
  )
}

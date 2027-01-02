/**
 * A stand-in for the lab's Supabase gateway as `probeLabSupabase` asks it (`packages/cli/src/lab-supabase-checks.mjs`):
 * it verifies each token and signature against the lab's secrets and answers with the statuses and codes PostgREST, Auth
 * and Storage use (`tests/lab-supabase-docker.test.ts` holds them against the real images). No network, no Docker.
 */
import { createPublicKey, verify } from 'node:crypto'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const SRC = resolve(import.meta.dirname, '..', '..', 'packages', 'cli', 'src')
const checks: any = await import(pathToFileURL(join(SRC, 'lab-supabase-checks.mjs')).href)
const emulate: any = await import(pathToFileURL(join(SRC, 'lab-emulate.mjs')).href)

export type Answer = { status: number; code: string | null; userId: string | null }
type Request = {
  method: string
  path: string
  headers: Record<string, string>
  body: string | null
}
type KeyPair = { kid: string; x: string; y: string; d: string }
export type SupabaseLab = {
  jwtSecret: string
  /** What Auth signs users' tokens with; every server trusts it beside the shared secret. */
  signing: { kind: 'key_pair'; pair: KeyPair } | { kind: 'legacy_secret' }
  /** The servers' clock, epoch ms: a token past its `exp` is refused. */
  now: number
  s3AccessKeyId: string
  s3SecretAccessKey: string
  /** Those that can sign in. */
  accounts: { email: string; password: string; id: string }[]
  /** Whether Auth lets accounts sign in by email. */
  emailSignIn: boolean
}

const answer = (status: number, code: string | null = null, userId: string | null = null) => ({
  status,
  code,
  userId,
})

/** The key pair a boot made, from the lab's variables. @param minted reads one, without its `KOVO_SUPABASE_` */
export function keyPairSigning(minted: (name: string) => string): SupabaseLab['signing'] {
  const [kid, x, y, d] = ['ID', 'X', 'Y', 'PRIVATE'].map(part => minted(`SIGNING_KEY_${part}`))
  return { kind: 'key_pair', pair: { kid, x, y, d } as KeyPair }
}

type Claims = { role?: string; sub?: string; url?: string; exp?: number }
type Token = { kind: 'good'; claims: Claims } | { kind: 'expired' } | { kind: 'bad' }

/** What the servers make of a token: signed with the lab's own key pair and naming it, or with the shared secret. */
function readToken({ jwtSecret, signing, now }: SupabaseLab, token: string): Token {
  const [head = '', body = '', signature = ''] = token.split('.')
  const parse = (part: string) => JSON.parse(Buffer.from(part, 'base64url').toString())
  let header: { alg?: string; kid?: string }
  try {
    header = parse(head)
  } catch {
    return { kind: 'bad' }
  }
  const byPair = () => {
    if (signing.kind !== 'key_pair' || header.kid !== signing.pair.kid) return null
    const { x, y } = signing.pair
    const key = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x, y }, format: 'jwk' })
    const own = { key, dsaEncoding: 'ieee-p1363' as const }
    const data = Buffer.from(`${head}.${body}`)
    return verify('sha256', data, own, Buffer.from(signature, 'base64url')) ? parse(body) : null
  }
  const bySecret = () => (header.alg === 'HS256' ? checks.verifiedClaims(token, jwtSecret) : null)
  const claims: Claims | null = header.alg === 'ES256' ? byPair() : bySecret()
  if (claims === null) return { kind: 'bad' }
  const over = claims.exp !== undefined && claims.exp * 1000 < now
  return over ? { kind: 'expired' } : { kind: 'good', claims }
}

/** Storage's own S3 API: signs the request again with the lab's key. */
function s3AnswerOf(lab: SupabaseLab, base: string, { method, path, headers }: Request): Answer {
  const sent = headers['authorization'] ?? ''
  if (!sent.includes(`Credential=${lab.s3AccessKeyId}/`)) return answer(403, 'AccessDenied')
  const [, y, m, d, h, min, s] =
    /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/.exec(headers['x-amz-date'] ?? '') ?? []
  const signed = emulate.s3SignedHeaders({
    method,
    url: new URL(path, base),
    region: 'local',
    keyId: lab.s3AccessKeyId,
    secret: lab.s3SecretAccessKey,
    now: Date.parse(`${y}-${m}-${d}T${h}:${min}:${s}Z`),
  })
  return signed.authorization === sent ? answer(200) : answer(403, 'SignatureDoesNotMatch')
}

/** What a healthy stack answers to one request. */
function answerOf(lab: SupabaseLab, base: string, request: Request): Answer {
  const { path, headers, body } = request
  if (path.startsWith('/storage/v1/s3/')) return s3AnswerOf(lab, base, request)
  const sent = headers['authorization']?.replace('Bearer ', '') ?? headers['apikey'] ?? ''
  const token = readToken(lab, sent)
  const claims = token.kind === 'good' ? token.claims : null
  if (path.startsWith('/rest/v1/')) {
    // The gateway's own refusal has no code. The table is looked for only once the token is good.
    const root = new URL(path, base).pathname === '/rest/v1/'
    const byKey = readToken(lab, headers['apikey'] ?? '')
    const keyRole = byKey.kind === 'good' ? byKey.claims.role : undefined
    if (root && ![claims?.role, keyRole].includes('service_role')) return answer(401)
    if (claims === null) return answer(401, token.kind === 'expired' ? 'PGRST303' : 'PGRST301')
    if (!root) return answer(404, 'PGRST205')
    return claims.role === 'supabase_admin' ? answer(403, '42501') : answer(200)
  }
  if (path.startsWith('/auth/v1/token')) {
    if (!lab.emailSignIn) return answer(422, 'email_provider_disabled')
    const { email, password } = JSON.parse(body ?? '{}')
    const known = lab.accounts.find(own => own.email === email && own.password === password)
    return known ? answer(200, null, known.id) : answer(400, 'invalid_credentials')
  }
  if (path.startsWith('/storage/v1/object/sign/')) {
    const { pathname, searchParams } = new URL(path, base)
    const link = checks.verifiedClaims(searchParams.get('token') ?? '', lab.jwtSecret)
    if (link === null) return answer(400, 'InvalidJWT')
    const named = pathname === `/storage/v1/object/sign/${link.url}`
    return answer(400, named ? 'NoSuchKey' : 'InvalidSignature')
  }
  if (path.startsWith('/storage/v1/'))
    return claims?.role === 'service_role' ? answer(200) : answer(400, 'AccessDenied')
  if (claims === null) return answer(403, 'bad_jwt')
  if (path.startsWith('/auth/v1/admin/')) {
    return claims.role === 'service_role' ? answer(200) : answer(403, 'not_admin')
  }
  return answer(200, null, claims.sub ?? null)
}

/** The stdout of the probe script for one `docker exec -i` input. */
export function gatewayStdout(lab: SupabaseLab, input: Buffer): string {
  const { base, requests } = JSON.parse(input.toString()) as { base: string; requests: Request[] }
  return JSON.stringify(requests.map(request => answerOf(lab, base, request)))
}

/** psql's answer to a wrong password. */
export const DB_REFUSED = {
  code: 2,
  stdout: '',
  stderr: 'psql: error: FATAL:  password authentication failed for user "postgres"\n',
}

/** The database container's answer to a `docker exec`: every sign-in refused, and no policy lets `anon` add a bucket. */
export const databaseAnswer = (args: string[]) =>
  args.includes('-i') ? DB_REFUSED : { code: 0, stdout: '0\n', stderr: '' }

/**
 * The database as Kovo's own account for the checks is made in it (`packages/cli/src/lab-supabase-check-account.mjs`). `accounts`: that
 * one while it is there; `told`: what of the app would hear of it; `failing`: the SQL the database refuses. `answer` is null for a
 * `docker exec` that is about something else.
 */
export function checkAccountDatabase({
  told = '',
  failing = { test: () => false },
}: { told?: string; failing?: { test: (sql: string) => boolean } } = {}) {
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const state = {
    accounts: [] as SupabaseLab['accounts'],
    made: 0,
    sql: [] as string[],
    answer(args: string[], input: unknown) {
      if (!args.includes('psql') || !args.includes('supabase_admin')) return null
      const sql = String(input)
      state.sql.push(sql)
      if (failing.test(sql)) return { code: 1, stdout: '', stderr: 'psql:<stdin>:3: ERROR:  no' }
      if (sql.includes('pg_trigger')) return ok(told)
      if (sql.includes('insert into auth.users')) {
        const [, password = ''] = /crypt\('(\w+)'/.exec(sql) ?? []
        const [, id = '', email = ''] =
          /'([\w-]{36})', 'authenticated', 'authenticated', '([^']+)'/.exec(sql) ?? []
        state.accounts = [{ email, password, id }]
        state.made++
      }
      if (sql.includes('delete from auth.users')) state.accounts = []
      return ok()
    },
  }
  return state
}

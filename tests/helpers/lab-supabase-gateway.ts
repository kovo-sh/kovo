/**
 * A stand-in for the lab's Supabase gateway as `probeLabSupabase` asks it (`packages/cli/src/lab-supabase-checks.mjs`):
 * it verifies each token and signature against the lab's secrets and answers with the statuses and codes PostgREST, Auth
 * and Storage use (`tests/lab-supabase-docker.test.ts` holds them against the real images). No network, no Docker.
 */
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
export type SupabaseLab = {
  jwtSecret: string
  s3AccessKeyId: string
  s3SecretAccessKey: string
  account: { email: string; password: string; id: string }
  /** Whether Auth lets accounts sign in by email. */
  emailSignIn: boolean
}

const answer = (status: number, code: string | null = null, userId: string | null = null) => ({
  status,
  code,
  userId,
})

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
  const claims = checks.verifiedClaims(sent, lab.jwtSecret)
  if (path.startsWith('/rest/v1/')) {
    // The gateway's own refusal has no code. The table is looked for only once the token is good.
    const root = new URL(path, base).pathname === '/rest/v1/'
    const byKey = checks.verifiedClaims(headers['apikey'] ?? '', lab.jwtSecret)
    if (root && ![claims?.role, byKey?.role].includes('service_role')) return answer(401)
    if (claims === null) return answer(401, 'PGRST301')
    if (!root) return answer(404, 'PGRST205')
    return claims.role === 'supabase_admin' ? answer(403, '42501') : answer(200)
  }
  if (path.startsWith('/auth/v1/token')) {
    if (!lab.emailSignIn) return answer(422, 'email_provider_disabled')
    const { email, password } = JSON.parse(body ?? '{}')
    const known = email === lab.account.email && password === lab.account.password
    return known ? answer(200, null, lab.account.id) : answer(400, 'invalid_credentials')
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

/**
 * A stand-in for the lab's Supabase gateway as `probeLabSupabase` asks it (`packages/cli/src/lab-supabase-checks.mjs`):
 * it verifies each token against the lab's secret and answers with the statuses and codes PostgREST and Auth use. No
 * network, no Docker.
 */
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const SRC = resolve(import.meta.dirname, '..', '..', 'packages', 'cli', 'src')
const checks: any = await import(pathToFileURL(join(SRC, 'lab-supabase-checks.mjs')).href)

export type Answer = { status: number; code: string | null; userId: string | null }
type Request = {
  method: string
  path: string
  headers: Record<string, string>
  body: string | null
}
export type SupabaseLab = {
  jwtSecret: string
  account: { email: string; password: string; id: string }
  /** Whether Auth lets accounts sign in by email. */
  emailSignIn: boolean
}

const answer = (status: number, code: string | null = null, userId: string | null = null) => ({
  status,
  code,
  userId,
})

/** What a healthy stack answers to one request. */
function answerOf(lab: SupabaseLab, { path, headers, body }: Request): Answer {
  const sent = headers['authorization']?.replace('Bearer ', '') ?? headers['apikey'] ?? ''
  const claims = checks.verifiedClaims(sent, lab.jwtSecret)
  if (path.startsWith('/rest/v1/')) {
    if (claims === null) return answer(401, 'PGRST301')
    return claims.role === 'supabase_admin' ? answer(403, '42501') : answer(200)
  }
  if (path.startsWith('/auth/v1/token')) {
    if (!lab.emailSignIn) return answer(422, 'email_provider_disabled')
    const { email, password } = JSON.parse(body ?? '{}')
    const known = email === lab.account.email && password === lab.account.password
    return known ? answer(200, null, lab.account.id) : answer(400, 'invalid_credentials')
  }
  if (claims === null) return answer(403, 'bad_jwt')
  if (path.startsWith('/auth/v1/admin/')) {
    return claims.role === 'service_role' ? answer(200) : answer(403, 'not_admin')
  }
  return answer(200, null, claims.sub ?? null)
}

/** The stdout of the probe script for one `docker exec -i` input. */
export function gatewayStdout(lab: SupabaseLab, input: Buffer): string {
  const { requests } = JSON.parse(input.toString()) as { requests: Request[] }
  return JSON.stringify(requests.map(request => answerOf(lab, request)))
}

/** psql's answer to a wrong password. */
export const DB_REFUSED = {
  code: 2,
  stdout: '',
  stderr: 'psql: error: FATAL:  password authentication failed for user "postgres"\n',
}

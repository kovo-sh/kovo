/** The two-account tenant app the `issued-session-header-proof*.test.ts` files share: what it issues and accepts. */
import type { IncomingHttpHeaders } from 'node:http'
import { PersonaAuthError } from '../../src/server/boundary/auth/persona-auth.ts'
import { ADA, BEA, type IssuedHeaderApp, type LabAnswer } from './issued-header-lab.ts'

export const ORG = 'org-7f3a'
export const PEER_ORG = 'org-9c1e'
export const SIGNED_OUT: LabAnswer = { status: 401 }

export const nameOf = (email: string) => email.split('@')[0]!
export const token = (n: number, email = ADA) => `tk-${nameOf(email)}-5Hq2Lm7Zx${n}`
/** The account a token signs in, whichever sign-in minted it. */
export const callerOf = (headers: IncomingHttpHeaders, name = 'x-session'): string | undefined =>
  [ADA, BEA].find(email =>
    new RegExp(`^tk-${nameOf(email)}-5Hq2Lm7Zx\\d+$`).test(String(headers[name])),
  )
export const OWNERS: Record<string, string> = { [ORG]: ADA, [PEER_ORG]: BEA }
export const issue: IssuedHeaderApp['issue'] = (n, email) => ({
  'x-session': token(n, email),
  'x-org-id': email === ADA ? ORG : PEER_ORG,
})

/** Any signed-in account reads any org (the flaw), and both headers are insisted on with a `401`. */
export const anyOrg =
  (describe: (org: string, owner: string) => unknown): IssuedHeaderApp['answer'] =>
  headers => {
    const org = String(headers['x-org-id'])
    const owner = OWNERS[org]
    return callerOf(headers) && owner ? { status: 200, body: describe(org, owner) } : SIGNED_OUT
  }

export const unproven = (reason: string) => (err: unknown) =>
  err instanceof PersonaAuthError &&
  err.code === 'AUTH_FAILED' &&
  err.message.includes('no replayed GET proved') &&
  err.message.includes(`(${reason})`)

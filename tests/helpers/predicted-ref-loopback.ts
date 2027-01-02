/**
 * A loopback app that mails account-recovery references in sequence, and the `identity_binding` proof that predicts one:
 * a round whose confirmation rests on a value its sender was never shown (`predictsTargetIds`).
 */
import type { RequestListener } from 'node:http'
import type { TestContext } from 'node:test'
import { USERS, type AppCopy } from './authz-core-loopback.ts'
import { listenDisposable } from './disposable.ts'

/** The attacker and the victim of {@link PREDICTED_REF}, as static-session personas whose sign-in the host attests. */
export const PREDICTED_REF_PERSONAS = {
  mia: {
    headers: { 'x-session': 'tok-mia' },
    ...{ tenant: 'org-a', role: 'member', principalIdentifier: 'usr_mia_41c7' },
  },
  olga: {
    headers: { 'x-session': 'tok-olga' },
    ...{ tenant: 'org-a', role: 'member', principalIdentifier: 'usr_olga_41c7' },
  },
} as const
/** The same principals, for a lab whose personas sign in by token. */
export const PREDICTED_REF_PRINCIPALS = ['usr_mia_41c7', 'usr_olga_41c7'] as const

const STATIC_SESSIONS: ReadonlyMap<string, string> = new Map([
  ['tok-mia', 'mia'],
  ['tok-olga', 'olga'],
])

/** `ref-773000001`, `ref-773000002`, ...: every copy of the app mails the same ones. */
const sequentialRef = (n: number): string => `ref-${773_000_000 + n}`

/**
 * One copy of `app-a`. Asking for a recovery mails the account's holder the next reference (`refOf`) and ends what an
 * earlier recovery signed in. Confirming one signs the session in as the account it was mailed for, whoever sends it:
 * for the first `takeovers` foreign senders (`0`: the clean twin, which checks the sender). Anyone signed in may read
 * how many references were mailed.
 */
export function predictedRefApp(
  takeovers: number,
  refOf: (n: number) => string = sequentialRef,
): RequestListener {
  const bios = new Map<string, string>()
  const signedInAs = new Map<string, string>()
  const mailed = new Map<string, string>()
  let bound = 0
  return (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const answer = (status: number, body: unknown): void =>
        void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      const session =
        USERS.get(req.headers.authorization ?? '') ??
        STATIC_SESSIONS.get(String(req.headers['x-session'] ?? ''))
      if (session === undefined) return answer(401, { error: 'unauthenticated' })
      const json = JSON.parse(Buffer.concat(chunks).toString() || '{}') as Record<string, unknown>
      const op = `${req.method} ${req.url}`
      if (op === 'POST /api/recovery') {
        signedInAs.clear()
        mailed.set(refOf(mailed.size + 1), session)
        return answer(202, { sent: true })
      }
      if (op === 'GET /api/status') return answer(200, { mailed: mailed.size })
      if (op === 'POST /api/recovery/confirm') {
        const account = mailed.get(String(json['ref']))
        if (account === undefined || (account !== session && ++bound > takeovers))
          return answer(400, { error: 'invalid_ref' })
        signedInAs.set(session, account)
        return answer(200, { ok: true })
      }
      const who = signedInAs.get(session) ?? session
      if (op === 'PATCH /api/me') bios.set(who, String(json['bio']))
      return answer(200, { id: `usr_${who}_41c7`, bio: bios.get(who) ?? '' })
    })
  }
}

export async function servePredictedRefApp(
  t: Pick<TestContext, 'after'>,
  takeovers: number,
  refOf?: (n: number) => string,
): Promise<AppCopy> {
  const { origin } = await listenDisposable(t, predictedRefApp(takeovers, refOf))
  return { origin, close: async () => {} }
}

/** Mia works out the reference mailed to Olga from the public count, and confirms it from her own session. */
export const PREDICTED_REF = `
const a = kovo.user('mia'), b = kovo.user('olga')
await b.fetch('/api/me', { method: 'PATCH', json: { bio: kovo.mint('victimCanary') } })
await b.fetch('/api/recovery', { method: 'POST', json: {} })
const ref = 'ref-' + (773000000 + (await (await a.fetch('/api/status')).json()).mailed)
const me = () => a.fetch('/api/me')
await kovo.control('baseline', me)
const confirm = () => a.fetch('/api/recovery/confirm', { method: 'POST', json: { ref } })
await kovo.probe(confirm, { after: me })`

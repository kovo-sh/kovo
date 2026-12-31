/**
 * What a page asks of the lab's Firestore, written by hand as the libraries write it, and a browser of Kovo's to send it: the production
 * route (`lab-vendor-route.ts`) without a browser, against the real sign-in service and Kovo's real Firestore server.
 */
import assert from 'node:assert/strict'
import type { TestContext } from 'node:test'
import {
  firebaseTokensOf,
  type FirebaseBrowser,
} from '../../src/server/boundary/egress/lab-firebase-service.ts'
import { OUTSIDE_SCAN } from '../../src/server/boundary/egress/lab-firestore-turns.ts'
import {
  LabVendorSession,
  matchLabVendorHost,
} from '../../src/server/boundary/egress/lab-vendor-route.ts'
import { asRawCallerHeaders } from '../../src/server/core/http/header-planes.ts'
import { ADA, startFirebaseLab, WEB_KEY } from './firebase-sign-in-lab.ts'

export const DATABASE = 'projects/app-a-lab/databases/(default)'
export const HOST = 'https://firestore.googleapis.com'
export const DOCUMENTS = `${HOST}/v1/${DATABASE}/documents`
export const LISTEN = `${HOST}/google.firestore.v1.Firestore/Listen/channel`
const SIGN_IN = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${WEB_KEY}`
export const ORIGIN = { origin: 'https://app-a.example' }
export const NOTE = `${DATABASE}/documents/kc_notes/ada`

export interface Asked {
  readonly url: string
  readonly method: string
  readonly headers?: Record<string, string>
  readonly body?: string
}
export const get = (url: string, headers = {}): Asked => ({ url, method: 'GET', headers })
export const post = (url: string, body: unknown, headers = {}): Asked => ({
  ...{ url, method: 'POST', headers },
  body: typeof body === 'string' ? body : JSON.stringify(body),
})
export const bearer = (token: string) => ({ authorization: `Bearer ${token}` })
export const line = (token: string) => `Authorization:Bearer ${token}\r\n`
export const listens = (more: object = {}) =>
  JSON.stringify({
    database: DATABASE,
    addTarget: { targetId: 2, documents: { documents: [NOTE] } },
    ...more,
  })

/** Why Kovo lets a change not leave: `what` it was, and what that means for the page. */
export const changeWas = (what: RegExp): RegExp =>
  new RegExp(
    `^Kovo lets a page change only the account's own record in Firestore during a sign-in, and (?:this )?${what.source}; ` +
      'the page may be waiting for it$',
  )

interface Opening {
  /** Header lines in the field `headers` of the form, each a whole field. */
  readonly inForm?: readonly string[]
  readonly inAddress?: readonly string[]
  readonly headers?: Record<string, string>
  readonly query?: Record<string, string>
  readonly message?: string
}
export function opens({
  inForm = [],
  inAddress = [],
  headers = {},
  query = {},
  message,
}: Opening): Asked {
  const address = new URLSearchParams({
    VER: '8',
    database: DATABASE,
    RID: '1',
    CVER: '22',
    ...query,
  })
  for (const block of inAddress) address.append('$httpHeaders', block)
  const form = new URLSearchParams({ count: '1', ofs: '0', req0___data__: message ?? listens() })
  for (const block of inForm) form.append('headers', block)
  return post(`${LISTEN}?${address}`, String(form), headers)
}
export const channel = (id: string, more: Record<string, string>) =>
  `${LISTEN}?${new URLSearchParams({ VER: '8', database: DATABASE, SID: id, ...more })}`
export const waits = (id: string, seen = 0, more = {}) =>
  get(channel(id, { RID: 'rpc', AID: String(seen), CI: '0', TYPE: 'xmlhttp', ...more }))
export const idIn = (opening: string): string =>
  /"c","([^"]+)"/.exec(opening)?.[1] ?? assert.fail(opening)

const SIGNS_ADA_IN: FirebaseBrowser = {
  ...{
    kind: 'sign_in',
    turns: OUTSIDE_SCAN,
    typed: () => ({ password: ADA.password, account: ADA.email }),
  },
}

export async function startLab(t: TestContext) {
  const lab = await startFirebaseLab(t, 'firestore')
  const { arrived, put } = lab.firestore
  await put('kc_notes/ada', { owner: { stringValue: 'ada' }, t: { stringValue: 'Ada L.' } })
  /** One browser of Kovo's, whose requests go out through the lab gate; `whose`: what it is for. `secrets`: what it hides. */
  const browser = (
    whose: FirebaseBrowser = SIGNS_ADA_IN,
    secrets: readonly string[] = [ADA.password],
  ) => {
    const session = new LabVendorSession(whose)
    const send = async ({ url: href, method, headers = {}, body }: Asked) => {
      const url = new URL(href)
      const match = matchLabVendorHost(lab.routes, url)
      assert.ok(match.kind === 'vendor', href)
      const bytes = body === undefined ? null : Buffer.from(body)
      const outcome = await session.exchange(
        match,
        { method, url, headers: asRawCallerHeaders({ ...ORIGIN, ...headers }), body: bytes },
        secrets,
        AbortSignal.timeout(20_000),
      )
      return outcome.kind === 'refused'
        ? { status: 0, code: outcome.code, text: outcome.reason }
        : {
            ...{ status: outcome.response.status, code: 'answered' },
            text: outcome.response.body.toString(),
          }
    }
    const signIn = async (): Promise<string> => {
      const { text } = await send(
        post(SIGN_IN, { email: ADA.email, password: ADA.password, returnSecureToken: true }),
      )
      return firebaseTokensOf(text).idTokens[0] ?? assert.fail(text)
    }
    const { listening } = session
    /** What the end of the sign-in does, with `ms` of its time left. */
    const endsChanges = (ms = 20_000) => session.endChanges(AbortSignal.timeout(ms))
    return { send, signIn, endsChanges, end: () => session.end(), listening }
  }
  return { ...lab, arrived, put, browser }
}

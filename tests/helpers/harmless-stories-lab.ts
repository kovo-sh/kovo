/**
 * The lab of the `harmless-stories-read*` tests: one proof host per file, and a small app on 127.0.0.1 per story. Every
 * proof round runs on a fresh copy of the story's app, judged by the unchanged kernel.
 *
 * Olga owns the record, Mia asks for it, and Vera is a third colleague. An app guards the path as sent, and its bug is
 * that an escaped letter in the path (`/api/%6Eotes/..`) still reaches the record.
 */
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after } from 'node:test'
import {
  openAuthzLab,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
  type AuthzLoopbackLab,
} from './authz-core-loopback.ts'

export type Person = 'olga' | 'mia' | 'vera'
export interface Asked {
  readonly who: Person
  readonly method: string
  /** The path and query as sent. */
  readonly target: string
  readonly headers: Readonly<Record<string, string | string[] | undefined>>
  readonly body: string
}
export interface Reply {
  readonly status: number
  /** Text is sent as it is, anything else as JSON. */
  readonly body: unknown
  readonly headers?: Readonly<Record<string, string>>
}
export const reply = (status: number, body: unknown, headers = {}): Reply => ({
  status,
  body,
  headers,
})
export const FORBIDDEN = reply(403, { error: 'forbidden' })
export const NOT_FOUND = reply(404, { error: 'not_found' })

const VERA = 'Bearer vera-session-6d20f8b1c7'

/** One running copy of an app; a request without a known session is answered `401`. */
async function listen(route: (asked: Asked) => Reply): Promise<AppCopy> {
  const server = createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += String(c)))
    req.on('end', () => {
      const session = req.headers.authorization ?? ''
      const who = session === VERA ? 'vera' : USERS.get(session)
      const { method = 'GET', url: target = '/', headers } = req
      const answer = who
        ? route({ who, method, target, headers, body })
        : reply(401, { error: 'sign in' })
      const isText = typeof answer.body === 'string'
      const type = isText ? 'text/html' : 'application/json'
      res.writeHead(answer.status, { 'content-type': type, ...answer.headers })
      res.end(isText ? answer.body : JSON.stringify(answer.body))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const close = async (): Promise<void> => {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

export interface StoryRound {
  readonly oracle: string
  readonly mode?: string
  readonly args?: Readonly<Record<string, unknown>>
  readonly script: string
  /** A fresh copy of the app's state and its routes. */
  readonly app: () => (asked: Asked) => Reply
}

/** Call once in a test file. The returned function proves one round and says how it ended. */
export function useStoryLab(tenants: AuthzLoopbackLab['tenants'], veraTenant: string) {
  let app: StoryRound['app'] = () => () => NOT_FOUND
  let opened: ReturnType<typeof openAuthzLab> | undefined
  after(async () => (await opened)?.close())
  useAuthzLoopbackHost()
  const open = () => {
    const vera = { headers: { authorization: VERA }, tenant: veraTenant, role: 'member' }
    // Each fork takes the app of the round that asked for it. The live copy serves no round.
    return openAuthzLab({
      guard: 'none',
      universe: 'clones',
      tenants,
      colleagues: { vera },
      serve: () => listen(app()),
    })
  }
  return async ({ app: served, ...input }: StoryRound) => {
    const lab = await (opened ??= open())
    app = served
    const was = lab.rt.counters()
    const out = await lab.rt.kernel.runProofScript(input)
    const now = lab.rt.counters()
    const counted = Object.keys(now).filter(k => (now[k] ?? 0) > (was[k] ?? 0))
    const why = JSON.stringify({ out: { ...out, timeline: [] }, counted }, null, 1)
    return { out, counted, why }
  }
}

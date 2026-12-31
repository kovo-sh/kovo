/**
 * The lab's Firestore server (`packages/cli/assets/lab-firestore/`) in this process, beside the lab's sign-in service of
 * `lab-firebase-rig.mjs` and in front of an emulator the test names. Both services go by one clock, which the test moves.
 */
import { connect } from 'node:http2'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { request as httpsRequest, type RequestOptions } from 'node:https'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Readable } from 'node:stream'
import type { TestContext } from 'node:test'
import { connect as connectTls } from 'node:tls'
import type { FirestorePlace } from './firestore-questions/index.ts'

const { PROJECT, request, startRig, writeTlsFiles }: any = await import(
  './lab-firebase-rig.mjs' as string
)
const { startLabFirestore }: any = await import(
  '../../packages/cli/assets/lab-firestore/server.mjs' as string
)
export { PROJECT }
export const FIRESTORE = 'firestore.googleapis.com'

/**
 * `fetch` of one of Google's addresses, led to where `to` says, without TLS when it names `http:`. The answer comes piece by piece,
 * as a listening page needs it.
 */
export const fetchTo =
  (to: (host: string) => RequestOptions): FirestorePlace['fetch'] =>
  (url, { method = 'GET', headers, body, signal }) =>
    new Promise((done, fail) => {
      const { host, pathname, search } = new URL(url)
      const text = body === undefined || body === null ? '' : String(body)
      const sent = Object.fromEntries(new Headers(headers))
      const there = to(host)
      const req = (there.protocol === 'http:' ? httpRequest : httpsRequest)(
        {
          ...{ host: '127.0.0.1', servername: host, agent: false, ...there },
          ...{ method, path: pathname + search },
          headers: { host, 'content-length': String(Buffer.byteLength(text)), ...sent },
        },
        res => {
          const list = Object.entries(res.headers).map(([name, value]) => [name, String(value)])
          const init = { status: res.statusCode ?? 0, headers: list as [string, string][] }
          done(new Response(Readable.toWeb(res) as ReadableStream, init))
        },
      )
      signal?.addEventListener('abort', () => req.destroy(new Error('aborted')))
      req.on('error', fail).end(text)
    })

/** A connection to `firestore.googleapis.com` over HTTP/2, led to a port of this computer. */
export function connectHttp2(port: number, trust: { ca: Buffer } | { rejectUnauthorized: false }) {
  const to = { host: '127.0.0.1', port, servername: FIRESTORE, ALPNProtocols: ['h2'], ...trust }
  // A header may be sent twice, which Node by itself keeps a caller from doing.
  const more = { strictSingleValueFields: false }
  return connect(`https://${FIRESTORE}`, { ...more, createConnection: () => connectTls(to) })
}

export interface FirestoreLab {
  readonly place: FirestorePlace
  /** The same lab, its Firestore asked at the port for plain calls. */
  readonly plain: FirestorePlace
  /** A request to the Firestore server. */
  readonly ask: (path: string, more?: object) => Promise<any>
  readonly rig: any
  readonly log: string[]
  /** How often the server said that its emulator is gone. */
  readonly lost: () => number
  readonly started: any
  /** The server ends and another one starts at the same ports, which knows no channel of the first. `between` happens while none is there. */
  readonly startsAnew: (between: () => Promise<void>) => Promise<void>
}

/** `beside`: the sign-in service whose tokens it takes; one of its own unless named. */
export async function startFirestoreLab(
  t: TestContext,
  {
    emulator,
    rules,
    beside,
  }: { emulator: { host: string; port: number }; rules: string; beside?: any },
): Promise<FirestoreLab> {
  const rig = beside ?? (await startRig(t))
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-firestore-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const rulesFile = join(dir, 'app.rules')
  writeFileSync(rulesFile, rules)
  const log: string[] = []
  let lost = 0
  const tls = writeTlsFiles(dir)
  const starts = (port: number, plainPort: number): Promise<any> =>
    startLabFirestore({
      settings: {
        ...{ project: PROJECT, keysDir: rig.dir, rulesFile, rulesName: 'firestore.rules' },
        ...{ emulator, listen: { host: '127.0.0.1', port, ...tls } },
        plain: { host: '127.0.0.1', port: plainPort },
      },
      now: () => rig.clock.at,
      log: (line: string) => log.push(line),
      onLost: () => lost++,
    })
  const started = await starts(0, 0)
  let last = started
  t.after(() => last.close?.())
  const startsAnew = async (between: () => Promise<void>): Promise<void> => {
    await last.close()
    await between()
    last = await starts(started.port, started.plainPort)
  }
  const ask = (path: string, more: object = {}) =>
    request(started.port, FIRESTORE, path, { method: 'GET', ...more })
  let access = { token: '', until: 0 }
  const place: FirestorePlace = {
    project: PROJECT,
    webKey: rig.apiKey,
    fetch: fetchTo(host => ({
      port: host === FIRESTORE ? started.port : rig.port(),
      rejectUnauthorized: false,
    })),
    connect: () => connectHttp2(started.port, { rejectUnauthorized: false }),
    administrator: async () => {
      if (access.until <= rig.seconds()) {
        const { body } = await rig.accessToken()
        access = { token: body.access_token, until: rig.seconds() + body.expires_in }
      }
      return access.token
    },
    serviceAccount: {
      email: rig.account.client_email,
      key: rig.account.private_key,
      keyId: rig.account.private_key_id,
    },
    now: () => rig.seconds(),
    quietMs: 1000,
    passUntil: async second => void (rig.clock.at = Math.max(rig.clock.at, second * 1000)),
  }
  const plain: FirestorePlace = {
    ...place,
    fetch: fetchTo(host =>
      host === FIRESTORE
        ? { protocol: 'http:', port: started.plainPort }
        : { port: rig.port(), rejectUnauthorized: false },
    ),
  }
  return { place, plain, ask, rig, log, lost: () => lost, started, startsAnew }
}

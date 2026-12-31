/**
 * The lab's Firestore server (`packages/cli/assets/lab-firestore/`) in this process, beside the lab's sign-in service of
 * `lab-firebase-rig.mjs` and in front of an emulator the test names. Both services go by one clock, which the test moves.
 */
import { connect } from 'node:http2'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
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

/** A request to one of Google's addresses as `fetch` makes it, answered by `ask`. */
export const fetchThrough =
  (ask: (host: string, path: string, more: object) => Promise<any>): FirestorePlace['fetch'] =>
  async (url, { method = 'GET', headers, body }) => {
    const { host, pathname, search } = new URL(url)
    const sent = Object.fromEntries(new Headers(headers))
    const more = { method, headers: sent, body: body ?? '' }
    const answer = await ask(host, pathname + search, more)
    const list = Object.entries(answer.headers).map(([name, value]) => [name, String(value)])
    return new Response(answer.text, { status: answer.status, headers: list as [string, string][] })
  }

/** A connection to `firestore.googleapis.com` over HTTP/2, led to a port of this computer. */
export function connectHttp2(port: number, trust: { ca: Buffer } | { rejectUnauthorized: false }) {
  const to = { host: '127.0.0.1', port, servername: FIRESTORE, ALPNProtocols: ['h2'], ...trust }
  // A header may be sent twice, which Node by itself keeps a caller from doing.
  const more = { strictSingleValueFields: false }
  return connect(`https://${FIRESTORE}`, { ...more, createConnection: () => connectTls(to) })
}

export interface FirestoreLab {
  readonly place: FirestorePlace
  /** A request to the Firestore server. */
  readonly ask: (path: string, more?: object) => Promise<any>
  readonly rig: any
  readonly log: string[]
  /** How often the server said that its emulator is gone. */
  readonly lost: () => number
  readonly started: any
}

export async function startFirestoreLab(
  t: TestContext,
  { emulator, rules }: { emulator: { host: string; port: number }; rules: string },
): Promise<FirestoreLab> {
  const rig = await startRig(t)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-firestore-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const rulesFile = join(dir, 'app.rules')
  writeFileSync(rulesFile, rules)
  const log: string[] = []
  let lost = 0
  const listen = { host: '127.0.0.1', port: 0, ...writeTlsFiles(dir) }
  const started = await startLabFirestore({
    settings: {
      ...{ project: PROJECT, keysDir: rig.dir, rulesFile, rulesName: 'firestore.rules' },
      ...{ emulator, listen },
    },
    now: () => rig.clock.at,
    log: (line: string) => log.push(line),
    onLost: () => lost++,
  })
  t.after(() => started.close?.())
  const ask = (path: string, more: object = {}) =>
    request(started.port, FIRESTORE, path, { method: 'GET', ...more })
  let access = { token: '', until: 0 }
  const place: FirestorePlace = {
    project: PROJECT,
    webKey: rig.apiKey,
    fetch: fetchThrough((host, path, more) =>
      host === FIRESTORE ? ask(path, more) : rig.ask(host, path, more),
    ),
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
    passUntil: async second => void (rig.clock.at = Math.max(rig.clock.at, second * 1000)),
  }
  return { place, ask, rig, log, lost: () => lost, started }
}

/**
 * What the review of the scan's saving pages needs beside the author's own helpers: a line to the lab's gate that can be cut, and pages
 * that do what the address tells them. Used by `tests/lab-firestore-buttons-review.test.ts` and the file of that name in `tests/ui`.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import net, { type AddressInfo } from 'node:net'
import type { TestContext } from 'node:test'
import type { LabVendorRoutes } from '../../src/domain.ts'
import type { BrowserRequestGuard } from '../../src/server/boundary/browser/wire-tap-request-guard.ts'
import {
  ADA,
  BOB,
  kovoProject,
  startApp,
  startFirebaseLab,
  WEB_KEY,
  type AppRoutes,
  type LabFirestore,
} from './firebase-sign-in-lab.ts'
import { DATABASE } from './firestore-asks.ts'
import { startScanRun } from './firestore-scan-run.ts'

export const pause = (ms: number) => new Promise<void>(done => setTimeout(done, ms))

/** Waits until `holds` does; null when it does not within `ms`, else how long that took. */
export async function until(holds: () => boolean, ms = 8_000): Promise<number | null> {
  const from = performance.now()
  while (!holds()) {
    if (performance.now() - from > ms) return null
    await pause(2)
  }
  return performance.now() - from
}

/** Puts a line of the test's own between Kovo and the gate of `routes`. `cut`: every connection in it ends at once. */
export async function cuttable(t: TestContext, routes: LabVendorRoutes): Promise<() => void> {
  if (routes.kind !== 'gate') throw new Error('a lab without a gate')
  const { host, port } = routes.proxy
  const open = new Set<net.Socket>()
  const cut = (): void => open.forEach(one => one.destroy())
  const line = http.createServer()
  line.on('connect', (asked: http.IncomingMessage, socket: net.Socket, head: Buffer) => {
    const on = net.connect(port, host)
    const headers = asked.rawHeaders.map((said, i) => said + (i % 2 ? '\r\n' : ': ')).join('')
    on.write(`CONNECT ${asked.url} HTTP/1.1\r\n${headers}\r\n`)
    on.write(head)
    for (const [one, other] of [
      [socket, on],
      [on, socket],
    ] as const) {
      open.add(one)
      one.on('error', () => one.destroy())
      one.on('close', () => (open.delete(one), other.destroy()))
      one.pipe(other)
    }
  })
  await new Promise<void>(done => line.listen(0, '127.0.0.1', done))
  t.after(() => (cut(), line.closeAllConnections(), line.close()))
  Object.assign(routes, { proxy: { host, port: (line.address() as AddressInfo).port } })
  return cut
}

/** The changes that arrived at the emulator, behind everything of Kovo's, but for those of an administrator and of a proof. */
export const changesAt = ({ emulator }: LabFirestore) =>
  emulator.received().filter(({ method, path, authorization }) => {
    const changes = method === 'POST' ? path.endsWith(':commit') || !path.includes(':') : true
    return (
      changes &&
      method !== 'GET' &&
      authorization !== 'Bearer owner' &&
      !path.endsWith('/kc_open/proof')
    )
  })

const SIGN_IN = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${WEB_KEY}`
/** What a page can do; `idToken`, `uid`: of the account whose page it is. */
const ASKS = `
  const host = 'https://firestore.googleapis.com'
  const documents = host + '/v1/${DATABASE}/documents'
  const stored = () => { try { return localStorage.getItem('session') } catch { return null } }
  const { idToken, uid } = JSON.parse(stored() ?? '{}')
  const signed = token => (token ? { authorization: 'Bearer ' + token } : {})
  const nameOf = path => '${DATABASE}/documents/' + path
  const says = (path, t) => ({ update: { name: nameOf(path), fields: { t: { stringValue: t } } } })
  const commits = (writes, token = idToken) => fetch(documents + ':commit',
    { method: 'POST', headers: signed(token), body: JSON.stringify({ writes }) })
  const at = (kind, more) => host + '/google.firestore.v1.Firestore/' + kind + '/channel?VER=8&database=${DATABASE}&' + more
  const form = (first, said, token) => new URLSearchParams({ count: '1', ofs: String(first), req0___data__: JSON.stringify(said),
    ...(token ? { headers: 'Authorization:Bearer ' + token + '\\r\\n' } : {}) })
  const opens = (kind, said, token = idToken) => fetch(at(kind, 'RID=1&CVER=22'), { method: 'POST', body: form(0, said, token) })
  const openWrite = async token => /"c","([^"]+)"/.exec(await (await opens('Write', { database: '${DATABASE}' }, token)).text())[1]
  const sayWrite = (id, number, writes) => fetch(at('Write', 'SID=' + id + '&AID=0&RID=' + (number + 1)),
    { method: 'POST', body: form(number, { streamToken: 'MA==', writes }) })
  const tell = text => fetch('/seen?' + encodeURIComponent(text))
  const does = async code => {
    try { await eval('(async () => {' + code + '})()') } catch (error) { await tell('failed ' + error) }
  }`
const LOGIN = `<!doctype html><form id="login"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form><script>
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    const signedIn = await fetch(${JSON.stringify(SIGN_IN)}, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password, returnSecureToken: true }) })
    const { idToken, localId } = await signedIn.json()
    RECORD
    localStorage.setItem('session', JSON.stringify({ uid: localId, idToken }))
    document.getElementById('login').remove()
  })
</script>`
const RECORD = `await fetch('https://firestore.googleapis.com/v1/${DATABASE}/documents:commit', { method: 'POST',
  headers: { authorization: 'Bearer ' + idToken }, body: JSON.stringify({ writes: [
    { update: { name: '${DATABASE}/documents/kc_signed/' + localId, fields: { t: { stringValue: email } } } }] }) })`

/**
 * `/do#<code>` does it when its button is pressed, `/at-once?<code>` as soon as it is there, `/frame` whatever its opener says, from a
 * site of its own. `/login` writes the account's own record while `writesRecord` says so.
 */
const pagesThatDo = (writesRecord: () => boolean): AppRoutes => ({
  'GET /login': () => ({ body: LOGIN.replace('RECORD', () => (writesRecord() ? RECORD : '')) }),
  'GET /do': () => ({
    body: `<!doctype html><button id="go">Go</button><script>${ASKS}
      document.getElementById('go').onclick = () => does(decodeURIComponent(location.hash.slice(1)))</script>`,
  }),
  'GET /at-once': () => ({
    body: `<!doctype html><p id="done"></p><script>${ASKS}
      does(decodeURIComponent(location.search.slice(1))).then(() => { document.getElementById('done').textContent = 'done' })</script>`,
  }),
  'GET /frame': () => ({
    headers: { 'content-security-policy': 'sandbox allow-scripts' },
    body: `<!doctype html><script>${ASKS}
      onmessage = ({ data }) => does(data).then(() => parent.postMessage('done', '*'))</script>`,
  }),
})

/**
 * A lab whose app has the pages above, Ada and Bob signed in, and a run on it. `adaEverySec`: Ada signs in anew at each such interval, as
 * an operator may set it.
 */
export async function startReview(t: TestContext, adaEverySec?: number) {
  const lab = await startFirebaseLab(t, 'firestore')
  const cut = await cuttable(t, lab.routes)
  const { emulator, put } = lab.firestore
  await put('kc_open/hello', { t: { stringValue: 'Welcome' } })
  let writesRecord = false
  const app = await startApp(t, {
    ...pagesThatDo(() => writesRecord),
  })
  const kovo = kovoProject(t, lab, app, 5_000, lab.firestore.data)
  await Promise.all([
    kovo.signIn('ada', ADA, '/login', undefined, adaEverySec),
    kovo.signIn('bob', BOB),
  ])
  const run = await startScanRun(t, kovo, app, lab.firestore.data)
  const isMade = (path: string) => emulator.fieldsOf(path) !== null
  const isOver = () => run.marks().every(({ settledAfterSeq }) => settledAfterSeq !== null)
  const on = (code: string) => `${app.origin}/do#${encodeURIComponent(code)}`
  /** A page of `persona` at the button that does `code`. */
  const at = async (persona: string, code: string, ...more: [BrowserRequestGuard?]) => {
    const opened = await run.open(persona, ...more)
    await opened.page.goto(on(code))
    return { ...opened, presses: () => opened.page.locator('#go').click() }
  }
  /** Until the page has told something new. */
  const told = async (does: () => Promise<unknown>): Promise<string> => {
    const count = app.seen.length
    await does()
    assert.ok((await until(() => app.seen.length > count)) !== null, 'the page told nothing')
    return app.seen[count] ?? ''
  }
  const tokenOf = (handle: string): string =>
    /eyJ[\w-]+\.[\w-]+\.[\w-]+/.exec(
      JSON.stringify(kovo.personasOf(handle).get(handle)?.session),
    )?.[0] ?? assert.fail(handle)
  /** How long somebody waits who wants the data for a proof; null: more than `ms`. */
  const waitsToHold = async (ms: number): Promise<number | null> => {
    const from = performance.now()
    const scope = { runId: run.runId, assignmentId: 'proof', origin: lab.firestore.data }
    try {
      const token = await run.broker.acquireQuiesceLease(scope, AbortSignal.timeout(ms))
      run.broker.releaseQuiesceLease(run.runId, token)
      return performance.now() - from
    } catch {
      return null
    }
  }
  return {
    ...{ lab, cut, app, kovo, run, emulator, isMade, isOver, on, at, told, tokenOf, waitsToHold },
    changes: () => changesAt(lab.firestore),
    writesRecords: (does: boolean) => void (writesRecord = does),
  }
}

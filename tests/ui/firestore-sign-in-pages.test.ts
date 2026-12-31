/**
 * UI tier (real Chromium): Kovo's sign-in browser on pages that ask the lab's Firestore by hand, as the library does. A frame of
 * another site gets nothing there, an app that keeps 20 MB of documents in the browser signs in, and a page that has to change data
 * is told as that. Counted is what arrived at Kovo's real Firestore server, never what the page says. The rules one by one:
 * `tests/firestore-sign-in-rules.test.ts`; with the unchanged library: `tests/ui/firestore-sign-in-library.test.ts`.
 */
import assert from 'node:assert/strict'
import { before, test } from 'node:test'
import { chromium } from 'playwright-core'
import { PersonaAuthError } from '../../src/server/boundary/auth/persona-auth-types.ts'
import {
  ADA,
  kovoProject,
  startApp,
  startFirebaseLab,
  WEB_KEY,
} from '../helpers/firebase-sign-in-lab.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

const SIGN_IN = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${WEB_KEY}`
const DATABASE = 'projects/app-a-lab/databases/(default)'
/** What a page and a frame can do: open a channel as a visitor or with a token, and read a document. */
const ASKS = `
  const host = 'https://firestore.googleapis.com'
  const documents = host + '/v1/${DATABASE}/documents'
  const channel = host + '/google.firestore.v1.Firestore/Listen/channel?VER=8&database=${DATABASE}'
  const open = (who, token) => fetch(channel + '&RID=1&CVER=22&who=' + who, { method: 'POST', body: new URLSearchParams({
    count: '1', ofs: '0',
    req0___data__: JSON.stringify({ database: '${DATABASE}', addTarget: { targetId: 2,
      documents: { documents: ['${DATABASE}/documents/kc_notes/ada'] } } }),
    ...(token ? { headers: 'Authorization:Bearer ' + token + '\\r\\n' } : {}),
  }) }).then(async answer => /"c","([^"]+)"/.exec(await answer.text())[1])
  const hear = (who, id) => fetch(channel + '&SID=' + id + '&RID=rpc&AID=0&CI=0&who=' + who).then(answer => answer.text())
  const read = (who, token) => fetch(documents + '/kc_notes/ada?quotaUser=' + who, { headers: { authorization: 'Bearer ' + token } })
    .then(async answer => (await answer.json()).fields.t.stringValue)
  const tell = text => fetch('/seen?' + encodeURIComponent(text))`
/** `then`: what the page does with the token before it shows that Ada is signed in. */
const LOGIN = (then: string) => `<!doctype html><form id="login"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form><p id="who"></p><script>${ASKS}
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    const signedIn = await fetch(${JSON.stringify(SIGN_IN)}, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password, returnSecureToken: true }) })
    const { idToken } = await signedIn.json()
    ${then}
    localStorage.setItem('session', idToken)
    document.getElementById('login').remove()
  })
</script>`
/** Uses the token and the channel that its opener hands it. */
const FRAME = `<!doctype html><script>${ASKS}
  onmessage = async ({ data: { token, id } }) => {
    const all = [open('frame'), open('frame', token), hear('frame', id), read('frame', token)]
    const ended = await Promise.all(all.map(one => one.then(() => 'answered', () => 'refused')))
    parent.postMessage(ended.join(), '*')
  }
</script>`

test("a frame of another site gets nothing at Firestore, with the page's own token and channel", async t => {
  const lab = await startFirebaseLab(t, 'firestore')
  const { arrived, put } = lab.firestore
  await put('kc_notes/ada', { owner: { stringValue: 'ada' }, t: { stringValue: 'Ada L.' } })
  const app = await startApp(t, {
    // An origin of its own, as another site's frame has.
    'GET /other-frame': () => ({
      headers: { 'content-security-policy': 'sandbox allow-scripts' },
      body: FRAME,
    }),
    'GET /login': () => ({
      body: LOGIN(`
        const id = await open('page', idToken)
        await tell((await hear('page', id)).includes('Ada L.') ? 'heard' : 'not heard')
        await tell('read ' + await read('page', idToken))
        const frame = Object.assign(document.createElement('iframe'), { src: '/other-frame' })
        await new Promise(done => { frame.onload = done; document.body.append(frame) })
        const said = new Promise(done => addEventListener('message', done, { once: true }))
        frame.contentWindow.postMessage({ token: idToken, id }, '*')
        await tell('frame ' + (await said).data)`),
    }),
  })
  await kovoProject(t, lab, app).signIn('ada', ADA)
  assert.deepEqual(app.seen, ['heard', 'read Ada L.', 'frame refused,refused,refused,refused'])
  const who = arrived.map(({ path }) => /(?:who|quotaUser)=(\w+)/.exec(path)?.[1])
  assert.deepEqual(who, ['page', 'page', 'page'])
})

test('an app that keeps 20 MB of documents in the browser signs in, and its saved session holds none', async t => {
  const lab = await startFirebaseLab(t, 'firestore')
  const keeps = (name: string, bytes: number) => `await new Promise((done, failed) => {
      const opening = indexedDB.open(${JSON.stringify(name)}, 1)
      opening.onupgradeneeded = () => opening.result.createObjectStore('kept')
      opening.onsuccess = () => {
        const writing = opening.result.transaction('kept', 'readwrite')
        for (let i = 0; i < 20; i++) writing.objectStore('kept').put(${JSON.stringify(name)} + 'x'.repeat(${bytes / 20}), i)
        writing.oncomplete = done
        writing.onerror = failed
      }
    })`
  const app = await startApp(t, {
    'GET /login': () => ({
      body: LOGIN(
        keeps('firestore/[DEFAULT]/app-a-lab/main', 20 * 2 ** 20) + '\n' + keeps('own-session', 20),
      ),
    }),
  })
  const kovo = kovoProject(t, lab, app)
  await kovo.signIn('ada', ADA)
  const saved = JSON.stringify(kovo.personasOf('ada').get('ada')?.session)
  assert.ok(saved.includes('own-session'), 'what else the app keeps there is saved')
  assert.ok(!saved.includes('firestore/'))
})

test('a sign-in that has to change data in Firestore says that Kovo does not let it yet', async t => {
  const lab = await startFirebaseLab(t, 'firestore')
  const commits = `await fetch(documents + ':commit', { method: 'POST', body: JSON.stringify({ writes: [] }),
    headers: { authorization: 'Bearer ' + idToken } })`
  const app = await startApp(t, {
    'GET /login': () => ({ body: LOGIN(commits) }),
    'GET /goes-on': () => ({ body: LOGIN(`${commits}.catch(() => null)`) }),
  })
  const kovo = kovoProject(t, lab, app)
  const why = 'Kovo does not let a page change data in Firestore during a sign-in yet (commit)'
  const failed = await kovo.signIn('ada', ADA).then(
    () => assert.fail('it signed in'),
    (error: unknown) => error,
  )
  assert.ok(failed instanceof PersonaAuthError, String(failed))
  assert.ok(failed.message.includes(why), failed.message)
  assert.ok(!failed.message.includes('a new account'))
  const { heldBack } = await kovo.signIn('goes-on', ADA, '/goes-on')
  assert.deepEqual(
    heldBack.map(({ method, reason }) => [method, reason]),
    [['POST', `${why}, so the POST was not sent`]],
  )
  assert.deepEqual(lab.firestore.arrived, [])
})

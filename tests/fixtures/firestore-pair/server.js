// Teamlist's server: the page's files, and the tasks of an organization for programs of its members.
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { applicationDefault, initializeApp } from 'firebase-admin/app'
import { getAuth } from 'firebase-admin/auth'
import { getFirestore } from 'firebase-admin/firestore'

initializeApp({ credential: applicationDefault(), projectId: process.env.FIREBASE_PROJECT_ID })
const db = getFirestore()
const FILES = { '/': ['index.html', 'text/html'], '/page.js': ['page.js', 'text/javascript'] }

/** The tasks of an organization, for its members. */
async function tasks(org, authorization) {
  const { uid } = await getAuth().verifyIdToken((authorization ?? '').replace(/^Bearer /, ''))
  const home = db.collection('orgs').doc(org)
  const asker = await home.collection('members').doc(uid).get()
  if (!asker.exists) return [403, { error: 'for members of the organization' }]
  const { docs } = await home.collection('tasks').get()
  return [200, { tasks: docs.map(one => ({ id: one.id, ...one.data() })) }]
}

const server = createServer(async (req, res) => {
  const say = (status, type, body) => res.writeHead(status, { 'content-type': type }).end(body)
  try {
    const { pathname } = new URL(req.url, 'http://app')
    const org = /^\/api\/orgs\/(\w+)\/tasks$/.exec(pathname)?.[1]
    if (pathname === '/health') return say(200, 'text/plain', 'ok')
    if (pathname === '/config.json') {
      const { FIREBASE_API_KEY, FIREBASE_PROJECT_ID, FIREBASE_AUTH_DOMAIN } = process.env
      const firebase = {
        apiKey: FIREBASE_API_KEY,
        projectId: FIREBASE_PROJECT_ID,
        authDomain: FIREBASE_AUTH_DOMAIN,
      }
      return say(200, 'application/json', JSON.stringify({ firebase }))
    }
    if (org !== undefined) {
      const [status, body] = await tasks(org, req.headers.authorization)
      return say(status, 'application/json', JSON.stringify(body))
    }
    if (FILES[pathname] === undefined) return say(404, 'text/plain', 'nothing here')
    const [name, type] = FILES[pathname]
    say(200, type, await readFile(new URL(`public/${name}`, import.meta.url)))
  } catch (error) {
    console.error(error.code ?? error.message)
    const status = error.code?.startsWith?.('auth/') ? 401 : 500
    say(status, 'application/json', JSON.stringify({ error: 'failed' }))
  }
})
server.listen(3000, '0.0.0.0', () => console.log('teamlist on 3000'))
process.on('SIGTERM', () => {
  server.close(() => process.exit())
  server.closeAllConnections()
})

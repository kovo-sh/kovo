/**
 * Apps whose server keeps its data in Firestore with Google's own libraries, as anybody writes them: nothing in them knows of a lab. Each
 * of the {@link ServerApp}s does the same and prints what it saw as one line of JSON ({@link SEEN}). The libraries are pinned, and installed only into the images
 * of `tests/lab-firestore-docker.test.ts`.
 */
const { GATE_IMAGE }: any = await import('../../packages/cli/src/node-image.mjs' as string)

const PYTHON_IMAGE =
  'python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f'

export interface ServerApp {
  readonly name: string
  readonly from: string
  readonly install: string
  readonly files: Readonly<Record<string, string>>
  readonly command: readonly string[]
}

/** `HOW`: how the app gets its rights and by what the library calls. Without it: by the file that the usual variable names, in gRPC. */
const NODE = `import { readFileSync } from 'node:fs'
import { applicationDefault, cert, initializeApp } from 'firebase-admin/app'
import { FieldValue, getFirestore, initializeFirestore } from 'firebase-admin/firestore'
const how = process.argv[2]
const key = () => cert(JSON.parse(readFileSync(process.env.GOOGLE_APPLICATION_CREDENTIALS, 'utf8')))
const app = initializeApp({ credential: how === 'cert' ? key() : applicationDefault() })
const db = how === 'rest' ? initializeFirestore(app, { preferRest: true }) : getFirestore(app)
const notes = db.collection(process.argv[3])
const batch = db.batch()
for (const n of [1, 2, 3]) batch.set(notes.doc('n' + n), { n, text: 'ü' + n, at: FieldValue.serverTimestamp() })
const written = (await batch.commit()).length
const one = await notes.doc('n1').get()
const missing = await notes.doc('nothing').get()
const found = await notes.where('n', '>', 1).orderBy('n', 'desc').get()
const counted = await notes.count().get()
const sum = await db.runTransaction(async change => {
  const [a, b] = await Promise.all([change.get(notes.doc('n1')), change.get(notes.doc('n2'))])
  change.update(notes.doc('n1'), { n: a.data().n + b.data().n })
  return a.data().n + b.data().n
})
const add = () => db.runTransaction(async change => {
  const { n } = (await change.get(notes.doc('n3'))).data()
  change.update(notes.doc('n3'), { n: n + 1 })
})
await Promise.all([add(), add()])
const after = (await notes.doc('n3').get()).data().n
const refused = await notes.doc('nothing').update({ n: 1 }).then(() => 0, error => error.code)
const listed = (await notes.listDocuments()).length
const heard = await new Promise((done, fail) => {
  const seen = []
  const stop = notes.where('n', '>=', 100).onSnapshot(async got => {
    seen.push(got.docChanges().map(({ type, doc }) => type + ' ' + doc.id))
    if (seen.length === 1) await notes.doc('n9').set({ n: 100 })
    if (seen.length === 2) await notes.doc('n9').delete()
    if (seen.length === 3) done(seen, stop())
  }, fail)
})
console.log(JSON.stringify({ heard, written, one: [one.get('n'), one.get('text')], missing: missing.exists, found: found.docs.map(doc => doc.id),
  counted: counted.data().count, sum, after, refused, listed }))
`
const PYTHON = `import json, queue, sys, threading
from google.api_core.exceptions import NotFound
from google.cloud import firestore
from google.cloud.firestore_v1.base_query import FieldFilter
db = firestore.Client()
notes = db.collection(sys.argv[1])
batch = db.batch()
for n in (1, 2, 3):
    batch.set(notes.document('n%d' % n), {'n': n, 'text': 'ü%d' % n, 'at': firestore.SERVER_TIMESTAMP})
written = len(batch.commit())
one = notes.document('n1').get()
missing = notes.document('nothing').get()
found = notes.where(filter=FieldFilter('n', '>', 1)).order_by('n', direction=firestore.Query.DESCENDING).get()
counted = notes.count().get()[0][0].value
@firestore.transactional
def both(change):
    a, b = (notes.document(name).get(transaction=change).get('n') for name in ('n1', 'n2'))
    change.update(notes.document('n1'), {'n': a + b})
    return a + b
total = both(db.transaction())
@firestore.transactional
def add(change):
    change.update(notes.document('n3'), {'n': notes.document('n3').get(transaction=change).get('n') + 1})
adding = [threading.Thread(target=lambda: add(db.transaction())) for _ in range(2)]
for one_of in adding: one_of.start()
for one_of in adding: one_of.join()
after = notes.document('n3').get().get('n')
try:
    notes.document('nothing').update({'n': 1})
    refused = 0
except NotFound as error:
    refused = error.grpc_status_code.value[0]
listed = len(list(notes.list_documents()))
told = queue.Queue()
watch = notes.where(filter=FieldFilter('n', '>=', 100)).on_snapshot(
    lambda docs, changes, at: told.put([change.type.name.lower() + ' ' + change.document.id for change in changes]))
heard = [told.get(timeout=60)]
for step in (lambda: notes.document('n9').set({'n': 100}), lambda: notes.document('n9').delete()):
    step()
    heard.append(told.get(timeout=60))
watch.unsubscribe()
print(json.dumps({'heard': heard, 'written': written, 'one': [one.get('n'), one.get('text')], 'missing': missing.exists, 'found': [d.id for d in found],
  'counted': int(counted), 'sum': total, 'after': after, 'refused': refused, 'listed': listed}))
`

/** What each of them sees, also of two transactions that change the same document at once. */
export const SEEN = {
  heard: [[], ['added n9'], ['removed n9']],
  written: 3,
  one: [1, 'ü1'],
  missing: false,
  found: ['n3', 'n2'],
  counted: 3,
  sum: 3,
  after: 5,
  refused: 5,
  listed: 3,
}

/** A server that listens to a document from its start on, and writes down what it hears. */
const LISTENER = `import { appendFileSync } from 'node:fs'
import { applicationDefault, initializeApp } from 'firebase-admin/app'
import { getFirestore } from 'firebase-admin/firestore'
const db = getFirestore(initializeApp({ credential: applicationDefault() }))
const note = line => appendFileSync(process.argv[3], line + '\\n')
db.doc(process.argv[2]).onSnapshot(got => note(JSON.stringify(got.data())), error => note('refused ' + error.code))
`

/** Pages that Next.js builds on the server, each for the person whose ID token the cookie holds, as Firebase's guide has it. */
export const NEXT_APP = {
  name: 'next',
  lines: [
    'WORKDIR /app',
    'ENV NEXT_TELEMETRY_DISABLED=1',
    'RUN npm install --ignore-scripts --no-audit --no-fund next@16.5.3 react@19.3.1 react-dom@19.3.1 firebase@13.5.1',
    'RUN mkdir -p app/notes/[id]',
    'COPY layout.js app/layout.js',
    'COPY page.js app/notes/[id]/page.js',
    'RUN node_modules/.bin/next build && chown -R 1000:1000 .next',
    'USER 1000',
  ],
  files: {
    'layout.js': `export default ({ children }) => <html lang="en"><body>{children}</body></html>
`,
    'page.js': `import { cookies } from 'next/headers'
import { initializeServerApp } from 'firebase/app'
import { getAuth } from 'firebase/auth'
import { doc, getDoc, getFirestore } from 'firebase/firestore'
export default async function Note({ params }) {
  const { id } = await params
  const authIdToken = (await cookies()).get('session')?.value
  const app = initializeServerApp(JSON.parse(process.env.FIREBASE_CONFIG), { authIdToken })
  await getAuth(app).authStateReady()
  const said = await getDoc(doc(getFirestore(app), 'kc_notes', id)).then(note => note.data().owner, error => error.code)
  return <p>{said}</p>
}
`,
  },
  command: ['node_modules/.bin/next', 'start', '-p', '3000'],
}

const admin = (version: string): ServerApp => ({
  name: `admin-${version.split('.')[0]}`,
  from: GATE_IMAGE,
  install: `npm install --ignore-scripts --no-audit --no-fund firebase-admin@${version}`,
  files: { 'server.mjs': NODE, 'listener.mjs': LISTENER },
  command: ['node', '/app/server.mjs'],
})
export const NODE_APPS = [admin('13.10.0'), admin('14.7.0')]
export const PYTHON_APP: ServerApp = {
  name: 'python',
  from: PYTHON_IMAGE,
  install: 'pip install --no-cache-dir --only-binary :all: google-cloud-firestore==2.34.3',
  files: { 'server.py': PYTHON },
  command: ['python', '/app/server.py'],
}

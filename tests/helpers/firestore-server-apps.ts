/**
 * Apps whose server keeps its data in Firestore with Google's own libraries, as anybody writes them: nothing in them knows of a lab. Each
 * does the same and prints what it saw as one line of JSON ({@link SEEN}). The libraries are pinned, and installed only into the images
 * of `tests/lab-firestore-docker.test.ts`.
 */
const { GATE_IMAGE }: any = await import('../../packages/cli/src/node-image.mjs' as string)

const PYTHON_IMAGE =
  'python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f'

export interface ServerApp {
  readonly name: string
  readonly from: string
  readonly install: string
  readonly file: string
  readonly source: string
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
console.log(JSON.stringify({ written, one: [one.get('n'), one.get('text')], missing: missing.exists, found: found.docs.map(doc => doc.id),
  counted: counted.data().count, sum, after, refused, listed }))
`
const PYTHON = `import json, sys, threading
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
print(json.dumps({'written': written, 'one': [one.get('n'), one.get('text')], 'missing': missing.exists, 'found': [d.id for d in found],
  'counted': int(counted), 'sum': total, 'after': after, 'refused': refused, 'listed': listed}))
`

/** What each of them sees, also of two transactions that change the same document at once. */
export const SEEN = {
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

const admin = (version: string): ServerApp => ({
  name: `admin-${version.split('.')[0]}`,
  from: GATE_IMAGE,
  install: `npm install --ignore-scripts --no-audit --no-fund firebase-admin@${version}`,
  file: 'server.mjs',
  source: NODE,
  command: ['node', '/app/server.mjs'],
})
export const NODE_APPS = [admin('13.10.0'), admin('14.7.0')]
export const PYTHON_APP: ServerApp = {
  name: 'python',
  from: PYTHON_IMAGE,
  install: 'pip install --no-cache-dir --only-binary :all: google-cloud-firestore==2.34.3',
  file: 'server.py',
  source: PYTHON,
  command: ['python', '/app/server.py'],
}

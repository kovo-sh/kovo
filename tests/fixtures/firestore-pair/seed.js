// Writes the data of data.js. Data that is there already stays.
import { applicationDefault, initializeApp } from 'firebase-admin/app'
import { getFirestore } from 'firebase-admin/firestore'
import { DATA } from './data.js'

initializeApp({ credential: applicationDefault(), projectId: process.env.FIREBASE_PROJECT_ID })
const db = getFirestore()

if ((await db.doc('orgs/north').get()).exists) console.log('the data is there already')
else {
  const batch = db.batch()
  for (const [path, fields] of Object.entries(DATA)) batch.set(db.doc(path), fields)
  await batch.commit()
  console.log('seeded')
}

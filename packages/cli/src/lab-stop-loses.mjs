// What a stop of a lab loses although its containers and volumes stay: what a service of it keeps in memory alone.
import { readOverride } from './lab-egress.mjs'
import { FIRESTORE_EMULATOR_SERVICE } from './lab-firebase-names.mjs'
import { savesItsData } from './lab-firestore-save.mjs'

/**
 * @param {import('./lab-record.mjs').LabRecord | null} record of the lab's last boot; null for a lab without one
 * @returns {string[]} each loss in words
 */
export function lostByStop(record) {
  if (record === null) return []
  const { restore, database } = record
  const firestore = restore === null ? undefined : readOverride(restore.override).services?.[FIRESTORE_EMULATOR_SERVICE]
  const losesFirestore = firestore !== undefined && !savesItsData(firestore)
  const inMemory = database.kind === 'forgetful' ? database.stores.filter(({ keeps }) => keeps === 'memory') : []
  return [
    ...(losesFirestore ? ["what is in the lab's Firestore (Google's emulator keeps nothing when it stops)"] : []),
    ...inMemory.map(({ service }) => `the data of ${service} (it is in memory only)`),
  ]
}

/** What a finished stop kept. @param {string[]} lost {@link lostByStop} */
export const keptText = lost =>
  (lost.length === 0
    ? 'Its containers and data were kept.'
    : `Its containers and its other data were kept, but this is lost: ${lost.join(' and ')}.`)

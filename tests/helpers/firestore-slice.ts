/** The recorded questions that the lab's Firestore answers so far. The rest needs indexes. */
import {
  askFirestore,
  differences,
  EXPECTED,
  type FirestorePlace,
  type Row,
} from './firestore-questions/index.ts'
import { sleep } from './firestore-questions/values.ts'

const ONLY: Readonly<Record<string, readonly string[]>> = {
  L: ['01', '02', '03', '04', '05', '06', '07', '08', '09', '10', '12', '17', '19', '20'],
  M: ['01', '02', '03', '04', '05'],
  N: ['01', '02', '03', '04', '05', '06', '07'],
  Q: ['01', '02', '03', '04', '05', '07'],
  R: ['03', '04', '05', '08'],
  T: ['04', '05', '06'],
  U: ['01', '02', '03', '04'],
}
const IN_CHANNELS = [
  ...['P21', 'P22', 'P23', 'P24', 'P28', 'P29', 'P30', 'Q06', 'Q08', 'U05', 'U06'],
] as const
/** The questions that a page of the browser library asks through its two channels. J20: a query without its index. */
export const CHANNEL_QUESTIONS: readonly string[] = [...EXPECTED.keys()].filter(
  id => id !== 'J20' && ('JKX'.includes(id.charAt(0)) || IN_CHANNELS.some(one => one === id)),
)
/**
 * The same as streams of gRPC, which the browser library sends in Node. J21 to J23 are about a browser, P and Q about its address, and X
 * about how it leaves.
 */
export const STREAM_QUESTIONS: readonly string[] = CHANNEL_QUESTIONS.filter(
  id => /^[JKU]/.test(id) && !['J21', 'J22', 'J23'].includes(id),
)
/** The server looks once a second whether a token has ended: a place whose time jumps lets it look. */
export const withLooks = (place: FirestorePlace): FirestorePlace => ({
  ...place,
  passUntil: async second => {
    await place.passUntil(second)
    await sleep(1100)
  },
})

/** G10: a query without its index. */
const NOT_YET = new Set<string>(['G10', ...IN_CHANNELS])

export const PLAIN_QUESTIONS: readonly string[] = [...EXPECTED.keys()].filter(id => {
  const group = id.charAt(0)
  if (group in ONLY) return ONLY[group]?.includes(id.slice(1)) ?? false
  return 'ABCDEFGHPS'.includes(group) && !NOT_YET.has(id)
})

/** What only an app's server does: transactions that hold a document, the libraries' own form (gRPC) and the tokens they make. */
export const SERVER_QUESTIONS: readonly string[] = [...EXPECTED.keys()].filter(id =>
  /^(W\d\d|L(11|13|14|15|16|18|21)|N(08|09|1\d))$/.test(id),
)

/** Group V, what a message says beside its address. V44, V45: Google's emulator stores minus zero as 0. */
export const MESSAGE_QUESTIONS: readonly string[] = [...EXPECTED.keys()].filter(
  id => id.startsWith('V') && !['V44', 'V45'].includes(id),
)
/** Asks them as they were recorded: V12 apart, because what V13 found then is what V11 had left, not V12. */
export const askMessages = async (
  place: FirestorePlace,
  wanted: readonly string[] = MESSAGE_QUESTIONS,
): Promise<readonly Row[]> => [
  ...(await askFirestore(
    place,
    wanted.filter(id => id !== 'V12'),
  )),
  ...(await askFirestore(place, ['V12'])),
]
const BEYOND_DOUBLE = 'Invalid JSON payload received. Number exceeds the range of double.'
/**
 * Where the answers to group V are not the recorded ones. In V40 the real service goes on and quotes the message, which the lab does
 * not.
 */
export function messageDifferences(rows: readonly Row[]): string[] {
  const real = EXPECTED.get('V40')?.answer.message ?? ''
  return differences(
    rows.map(row =>
      row.id === 'V40' && row.answer.message === BEYOND_DOUBLE && real.startsWith(BEYOND_DOUBLE)
        ? { ...row, answer: { ...row.answer, message: real } }
        : row,
    ),
  )
}

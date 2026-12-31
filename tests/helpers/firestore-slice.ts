/** The recorded questions that the lab's Firestore answers so far. The rest needs channels or indexes. */
import {
  askFirestore,
  differences,
  EXPECTED,
  type FirestorePlace,
  type Row,
} from './firestore-questions/index.ts'

const ONLY: Readonly<Record<string, readonly string[]>> = {
  L: ['01', '02', '03', '04', '05', '06', '07', '08', '09', '10', '12', '17', '19', '20'],
  M: ['01', '02', '03', '04', '05'],
  N: ['01', '02', '03', '04', '05', '06', '07'],
  Q: ['01', '02', '03', '04', '05', '07'],
  R: ['03', '04', '05', '08'],
  T: ['04', '05', '06'],
  U: ['01', '02', '03', '04'],
}
/** P: tokens in a channel. G10: a query without its index. */
const NOT_YET = new Set(['G10', 'P21', 'P22', 'P23', 'P24', 'P28', 'P29', 'P30'])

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

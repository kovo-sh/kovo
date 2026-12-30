/** The recorded questions that the lab's Firestore answers so far: plain calls. The rest needs channels, gRPC or indexes. */
import { EXPECTED } from './firestore-questions/index.ts'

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

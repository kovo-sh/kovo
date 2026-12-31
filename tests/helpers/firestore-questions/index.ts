/**
 * The questions whose real answers are recorded in `tests/fixtures/firestore-expected.json`, asked of a lab's Firestore. The lab has the
 * rules of `tests/fixtures/firestore-questions.rules` in force and a Firebase sign-in service for the same project.
 *
 *   const rows = await askFirestore(place, ['A', 'B', 'P01'])
 *   assert.deepEqual(differences(rows), [])
 *
 * They are asked in a fixed order, because some look at what earlier ones of their group left. Requests go only through `place`.
 */
import { readFileSync } from 'node:fs'
import type { StreamForm } from './channel.ts'
import { createLab } from './lab.ts'
import type { Answer, FirestorePlace, Row } from './lab.ts'
import { messageQuestions } from './messages.ts'
import { pageEndQuestions } from './page-ends.ts'
import { refusalQuestions } from './refusals.ts'
import { rulesQuestions } from './rules.ts'
import { selfSignedQuestions } from './self-signed.ts'
import { tokenEndQuestions } from './token-end.ts'
import type { Json } from './values.ts'
import { sorted } from './values.ts'
import { waysQuestions } from './ways.ts'

export type { Answer, FirestorePlace, Row } from './lab.ts'

/** A recorded answer. `mayDiffer`: `messages`, the page shows the same but may hear it in other messages; else all of it counts. */
export interface Expected extends Row {
  readonly mayDiffer?: 'messages'
}
/** Recorded, or left out when it was, and not to be asked of a lab. */
export interface NotAsked {
  readonly id: string
  readonly question: string
  readonly notAsked: string
}

const recorded: { readonly checks: Readonly<Record<string, readonly (Expected | NotAsked)[]>> } =
  JSON.parse(
    readFileSync(new URL('../../fixtures/firestore-expected.json', import.meta.url), 'utf8'),
  )
export const EXPECTED: ReadonlyMap<string, Expected> = new Map(
  Object.values(recorded.checks)
    .flat()
    .flatMap(row => ('answer' in row ? [[row.id, row] as const] : [])),
)

/**
 * Asks the questions named by group (`A`) or number (`A01`), or all of them. A name that is no question's stops it. `form`: how those that
 * listen, or change something in a stream, are asked.
 */
export async function askFirestore(
  place: FirestorePlace,
  wanted: readonly string[] = [...EXPECTED.keys()],
  form: StreamForm = 'page',
): Promise<readonly Row[]> {
  const isWanted = (id: string): boolean => wanted.includes(id) || wanted.includes(id.charAt(0))
  const ids = [...EXPECTED.keys()].filter(isWanted)
  const unknown = wanted.filter(one => !ids.some(id => id === one || id.charAt(0) === one))
  if (unknown.length > 0) throw new Error(`no such questions: ${unknown.join(', ')}`)
  const lab = createLab(place, isWanted, form)
  const asks = (group: string): boolean => ids.some(id => id.startsWith(group))

  await lab.removeData()
  for (const name of ['ada', 'bob', 'zoe', 'kim']) await lab.makeUser(name)
  await lab.makeUser('mia', { admin: true, roles: ['ADMIN'] })
  await lab.makeUser('eve', { roles: ['EDITOR'] }, { emailVerified: true })
  await lab.makeUser('gus', { admin: true })
  for (const questions of [
    rulesQuestions,
    waysQuestions,
    refusalQuestions,
    messageQuestions,
    selfSignedQuestions,
    pageEndQuestions,
    tokenEndQuestions,
  ])
    await questions(lab, asks)
  const missing = ids.filter(id => !lab.rows.some(row => row.id === id))
  if (missing.length > 0) throw new Error(`not asked: ${missing.join(', ')}`)
  return lab.rows
}

/** Everything a page heard, in order. */
const heard = ({ facts }: Answer): string[] =>
  ['first', 'then', 'events', 'again'].flatMap(name => facts?.[name] ?? [])
/** Not the count of a target, which only the real service sends, nor that everything comes again. */
const counts = (event: string): boolean => !/^filter |^RESET |^CURRENT /.test(event)

function messagesDiffer(real: Answer, lab: Answer): boolean {
  const said = heard(lab)
  // A document that leaves a list is `removed` by the real service; in a list that comes again it is only missing.
  const all = heard(real).filter(counts)
  const isThere = (event: string): boolean => event.startsWith('removed ') || said.includes(event)
  const shows = (answer: Answer): string => sorted(answer.facts?.shows)
  return real.status !== lab.status || !all.every(isThere) || shows(real) !== shows(lab)
}

/** Where answers are not the recorded ones, one line each. What a question notes as changing from run to run is left aside. */
export function differences(rows: readonly Row[]): string[] {
  return rows.flatMap(({ id, question, answer }) => {
    const expected = EXPECTED.get(id)
    if (expected === undefined) return [`${id}: no recorded answer`]
    if (expected.question !== question) return [`${id}: is recorded as "${expected.question}"`]
    const { varies: _, ...lab } = answer
    if (expected.mayDiffer === 'messages') {
      const differs = messagesDiffer(expected.answer, lab)
      return differs ? [line(id, 'page', expected.answer.facts, lab.facts)] : []
    }
    const parts = ['status', 'code', 'message', 'fields', 'facts', 'text'] as const
    const [real, here]: [Json, Json] = [expected.answer, lab]
    return parts
      .filter(part => sorted(real[part]) !== sorted(here[part]))
      .map(part => line(id, part, real[part], here[part]))
  })
}
const line = (id: string, part: string, real: unknown, lab: unknown): string =>
  `${id} ${part}: recorded ${sorted(real)}, here ${sorted(lab)}`

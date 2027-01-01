/**
 * Whether the first clone of `S_0` is still the live target (`layer: runtime`). Health only says that some app answers: an
 * app that lost its install state answers every page with a redirect to its installer, and every proof on it fails for no
 * reason anybody reads. So the same safe `GET`s go to both, and what they answer is compared before a round runs.
 *
 *   - Each page is asked signed out, and as every persona that has it, on the live target, then the clone, then the live
 *     target again. Only what both live answers agree on is compared, so a page that varies by itself refuses nothing.
 *   - Compared are the status class, where a redirect leads, and whether the app still tells a persona from nobody. Bodies
 *     are compared only within one universe, never across the two: a clone may well name another host or another time.
 *   - A persona the live target does not know, or refuses, is not signed in there: its session ran out. The clone may have
 *     signed it in again, which is no difference between the two apps.
 *   - A difference counts once the clone repeats it: an app that was still warming up gets a second chance.
 *   - An answer that did not come, or a rate limit, is no answer and decides nothing here. A clone that gave
 *     none at all is its caller's to refuse (`run-fork-parity.ts`).
 */
import { stableAuthDocument } from '../../boundary/auth/stable-auth-document.ts'

/** One page to ask for: always signed out, and as each of `personas`. */
export interface ParityPage {
  readonly path: string
  readonly personas: readonly string[]
}

/** What one `GET` was answered, no redirect followed. */
export interface ParityAnswer {
  readonly status: number
  /** Where a redirect leads, below the origin that was asked when it stays there; `null`: it is none. */
  readonly redirect: string | null
  /** `null`: it was cut short. */
  readonly body: string | null
}

export type ParityUniverse = 'live' | 'clone'

/** One `GET` of `path` as `persona` (`null`: signed out). `null`: no answer that says anything. */
export type ParityAsk = (
  universe: ParityUniverse,
  path: string,
  persona: string | null,
) => Promise<ParityAnswer | null>

export interface ParityDifference {
  /** Without its query, which may carry a token. */
  readonly path: string
  readonly persona: string | null
  /** `session`: the live target tells the persona from nobody, and the clone answers both the same. */
  readonly by: 'status' | 'redirect' | 'session'
  readonly live: string
  readonly clone: string
}

export type ForkParity =
  /** `compared`: how many answers of the clone had a steady live one beside them; with none, nothing was learned. */
  | { readonly kind: 'no_difference'; readonly compared: number }
  | {
      readonly kind: 'fork_state_diverged'
      readonly differences: readonly [ParityDifference, ...ParityDifference[]]
    }

/** What one universe answered for a page, by who asked. */
type PageAnswers = ReadonlyMap<string | null, ParityAnswer | null>

/** Whether a `GET` was answered at all: a rate limit says nothing about the app behind it. */
export const isAnswer = (answer: ParityAnswer | null): answer is ParityAnswer =>
  answer !== null && answer.status !== 429

const classOf = ({ status }: ParityAnswer): number => Math.floor(status / 100)

/** Where a redirect leads without its query, which may carry a token: this text is logged. */
const shown = ({ status, redirect }: ParityAnswer): string =>
  redirect === null ? `${status}` : `${status} -> ${pathOf(redirect)}`

/** An address without its query and fragment. */
const pathOf = (address: string): string => {
  const [bare = ''] = address.split('#', 1)
  return bare.split('?', 1)[0] ?? bare
}

function answersAlike(a: ParityAnswer, b: ParityAnswer): boolean {
  if (classOf(a) !== classOf(b) || a.redirect !== b.redirect) return false
  // A body that was cut short cannot show that two answers differ.
  if (a.body === null || b.body === null) return true
  return stableAuthDocument(a.body, 'diff') === stableAuthDocument(b.body, 'diff')
}

async function askPage(
  ask: ParityAsk,
  universe: ParityUniverse,
  { path, personas }: ParityPage,
): Promise<PageAnswers> {
  const answers = new Map<string | null, ParityAnswer | null>()
  // One after the other: an app under load answers worse, and this is no reason to put it there.
  for (const persona of [null, ...personas]) {
    const answer = await ask(universe, path, persona)
    answers.set(persona, isAnswer(answer) ? answer : null)
  }
  return answers
}

/** How the clone's answer to `persona` differs from what both live answers say, or `null`. */
function differenceOf(
  persona: string | null,
  live: readonly [PageAnswers, PageAnswers],
  clone: PageAnswers,
): Omit<ParityDifference, 'path'> | null {
  const [before, after] = live.map(answers => answers.get(persona) ?? null)
  const copy = clone.get(persona) ?? null
  if (!before || !after || copy === null || classOf(before) !== classOf(after)) return null
  const isSignedIn = persona === null || (classOf(before) !== 4 && isToldApart(persona, live))
  if (!isSignedIn) return null
  const differs = (by: ParityDifference['by'], said = shown(copy)) => ({
    ...{ persona, by, live: shown(before), clone: said },
  })
  if (classOf(copy) !== classOf(before)) return differs('status')
  if (before.redirect === after.redirect && copy.redirect !== before.redirect)
    return differs('redirect')
  const nobody = clone.get(null) ?? null
  // Two bodies that were cut short look alike, and prove no loss.
  if (persona === null || copy.body === null || !nobody || nobody.body === null) return null
  return answersAlike(copy, nobody) ? differs('session', `${shown(copy)}, as to nobody`) : null
}

/** Whether the live target answers `persona` otherwise than nobody, whom it answers the same each time. */
function isToldApart(persona: string, live: readonly [PageAnswers, PageAnswers]): boolean {
  const nobody = live.map(answers => answers.get(null) ?? null)
  const [first, second] = nobody
  if (!first || !second || !answersAlike(first, second)) return false
  return live.every(answers => {
    const own = answers.get(persona) ?? null
    return own !== null && !answersAlike(own, first)
  })
}

const differencesOf = (
  page: ParityPage,
  live: readonly [PageAnswers, PageAnswers],
  clone: PageAnswers,
): ParityDifference[] =>
  [null, ...page.personas].flatMap(persona => {
    const found = differenceOf(persona, live, clone)
    return found === null ? [] : [{ path: pathOf(page.path), ...found }]
  })

/** Ask both universes for `pages` and compare. Rejects only when `ask` does: an abort, or a run that was stopped. */
export async function compareForkToLive(
  pages: readonly ParityPage[],
  ask: ParityAsk,
): Promise<ForkParity> {
  const differences: ParityDifference[] = []
  let compared = 0
  for (const page of pages) {
    const before = await askPage(ask, 'live', page)
    const clone = await askPage(ask, 'clone', page)
    const live = [before, await askPage(ask, 'live', page)] as const
    const steady = [...clone].filter(([persona, answer]) => {
      const [first, second] = live.map(answers => answers.get(persona) ?? null)
      return answer !== null && first && second && classOf(first) === classOf(second)
    })
    compared += steady.length
    const found = differencesOf(page, live, clone)
    if (found.length === 0) continue
    const again = differencesOf(page, live, await askPage(ask, 'clone', page))
    differences.push(
      ...found.filter(({ persona, by }) => again.some(d => d.persona === persona && d.by === by)),
    )
  }
  const [first, ...others] = differences
  return first === undefined
    ? { kind: 'no_difference', compared }
    : { kind: 'fork_state_diverged', differences: [first, ...others] }
}

/** The differences as the refusal of every fork of the run names them. */
export const describeDifferences = (differences: readonly ParityDifference[]): string =>
  differences
    .map(
      ({ path, persona, by, live, clone }) =>
        `GET ${path} ${persona === null ? 'signed out' : `as ${persona}`}: ` +
        `live answers ${live}, its first clone ${clone} (${by})`,
    )
    .join('; ')

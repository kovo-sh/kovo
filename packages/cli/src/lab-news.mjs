// @ts-check
// What a command did to labs that it was not about, or could not do: Kovo stopped one that Docker had started together with itself, for
// example. The place that starts Docker finds that out (`runtimeFor`), below every command, so the news waits on the context of the
// command (`createContext`) until its answer is written.
import { emitAgentEnvelope } from './agent-envelope.mjs'

// What a start has to say can be read late, when another start has taken its place. So the type of each warning says, where that is made,
// which of two things it is:
//
//   FoundAgain   how things are. Every later start looks for it itself, so an old one is not passed on: it may be repaired since. A boot and
//                a restore both have to look, at one place (`lab-found-again.mjs`)
//   Happened     what was done, once: a name that changed, data that was filled anew, a lab that stopped. No later start finds it again, so
//                it is passed on as what it was then ({@link tellPast}). `past`: what happened, in a sentence that stays true

/**
 * @template {string} Code
 * @typedef {{ code: Code, message: string, past?: undefined }} FoundAgain
 */
/**
 * @template {string} Code
 * @typedef {{ code: Code, message: string, past: string }} Happened
 */
/** @typedef {FoundAgain<string> | Happened<string>} LabNews */

/** Each fact once. @param {{ labNews: LabNews[] }} ctx @param {LabNews[]} news */
export function tellLabNews(ctx, news) {
  for (const one of news) if (!ctx.labNews.some(({ message }) => message === one.message)) ctx.labNews.push(one)
}

/** What the result of a background job has of it. @param {import('./setup-jobs.mjs').JobResult} result @returns {LabNews[]} */
export const newsOf = result => ('labNews' in result ? result.labNews ?? [] : [])

/**
 * Another start takes the place of this one, or nothing of it is left: of all that it had to say, only what happened is passed on, as
 * something of before. Nor is it said why it failed: that is tried again, and says itself what is wrong then.
 * @param {{ labNews: LabNews[], onNote?: (sentence: string) => void }} ctx `onNote`: takes the sentence into the message of the answer;
 *   without it, it is one of the warnings @param {import('./setup-jobs.mjs').JobResult} result
 */
export function tellPast(ctx, result) {
  const said = (/** @type {string} */ past) => `At the start before: ${past}`
  const warnings = /** @type {LabNews[]} */ ('warnings' in result ? result.warnings ?? [] : [])
  tellLabNews(ctx, [...newsOf(result), ...warnings]
    .flatMap(({ code, past }) => (past === undefined ? [] : [{ code, message: said(past), past }])))
  const past = 'past' in result ? result.past : undefined
  if (past === undefined) return
  if (ctx.onNote) ctx.onNote(said(past))
  else tellLabNews(ctx, [{ code: 'kovo_note', message: said(past), past }])
}

/** What is still to be said; it counts as said from here on. @param {{ labNews: LabNews[] }} ctx @returns {LabNews[]} */
export const takeLabNews = ctx => ctx.labNews.splice(0)

/**
 * The answer of a command with `--json`, with the news in its warnings.
 * @template {{ exitCode: number, warnings: { code: string, message: string }[] }} T
 * @param {{ write: (chunk: string) => unknown, labNews: LabNews[] }} ctx @param {T} envelope
 */
export const emitWithNews = (ctx, envelope) => {
  const more = takeLabNews(ctx).filter(({ message }) => !envelope.warnings.some(warning => warning.message === message))
  const warnings = [...envelope.warnings, ...more].map(({ code, message }) => ({ code, message }))
  return emitAgentEnvelope({ ...envelope, warnings }, { write: ctx.write })
}

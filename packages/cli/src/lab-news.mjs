// @ts-check
// What a command did to labs that it was not about, or could not do: Kovo stopped one that Docker had started together with itself, for
// example. The place that starts Docker finds that out (`runtimeFor`), below every command, so the news waits on the context of the
// command (`createContext`) until its answer is written.
import { emitAgentEnvelope } from './agent-envelope.mjs'

/** @typedef {{ code: string, message: string }} LabNews `lab_stopped`, `lab_may_start`, or what else a job left to say ({@link tellUnsaid}) */

/** Each fact once. @param {{ labNews: LabNews[] }} ctx @param {LabNews[]} news */
export function tellLabNews(ctx, news) {
  for (const one of news) if (!ctx.labNews.some(({ message }) => message === one.message)) ctx.labNews.push(one)
}

/** What the result of a background job has of it. @param {import('./setup-jobs.mjs').JobResult} result @returns {LabNews[]} */
export const newsOf = result => ('labNews' in result ? result.labNews ?? [] : [])

/**
 * Say everything that this end of a job has to tell the user, for who forgets it unread: what the job did to labs, the warnings of a lab
 * that was ready, and the sentence about the start or the sandbox. Why a job failed is not in it: that is tried again, and says itself what
 * is wrong then.
 * @param {{ labNews: LabNews[], onNote?: (sentence: string) => void }} ctx `onNote`: takes the sentence into the message of the answer;
 *   without it, it is one of the warnings @param {import('./setup-jobs.mjs').JobResult} result
 */
export function tellUnsaid(ctx, result) {
  const warnings = 'warnings' in result ? result.warnings ?? [] : []
  tellLabNews(ctx, [...newsOf(result), ...warnings.map(({ code, message }) => ({ code, message }))])
  for (const message of ['note' in result ? result.note : null, 'notice' in result ? result.notice : null]) {
    if (!message) continue
    if (ctx.onNote) ctx.onNote(message)
    else tellLabNews(ctx, [{ code: 'kovo_note', message }])
  }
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
  return emitAgentEnvelope({ ...envelope, warnings: [...envelope.warnings, ...more] }, { write: ctx.write })
}

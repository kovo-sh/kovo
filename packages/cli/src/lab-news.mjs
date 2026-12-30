// @ts-check
// What a command did to labs that it was not about, or could not do: Kovo stopped one that Docker had started together with itself, for
// example. The place that starts Docker finds that out (`runtimeFor`), below every command, so the news waits on the context of the
// command (`createContext`) until its answer is written.
import { emitAgentEnvelope } from './agent-envelope.mjs'

/** @typedef {{ code: 'lab_stopped' | 'lab_may_start', message: string }} LabNews */

/** Each fact once. @param {{ labNews: LabNews[] }} ctx @param {LabNews[]} news */
export function tellLabNews(ctx, news) {
  for (const one of news) if (!ctx.labNews.some(({ message }) => message === one.message)) ctx.labNews.push(one)
}

/**
 * What the result of a background job has of it: `labNews`, or among the warnings of a lab that is ready. An older Kovo wrote neither.
 * @param {import('./setup-jobs.mjs').JobResult} result @returns {LabNews[]}
 */
export function newsOf(result) {
  const told = /** @type {LabNews[]} */ ('labNews' in result ? result.labNews ?? [] : [])
  const warnings = /** @type {{ code: string, message: string }[]} */ ('warnings' in result ? result.warnings ?? [] : [])
  const isNews = /** @type {(one: { code: string, message: string }) => one is LabNews} */ (
    ({ code }) => code === 'lab_stopped' || code === 'lab_may_start')
  return [...told, ...warnings.filter(isNews)]
}

/** What is still to be said; it counts as said from here on. @param {{ labNews: LabNews[] }} ctx @returns {LabNews[]} */
export const takeLabNews = ctx => ctx.labNews.splice(0)

/**
 * The answer of a command with `--json`, with the news in its warnings.
 * @template {{ exitCode: number, warnings: { code: string, message: string }[] }} T
 * @param {{ write: (chunk: string) => unknown, labNews: LabNews[] }} ctx @param {T} envelope
 */
export const emitWithNews = (ctx, envelope) =>
  emitAgentEnvelope({ ...envelope, warnings: [...envelope.warnings, ...takeLabNews(ctx)] }, { write: ctx.write })

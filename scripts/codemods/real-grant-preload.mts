/**
 * Loaded into every test process that `real-grant.mts` starts (`--import`). It hands node the text of a trial for a file, so a
 * trial never touches the working tree, and it gives a trial `compareGrants`: a grant that answers as the real one does and
 * notes each question to which the copy had another answer.
 */
import { appendFileSync, readFileSync } from 'node:fs'
import { registerHooks } from 'node:module'

export interface TrialFile {
  /** File URL to text. */
  readonly texts: Readonly<Record<string, string>>
  readonly differencesPath: string
}

const trialPath = process.env.REAL_GRANT_TRIAL
if (trialPath !== undefined) {
  const { texts, differencesPath } = JSON.parse(readFileSync(trialPath, 'utf8')) as TrialFile
  registerHooks({
    load(url, context, nextLoad) {
      const loaded = nextLoad(url, context)
      const text = texts[url.split('?')[0] ?? url]
      return text === undefined ? loaded : { ...loaded, source: text }
    },
  })

  type Members = Record<string, unknown>
  const isRecord = (v: unknown): v is Members => typeof v === 'object' && v !== null
  const text = (v: unknown): string =>
    v instanceof Map
      ? `accounts ${JSON.stringify([...v.keys()])}`
      : (JSON.stringify(v) ?? 'undefined')
  /** Whether `real` says everything `copy` says. The id of a run is drawn by the store: it is no answer. */
  const says = (real: unknown, copy: unknown): boolean => {
    if (copy instanceof Map) return text(real) === text(copy)
    if (Array.isArray(copy) || !isRecord(copy)) return text(real) === text(copy)
    return Object.keys(copy).every(
      key => key === 'runId' || (isRecord(real) && says(real[key], copy[key])),
    )
  }
  const note = (question: string, copy: unknown, real: unknown): void =>
    appendFileSync(
      differencesPath,
      `${JSON.stringify({ question, copy: text(copy), real: text(real) })}\n`,
    )
  const answerOf = (ask: () => unknown): unknown => {
    try {
      return ask()
    } catch (err) {
      return `throws ${String(err)}`
    }
  }

  Object.assign(globalThis, {
    compareGrants: (real: Members, copy: Members): Members => {
      const grant: Members = Object.defineProperties({}, Object.getOwnPropertyDescriptors(real))
      for (const [name, stated] of Object.entries(copy)) {
        if (typeof stated !== 'function') {
          // A member stated as `undefined` is one that the copy left out. One that nobody reads answers nothing.
          if (stated === undefined || says(real[name], stated)) continue
          const get = (): unknown => {
            note(name, stated, real[name])
            return real[name]
          }
          Object.defineProperty(grant, name, { get, enumerable: true, configurable: true })
          continue
        }
        const own = real[name]
        // `audit` answers nothing: what it was told is read from the events of the run.
        if (name === 'audit' || typeof own !== 'function') continue
        grant[name] = (...args: unknown[]) => {
          const answer: unknown = own.apply(real, args)
          const copied = answerOf(() => stated(...args))
          if (!says(answer, copied)) note(`${name}(${args.map(text).join(', ')})`, copied, answer)
          return answer
        }
      }
      return grant
    },
  })
}

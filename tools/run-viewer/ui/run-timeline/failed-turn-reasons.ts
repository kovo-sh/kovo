/** What a row says when something under it failed and the row itself did not, and why a turn's commands failed, in plain words. */
import type { FailedTurn } from '../../../../src/actions/run-timeline.ts'
import { plural } from '../../../../src/components/run/format.ts'
import type { RowStatus } from './model.ts'

/** The one place for these words: an agent and the loop have turns, every other row has steps. */
export const SOME_TURNS_FAILED: RowStatus = { tone: 'has_failure', label: 'some turns failed' }
export const SOME_STEPS_FAILED: RowStatus = { tone: 'has_failure', label: 'some steps failed' }

export const failedTurnsText = (count: number): string => plural(count, 'failed turn')

type Failure = FailedTurn['failures'][number]
const TOOK_TOO_LONG = 'Took too long'
/** How the hosts' own messages say that time ran out. */
const TIMEOUT = /time(d[ -]?|-)?out/i

/** By the error's code. A code that is not here is shown as it is. */
const CAUSES: Readonly<Record<string, string | ((failure: Failure) => string)>> = {
  sandbox_api_misuse: 'Used Kovo’s proof tools the wrong way',
  BROKER_DENIED: 'Kovo blocked the request',
  script_error: 'The proof script had an error',
  sandbox_timeout: TOOK_TOO_LONG,
  transport_error: ({ message }) =>
    TIMEOUT.test(message) ? TOOK_TOO_LONG : 'The connection failed',
  oracle_not_routable: 'Asked for a check Kovo could not match',
  persona_reserved_for_prove: 'Used a login kept for proofs',
  fork_unavailable: 'A separate copy of the app was not available',
}

export interface FailureCause {
  readonly text: string
  /** The code behind the words, or that there are no words for it. */
  readonly note: string
}

export function causeOf(failure: Failure): FailureCause {
  const { code } = failure
  const known = Object.hasOwn(CAUSES, code) ? CAUSES[code] : undefined
  if (known === undefined) return { text: code, note: 'unclassified' }
  return { text: typeof known === 'string' ? known : known(failure), note: code }
}

/** What one line of the failed-turns list says. */
export interface FailedTurnLine {
  /** Null when a single command failed: its cause says enough. */
  readonly count: string | null
  /** Each cause once, in the order they first came up. */
  readonly causes: readonly FailureCause[]
}

export function failedTurnLine({ failures }: Pick<FailedTurn, 'failures'>): FailedTurnLine {
  const causes = new Map(
    failures.map(causeOf).map(cause => [JSON.stringify([cause.text, cause.note]), cause]),
  )
  return {
    count: failures.length > 1 ? `${failures.length} commands failed` : null,
    causes: [...causes.values()],
  }
}

/** What a mark on an agent's bar says: the line without its codes. */
export const markTitle = (name: string, { count, causes }: FailedTurnLine): string =>
  [name, ...(count === null ? [] : [count]), causes.map(({ text }) => text).join(', ')].join(': ')

export const lineText = ({ count, causes }: FailedTurnLine): string =>
  [
    ...(count === null ? [] : [count]),
    causes.map(({ text, note }) => `${text} (${note})`).join(', '),
  ].join(': ')

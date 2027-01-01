/**
 * What a complete run lost: how many of its proof attempts never got a fair try, by cause, and how many of them in a row at its
 * end. A script mistake and a refusal by the kernel are no losses. The run adds up its attempts as they end (`ProofAttempts`);
 * its end keeps the account (`UnfinishedChecks`).
 */
import { assertNever } from './run-status.ts'

/** The causes, as `endOfAttempt` tells them apart, with what a person reads. */
const BECAUSE = {
  originOutage: 'the target stopped answering',
  throttled: 'the target limited the number of requests',
  timeLimit: 'they ran out of time',
  envFailure: 'the test environment or the connection to the target failed',
  scanEnding: 'the scan was ending',
} as const
type LossCause = keyof typeof BECAUSE
export type AttemptEnd = LossCause | 'fairTry'
type Losses = Readonly<Record<LossCause, number>>
const lossesOf = (count: (cause: LossCause) => number): Losses => ({
  originOutage: count('originOutage'),
  throttled: count('throttled'),
  timeLimit: count('timeLimit'),
  envFailure: count('envFailure'),
  scanEnding: count('scanEnding'),
})
export const NO_LOSSES = lossesOf(() => 0)
const CAUSES = ['originOutage', 'throttled', 'timeLimit', 'envFailure', 'scanEnding'] as const

/** `atEnd`: the losses after the last attempt that got a fair try. */
type Counts = { readonly checks: number; readonly atEnd: Losses } & Losses
/** `not_recorded`: the run began in an older version. It never means that nothing was lost. */
export type UnfinishedChecks =
  | { readonly kind: 'not_recorded' }
  | { readonly kind: 'none' }
  | ({ readonly kind: 'some' } & Counts)
export type ProofAttempts =
  | { readonly kind: 'not_recorded' }
  | ({ readonly kind: 'counted' } & Counts)

export const NOT_RECORDED = { kind: 'not_recorded' } as const
export const NO_ATTEMPTS: ProofAttempts = {
  ...{ kind: 'counted', checks: 0, ...NO_LOSSES, atEnd: NO_LOSSES },
}

const lostIn = (losses: Losses): number => CAUSES.reduce((sum, cause) => sum + losses[cause], 0)

export function accountOf(attempts: ProofAttempts): UnfinishedChecks {
  if (attempts.kind === 'not_recorded') return NOT_RECORDED
  return lostIn(attempts) === 0 ? { kind: 'none' } : { ...attempts, kind: 'some' }
}

/** Reads a stored account, or throws: counts that do not add up are never shown. */
export function readUnfinishedChecks(raw: unknown): UnfinishedChecks {
  const at = (from: unknown, name: string): unknown =>
    typeof from === 'object' && from !== null ? Reflect.get(from, name) : undefined
  const count = (from: unknown, name: string): number => {
    const value = at(from, name)
    if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value
    throw new Error(`Not a count of checks: ${name} in ${JSON.stringify(raw)}`)
  }
  const kind = at(raw, 'kind')
  if (kind === 'not_recorded' || kind === 'none') return { kind }
  if (kind !== 'some') throw new Error(`Not an account of lost checks: ${JSON.stringify(raw)}`)
  const last = at(raw, 'atEnd')
  const atEnd = lossesOf(cause => count(last, cause))
  const counts = { checks: count(raw, 'checks'), ...lossesOf(cause => count(raw, cause)), atEnd }
  const lost = lostIn(counts)
  if (lost === 0 || lost > counts.checks || CAUSES.some(cause => atEnd[cause] > counts[cause]))
    throw new Error(`Lost checks that do not add up: ${JSON.stringify(raw)}`)
  return { kind, ...counts }
}

/** `completed` is the word of an older version. */
type EndedRun = { readonly status: string; readonly unfinishedChecks: UnfinishedChecks }
const isComplete = ({ status }: EndedRun): boolean =>
  status === 'complete' || status === 'completed'

/** The account for an export. Only a complete run has one. */
export const exportedAccountOf = (run: EndedRun): { unfinishedChecks?: UnfinishedChecks } =>
  isComplete(run) ? { unfinishedChecks: run.unfinishedChecks } : {}

/** ` because …` for one cause, else `: 2 because …, 1 because …`. */
function whyOf(losses: Losses): string {
  const because = CAUSES.filter(cause => losses[cause] > 0).map(cause => {
    const one = cause === 'timeLimit' && losses[cause] === 1
    return { count: losses[cause], why: `because ${one ? 'it ran out of time' : BECAUSE[cause]}` }
  })
  return because.length === 1
    ? ` ${because.map(({ why }) => why).join('')}`
    : `: ${because.map(({ count, why }) => `${count} ${why}`).join(', ')}`
}

/**
 * The warning about a run that ended in lost attempts: nothing after them got a fair try. `null`: it did not, or only its own
 * end cut them, as it may in any run.
 */
export function endedInLossesNote(run: EndedRun): string | null {
  const account = run.unfinishedChecks
  if (!isComplete(run) || account.kind !== 'some') return null
  const { checks, atEnd } = account
  const last = lostIn(atEnd)
  if (last === atEnd.scanEnding) return null
  const which = last === 1 ? 'The last' : `The last ${last}`
  const attempts = checks === 1 ? 'The only proof attempt' : `${which} of ${checks} proof attempts`
  return `${attempts} could not be finished${whyOf(atEnd)}. Kovo may have missed problems.`
}

/** What the report says about the lost attempts of a run. `null`: there is nothing to say. */
export function unfinishedNote(run: EndedRun): string | null {
  const account = run.unfinishedChecks
  if (!isComplete(run)) return null
  switch (account.kind) {
    case 'none':
      return null
    case 'not_recorded':
      return 'This run began in an older version of Kovo, which did not record whether all of its checks could be finished.'
    case 'some': {
      const lost = lostIn(account)
      const cut = `${lost} of ${account.checks} proof attempts ${lost === 1 ? 'was' : 'were'} cut off`
      const wentOn = lostIn(account.atEnd) === 0 ? ' Kovo went on afterwards.' : ''
      return endedInLossesNote(run) ?? `${cut}${whyOf(account)}.${wentOn}`
    }
    default:
      return assertNever(account, 'Unhandled account of lost checks')
  }
}

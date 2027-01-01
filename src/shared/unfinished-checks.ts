/**
 * What a complete run lost: how many of its proof attempts never got a fair try, by cause. A script mistake and a refusal by the
 * kernel are no losses. The run adds up its attempts as they end (`ProofAttempts`); its end keeps the account (`UnfinishedChecks`).
 */
import { assertNever } from './run-status.ts'

/** The causes, as `attemptDispositionOf` tells them apart, with what a person reads. */
const BECAUSE = {
  originOutage: 'the target stopped answering',
  throttled: 'the target limited the number of requests',
  envFailure: 'the test environment or the connection to the target failed',
} as const
export type LossCause = keyof typeof BECAUSE
const CAUSES = ['originOutage', 'throttled', 'envFailure'] as const satisfies readonly LossCause[]

type Counts = { readonly checks: number } & Readonly<Record<LossCause, number>>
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
  ...{ kind: 'counted', checks: 0, originOutage: 0, throttled: 0, envFailure: 0 },
}

const lostIn = (counts: Counts): number => CAUSES.reduce((sum, cause) => sum + counts[cause], 0)

export function accountOf(attempts: ProofAttempts): UnfinishedChecks {
  if (attempts.kind === 'not_recorded') return NOT_RECORDED
  const { checks, originOutage, throttled, envFailure } = attempts
  return lostIn(attempts) === 0
    ? { kind: 'none' }
    : { kind: 'some', checks, originOutage, throttled, envFailure }
}

/** Reads a stored account, or throws: counts that do not add up are never shown. */
export function readUnfinishedChecks(raw: unknown): UnfinishedChecks {
  const at = (name: string): unknown =>
    typeof raw === 'object' && raw !== null ? Reflect.get(raw, name) : undefined
  const count = (name: string): number => {
    const value = at(name)
    if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value
    throw new Error(`Not a count of checks: ${name} in ${JSON.stringify(raw)}`)
  }
  const kind = at('kind')
  if (kind === 'not_recorded' || kind === 'none') return { kind }
  if (kind !== 'some') throw new Error(`Not an account of lost checks: ${JSON.stringify(raw)}`)
  const counts = {
    checks: count('checks'),
    originOutage: count('originOutage'),
    throttled: count('throttled'),
    envFailure: count('envFailure'),
  }
  const lost = lostIn(counts)
  if (lost === 0 || lost > counts.checks)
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

/** What a person reads about the lost checks of a run. `null`: there is nothing to say. */
export function unfinishedNote(run: EndedRun): string | null {
  const account = run.unfinishedChecks
  if (!isComplete(run)) return null
  switch (account.kind) {
    case 'none':
      return null
    case 'not_recorded':
      return 'This run began in an older version of Kovo, which did not record whether all of its checks could be finished.'
    case 'some': {
      const causes = CAUSES.filter(cause => account[cause] > 0)
      const why =
        causes.length === 1
          ? ` because ${causes.map(cause => BECAUSE[cause]).join('')}`
          : `: ${causes.map(cause => `${account[cause]} because ${BECAUSE[cause]}`).join(', ')}`
      const all = `${account.checks} ${account.checks === 1 ? 'check' : 'checks'}`
      return `${lostIn(account)} of ${all} could not be finished${why}. Results for these parts may be missing.`
    }
    default:
      return assertNever(account, 'Unhandled account of lost checks')
  }
}

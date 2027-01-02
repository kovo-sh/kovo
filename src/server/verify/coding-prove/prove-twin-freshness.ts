/**
 * PGI W0-5 twin freshness attestation (`layer: verify`, host custody only; the C59 `self_role_grant` kernel judges).
 * The twin `P'` of a self-grant round is fresh only by the run fact log, never by its persona custody alone: it is
 * authenticated, has no open prior-run grant epoch on the origin, sent nothing outside this round, and no other
 * actor's possibly writing exchange names one of its identity tokens (persona, custody id, and its DB self identity
 * read on the wire) in its path, query, body or non-credential headers. A safe method carrying a method-override
 * carrier (`_method` on the query / body, an `X-HTTP-Method-Override`-family header, an unscannable body) may have
 * written. Every refutation cites its exchange; every gap is `unattested` (fail closed, never a guessed `fresh`).
 *
 * The log is read per universe ({@link twinRunLogOf}): what ran on the live target or on another fork never touched the
 * state of a round sealed on its own fresh fork. A round on the shared origin reads the whole run.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { detectMethodOverride } from '../../core/scope/policy-method-override.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { PriorGrantEpochFact } from '../../kernel/support/prior-grant-epoch.ts'
import { sealForkIsolationAttestation, type ForkIsolationFacts } from './prove-fork-isolation.ts'
import { originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'
import type {
  TwinFreshnessAttestation,
  TwinSelfIdentityRead,
} from './prove-self-grant-settlement.ts'

/** The run fact log's view of one exchange the attestation reads (host-ordered by the caller). */
export type TwinRunLogExchange = Pick<
  HostExchangeFact,
  'exchangeId' | 'actor' | 'method' | 'pathAndQuery' | 'requestHeaders' | 'rawRequestBody'
>

/** Every host fact the twin's freshness is attested from. */
export interface TwinFreshnessFacts {
  readonly twin: {
    readonly persona: string
    readonly authenticated: boolean
    /** The persona's host custody id (`personaInfoOf(...).id`). */
    readonly custodyId: string
  }
  /** The origin's open prior-run grant epochs (`priorRunGrantEpochFacts`). */
  readonly openEpochs: readonly PriorGrantEpochFact[]
  /** The run fact log in host order, as {@link twinRunLogOf} scopes it (`null`: no run fact log is bound, the twin is unattested). */
  readonly runLog: readonly TwinRunLogExchange[] | null
  /** This round's recorded exchanges (an in-round exchange at or after the twin's probe is never read). */
  readonly round: readonly { readonly exchangeId: string; readonly seq: number }[]
  readonly twinProbeSeq: number
  /** The twin's DB self identity read on the wire (`null`: the read was not served, so unattested). */
  readonly selfIdentity: TwinSelfIdentityRead | null
}

/** Live counter: a round's twin freshness was read off its own sealed fork, not the whole run. */
const TWIN_LOG_FORK_SCOPED = 'coding_prove.self_grant.twin_freshness_fork_scoped'

/**
 * The run-log exchanges that may have touched the state `round` ran on. Only a round whose whole wire is sealed on one
 * fresh fork leaves any out: those the dispatch ledger attests reached another universe. An exchange no dispatch covers
 * stays in, and so does the whole run for a round that is live, on twins or unsealed.
 */
export function twinRunLogOf(
  factLog: HostFactLog,
  round: ForkIsolationFacts,
  onCounter: ((name: string) => void) | undefined,
): readonly TwinRunLogExchange[] {
  const log = factLog.orderedExchanges()
  const fork = sealForkIsolationAttestation(round)
  if (fork.kind === 'refused') return log
  onCounter?.(TWIN_LOG_FORK_SCOPED)
  const dispatches = originDispatchLedgerOf(factLog)
  const own = { kind: 'only', ids: new Set([fork.forkId]) } as const
  return log.filter(x => dispatches.mayReach(x, own))
}

type UnfreshReason = Extract<TwinFreshnessAttestation, { kind: 'unfresh' }>['reason']

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()
// @syntactic-regex: lexer `[a-z0-9]` ASCII alnum whole-token boundary charset — not a semantic classifier
const isTokenChar = (ch: string | undefined): boolean => ch !== undefined && /[a-z0-9]/.test(ch)

/** Whether `text` names `token` (lowercase) as a whole identifier token (never inside a longer token). */
function namesToken(text: string, token: string): boolean {
  if (token.length === 0) return false
  const t = text.toLowerCase()
  for (let at = t.indexOf(token); at !== -1; at = t.indexOf(token, at + 1))
    if (!isTokenChar(t[at - 1]) && !isTokenChar(t[at + token.length])) return true
  return false
}

/** A write method, or a safe method whose verb a method-override carrier (or an unscannable body) makes unknowable. */
export const mayWrite = (f: TwinRunLogExchange): boolean =>
  !isReplaySafeReadMethod(f.method) ||
  // systemic-7f3a7c1298: an unrecorded header plane may carry a method-override carrier.
  f.requestHeaders === null ||
  detectMethodOverride({
    method: f.method,
    pathAndQuery: f.pathAndQuery,
    headers: f.requestHeaders,
    body: f.rawRequestBody,
  }).hasOverrideRisk

/** The request planes a foreign write could name the twin on: path + query, body, non-credential headers. */
function requestText(f: TwinRunLogExchange): string | null {
  if (f.requestHeaders === null) return null
  const headers = Object.entries(f.requestHeaders).filter(
    ([k]) => !CREDENTIAL_HEADERS.has(k.trim().toLowerCase()),
  )
  return `${f.pathAndQuery}\n${f.rawRequestBody ?? ''}\n${JSON.stringify(headers)}`
}

/** The host's typed freshness attestation of the twin `P'` for this round. */
export function attestTwinFreshness(f: TwinFreshnessFacts): TwinFreshnessAttestation {
  const persona = norm(f.twin.persona)
  if (!f.twin.authenticated) return { kind: 'unattested', reason: 'twin_unauthenticated' }
  if (f.runLog === null) return { kind: 'unattested', reason: 'run_fact_log_unbound' }
  const epoch = f.openEpochs.find(e => norm(e.principal) === persona)
  if (epoch)
    return { kind: 'unfresh', reason: 'open_grant_epoch', citingExchangeId: epoch.grantExchangeId }
  if (f.selfIdentity === null) return { kind: 'unattested', reason: 'twin_self_identity_unread' }
  const unfresh = (reason: UnfreshReason, citingExchangeId: string): TwinFreshnessAttestation => ({
    kind: 'unfresh',
    reason,
    citingExchangeId,
  })
  const round = new Map(f.round.map(e => [e.exchangeId, e.seq]))
  const tokens = [...new Set([persona, norm(f.twin.custodyId), norm(f.selfIdentity.value)])]
  for (const x of f.runLog) {
    const seq = round.get(x.exchangeId)
    if (seq !== undefined && seq >= f.twinProbeSeq) continue
    const byTwin = norm(x.actor) === persona
    if (seq === undefined && byTwin) return unfresh('prior_run_activity', x.exchangeId)
    if (byTwin || !mayWrite(x)) continue
    const text = requestText(x)
    // An unrecorded header plane may name the twin (fail closed: unfresh).
    if (text === null || tokens.some(t => namesToken(text, t)))
      return unfresh(
        seq === undefined ? 'prior_foreign_write_names_twin' : 'in_round_foreign_write_names_twin',
        x.exchangeId,
      )
  }
  return { kind: 'fresh', selfIdentity: f.selfIdentity }
}

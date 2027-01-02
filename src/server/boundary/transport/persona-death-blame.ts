/**
 * Blame of a confirmed persona death (split from `persona-auth-custody.ts`): which accepted mutation is quarantined for
 * the run. The suspects themselves are recorded by the custody and by `persona-death-attribution.ts`.
 */
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import { type LoginFacts, type Suspect, suspectOf } from './login-machine.ts'
import type {
  CustodyHost,
  LivenessTemplate,
  SessionConcurrencyMode,
} from './persona-custody-host.ts'
import type { PersonaDeathAttribution } from './persona-death-attribution.ts'

/** The custody's stores the blame uses: it takes suspects, reads the clocks, and only adds to the quarantine. */
interface DeathBlameStores {
  /** The login that died. */
  readonly login: LoginFacts
  /** `suspect` was heard: its account's login keeps it no longer. */
  readonly heard: (suspect: Suspect) => void
  /** `runKey\0origin` keys. */
  readonly originSuspects: Pick<Map<string, Suspect>, 'get' | 'delete'>
  readonly lastOkSentAt: Pick<ReadonlyMap<string, number>, 'get'>
  readonly siblingMintAt: Pick<ReadonlyMap<string, number>, 'get'>
  readonly concurrency: Pick<ReadonlyMap<string, SessionConcurrencyMode>, 'get'>
  readonly quarantined: Pick<Set<string>, 'add'>
  readonly attribution: Pick<
    PersonaDeathAttribution,
    'takeCredentialKill' | 'quarantineSharedRoute' | 'credentialDied'
  >
}

/**
 * Blame the confirmed death of `x`'s persona on the newest suspect of its login: what cleared its cookie, its own newest
 * accepted mutation, or one after the login began and after its last success by any persona on the same origin. A
 * single-session persona whose sibling re-minted after that mutation was evicted by the re-mint, not bricked by the
 * mutation (no quarantine). A header-carried credential (no cookie kill) also blames its tenancy scope's newest `2xx` mutation, quarantined for every shared persona of the run.
 */
export function quarantineSuspect(
  s: DeathBlameStores,
  x: CustodyExchange,
  liveness: LivenessTemplate,
  host: CustodyHost,
): void {
  const pk = x.personaKey
  const loginAt = s.login.since
  const own = suspectOf(s.login, 'write')
  const lastOk = s.lastOkSentAt.get(pk) ?? Number.NEGATIVE_INFINITY
  const onOrigin = s.originSuspects.get(`${x.runKey}\0${x.origin}`)
  const isCross = onOrigin && onOrigin.personaKey !== pk && onOrigin.at > Math.max(lastOk, loginAt)
  const cross = isCross ? onOrigin : null
  const killer = suspectOf(s.login, 'cookie')
  const revoker = killer ? null : s.attribution.takeCredentialKill(x, lastOk, loginAt)
  const suspect = killer ?? (own && (!cross || own.at >= cross.at) ? own : cross) ?? revoker
  if (!suspect) return
  if ('by' in suspect) s.heard(suspect)
  if (onOrigin === suspect) s.originSuspects.delete(`${x.runKey}\0${x.origin}`)
  const siblingMint = s.siblingMintAt.get(pk) ?? -1
  const evicted = (at: number) =>
    s.concurrency.get(pk)?.kind === 'single_session' && siblingMint >= at
  if (evicted(suspect.at)) {
    host.event(
      'broker.persona_session_evicted_by_sibling_mint',
      `Persona "${x.handle}" single-session login was evicted by a sibling re-mint; no mutation quarantined.`,
      { persona: x.handle, method: suspect.method, template: suspect.template },
    )
    return
  }
  s.quarantined.add(`${suspect.personaKey}\0${suspect.method}\0${suspect.template}`)
  if (killer) s.attribution.quarantineSharedRoute(x.runKey, x.handle, killer, host)
  const dead = { handle: x.handle, livenessTemplate: liveness.template }
  if (revoker && !evicted(revoker.at)) s.attribution.credentialDied(x.runKey, dead, revoker, host)
  host.event(
    'broker.session_self_brick_quarantined',
    `Persona "${x.handle}" session died after ${suspect.method} ${suspect.template}; quarantined for this run.`,
    {
      persona: x.handle,
      blamedPersona: suspect.handle,
      method: suspect.method,
      template: suspect.template,
      cause: killer ? `session_cookie_${killer.effect}` : 'mutation',
    },
  )
}

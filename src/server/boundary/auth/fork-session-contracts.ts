/**
 * Which runs' forks lose the persona sessions of the target they clone (`layer: boundary`).
 *
 * A fork copies the target's databases, not what its app keeps in memory or on its own rootfs. When a session lives
 * there, every fork of one frozen `S_0` answers the canonical cookie with a login bounce. {@link ForkLoginLatches}
 * holds one status per `(run, S_0, persona)` ({@link ForkSessionCarryStatus}), and a sibling fork signs the persona in
 * before its first hop when that status says the clones lost the session and a login replaces it.
 *
 * A loss is learned from a comparison with the signed-out answer, or from a bounced request that the
 * first login on the fork is not bounced from; a page that bounces either way teaches nothing. Nobody signs in for a hop whose rejection is the
 * probe's own evidence ({@link expectsSessionEnd}). The status is never a gate: a `lost` one voids the answers as evidence
 * and stops no hop, and a hop whose login failed rides the clone's copy of the shared session.
 */
import { defineContract, invariant, maskedFact } from '../../core/contracts/index.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { SessionExpirySignal } from './session-liveness.ts'

/** A fork bounced the persona to its login and no login on that fork replaced the session. */
const LOGIN_BOUNCE_UNHEALED = defineContract(
  'boundary.auth.fork_login_bounce_unhealed',
  'diagnostic',
)

/**
 * Whether the clones of one `S_0` hold a persona's session. `signed_out_differential`: they do not, and a login on each
 * fork may replace it. `unisolatable_static_persona`: the persona has no login to replay. `fork_login_failed`: it has one,
 * and it failed. `undecided`: no answer so far proves either.
 */
export type ForkSessionCarryStatus =
  | { readonly kind: 'carried' }
  | {
      readonly kind: 'lost'
      readonly reason:
        | 'signed_out_differential'
        | 'unisolatable_static_persona'
        | 'fork_login_failed'
    }
  | { readonly kind: 'undecided' }

/** Whose carry status is held, and the fork an event is about. The live target has no key. */
export interface ForkCarryKey {
  readonly runId: string
  /** `null`: the fork's `S_0` is unattested, so it speaks for itself alone and teaches its siblings nothing. */
  readonly s0Epoch: RuntimeForkDial['s0Epoch']
  readonly personaHandle: string
  readonly forkId: string
}

/** One settled change of a carry status (`prior`: `null` when nothing was recorded). */
export interface ForkCarryChange {
  readonly prior: ForkSessionCarryStatus | null
  readonly status: ForkSessionCarryStatus
}

/** A `GET` a persona's shared session was answered on a fork. */
export interface ForkVisitedPage {
  readonly template: string
  readonly pathAndQuery: string
}

/** What a fork answered a request of the shared session that its first login on that fork then repeats. */
export interface ForkBounce {
  readonly kind: 'first_on_fork'
  readonly status: number
  readonly reason: SessionExpirySignal['reason']
}

interface HeldCarry {
  status: ForkSessionCarryStatus | null
  /** The pages already compared: each is asked once. */
  readonly judged: Set<string>
  /** Forks the shared session wrote on: what it is answered there may be its own doing, so nothing is judged there. */
  readonly touched: Set<string>
  /** Forks a write was redirected on: a sign-out and a write refused to nobody signed in are answered alike. */
  readonly redirected: Set<string>
  /**
   * The latest pages that did not turn the shared session away: on a fork it had not written on yet, and on one it had. A
   * page served after a sign-out may be a signed-out one, so it never replaces one served before.
   */
  readonly visited: { untouched: ForkVisitedPage | null; touched: ForkVisitedPage | null }
  /** The comparison under way (never rejects). */
  asking: Promise<void> | null
}

/** What a caller declared about the session its hop rides. */
export interface SessionIntent {
  readonly authMutation?: unknown
  readonly disableAutoReauth?: boolean
  readonly allowSessionDestructive?: boolean
}

/** Whether the hop tests its own credential (a mutated or revoked one): its rejection must never be healed. */
export const expectsSessionEnd = (req: SessionIntent): boolean =>
  Boolean(req.authMutation) ||
  req.disableAutoReauth === true ||
  req.allowSessionDestructive === true

/** What the forks of one broker's runs showed of the persona sessions they cloned. */
export class ForkLoginLatches {
  readonly #carryByRun = new Map<string, Map<string, HeldCarry>>()

  carryOf(key: ForkCarryKey): ForkSessionCarryStatus {
    return this.#carryByRun.get(key.runId)?.get(carryId(key))?.status ?? { kind: 'undecided' }
  }

  /** Record `status`; `null` when it changes nothing. A proven `carried` is final, and doubt never replaces a verdict. */
  settleCarry(key: ForkCarryKey, status: ForkSessionCarryStatus): ForkCarryChange | null {
    const held = this.#held(key)
    const prior = held.status
    if (prior?.kind === 'carried' || (prior !== null && status.kind === 'undecided')) return null
    if (prior?.kind === 'lost' && status.kind === 'lost' && prior.reason === status.reason)
      return null
    held.status = status
    return { prior, status }
  }

  /**
   * Compare `page` once and record what `ask` found (`null`: no answer, so it is asked again later). One comparison runs
   * at a time: a concurrent hop waits for it, so none of its answers slips by before the status is known.
   */
  async checkOnce(
    key: ForkCarryKey,
    page: string,
    ask: () => Promise<ForkSessionCarryStatus | null>,
  ): Promise<ForkCarryChange | null> {
    const held = this.#held(key)
    while (held.asking !== null) await held.asking
    if (held.status?.kind === 'carried' || held.judged.has(page)) return null
    const { promise, resolve } = Promise.withResolvers<void>()
    held.asking = promise
    try {
      const found = await ask()
      if (found === null) return null
      held.judged.add(page)
      return this.settleCarry(key, found)
    } finally {
      held.asking = null
      resolve()
    }
  }

  /** The shared session wrote on the key's fork, or was declared to end there. */
  noteTouched(key: ForkCarryKey): void {
    this.#held(key).touched.add(key.forkId)
  }

  /** A write of the shared session was redirected on the key's fork: it may have ended the session, or found none. */
  noteRedirectedWrite(key: ForkCarryKey): void {
    this.#held(key).redirected.add(key.forkId)
  }

  /** Whether the shared session ended or may have ended on the key's fork: a loss there says nothing of its siblings. */
  isTouched(key: ForkCarryKey): boolean {
    return this.#held(key).touched.has(key.forkId) || this.onlyRedirected(key)
  }

  /** Whether redirected writes are all that says the key's fork ever held the session. */
  onlyRedirected(key: ForkCarryKey): boolean {
    const { touched, redirected } = this.#held(key)
    return redirected.has(key.forkId) && !touched.has(key.forkId)
  }

  noteVisited(key: ForkCarryKey, page: ForkVisitedPage): void {
    this.#held(key).visited[this.isTouched(key) ? 'touched' : 'untouched'] = page
  }

  visitedPages(key: ForkCarryKey): readonly ForkVisitedPage[] {
    const { untouched, touched } = this.#held(key).visited
    return [untouched, touched].filter(page => page !== null)
  }

  #held(key: ForkCarryKey): HeldCarry {
    const run = this.#carryByRun.get(key.runId) ?? new Map<string, HeldCarry>()
    this.#carryByRun.set(key.runId, run)
    const id = carryId(key)
    const held = run.get(id) ?? {
      ...{ status: null, visited: { untouched: null, touched: null }, asking: null },
      ...{ judged: new Set<string>(), touched: new Set<string>(), redirected: new Set<string>() },
    }
    run.set(id, held)
    return held
  }

  /** Whether `req` signs in to its fork before it is sent: the clones lost the session, and a login replaces it. */
  requiresLogin(key: ForkCarryKey, req: SessionIntent): boolean {
    if (key.s0Epoch === null || expectsSessionEnd(req)) return false
    const status = this.carryOf(key)
    return status.kind === 'lost' && status.reason === 'signed_out_differential'
  }

  disposeRun(runId: string): void {
    this.#carryByRun.delete(runId)
  }
}

/** The fork a login signed in to, as far as its sibling clones go. */
export type CloneLineage = Pick<RuntimeForkDial, 'forkId' | 'templateId'>

/**
 * Whether two logins landed on different clones of ONE VM template: both then drew their session id from the same
 * pre-snapshot seed, so an equal credential is no reuse. Never one fork twice, never two boots of their own.
 */
export const onSiblingClones = (a: CloneLineage, b: CloneLineage): boolean =>
  a.templateId !== null && a.templateId === b.templateId && a.forkId !== b.forkId

const carryId = ({ s0Epoch, forkId, personaHandle }: ForkCarryKey): string =>
  JSON.stringify([s0Epoch === null ? ['fork', forkId] : ['s0', s0Epoch], personaHandle])

/** Check one settled fork login: `latched` when the latch asked for it, else a bounce with its `status` did. */
export function noteForkLogin(login: {
  readonly healed: boolean
  readonly latched: boolean
  readonly status: number | null
  readonly error: string | null
}): void {
  const { healed, latched, status, error } = login
  invariant(LOGIN_BOUNCE_UNHEALED, healed, {
    latched,
    status,
    error: error === null ? null : maskedFact(error),
  })
}

/** Whether the expiry says the clone never held the session: one the fork's own wire ended was there to end. */
export const lostInClone = (signal: SessionExpirySignal): boolean =>
  signal.expired && signal.reason !== 'session_end_wire'

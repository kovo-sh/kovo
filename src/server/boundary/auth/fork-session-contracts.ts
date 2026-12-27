/**
 * Which runs' forks lose the persona sessions of the target they clone (`layer: boundary`).
 *
 * A fork copies the target's databases, not what its app keeps in memory or on its own rootfs. When a session lives
 * there, every fork of one frozen `S_0` answers the canonical cookie with a login bounce. {@link ForkLoginLatches}
 * remembers that per `(run, S_0, persona)`, so a sibling fork signs the persona in before its first hop.
 *
 * It is learned only from a bounce the host healed by a login on the fork itself, and never signs in for a hop whose
 * rejection is the probe's own evidence ({@link expectsSessionEnd}). A failed login releases it: that hop rides the
 * clone's copy of the shared session, exactly as if nothing had been learned.
 */
import { defineContract, invariant, maskedFact } from '../../core/contracts/index.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { SessionExpirySignal } from './session-liveness.ts'

/** A fork bounced the persona to its login and no login on that fork replaced the session. */
const LOGIN_BOUNCE_UNHEALED = defineContract(
  'boundary.auth.fork_login_bounce_unhealed',
  'diagnostic',
)

export interface ForkLoginKey {
  readonly runId: string
  /** `null`: the fork's `S_0` is unattested, so nothing is ever learned from it or applied to it. */
  readonly s0Epoch: RuntimeForkDial['s0Epoch']
  readonly personaHandle: string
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

/** The run-scoped `requiresForkLogin` latches of one broker. */
export class ForkLoginLatches {
  readonly #byRun = new Map<string, Set<string>>()

  /** Learn that the key's forks need a login of their own; `true` when that is new. */
  latch(key: ForkLoginKey): boolean {
    if (key.s0Epoch === null) return false
    const held = this.#byRun.get(key.runId) ?? new Set<string>()
    const id = latchId(key.s0Epoch, key.personaHandle)
    if (held.has(id)) return false
    this.#byRun.set(key.runId, held.add(id))
    return true
  }

  /** Whether `req` signs in to its fork before it is sent. */
  requiresLogin(key: ForkLoginKey, req: SessionIntent): boolean {
    if (key.s0Epoch === null || expectsSessionEnd(req)) return false
    return this.#byRun.get(key.runId)?.has(latchId(key.s0Epoch, key.personaHandle)) ?? false
  }

  /** The login a latch asked for failed: forget it, so the hop and its siblings ride the shared session again. */
  releaseFailed(key: ForkLoginKey, error: string): void {
    if (key.s0Epoch !== null)
      this.#byRun.get(key.runId)?.delete(latchId(key.s0Epoch, key.personaHandle))
    noteForkLogin({ healed: false, latched: true, status: null, error })
  }

  disposeRun(runId: string): void {
    this.#byRun.delete(runId)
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

const latchId = (s0Epoch: string, personaHandle: string): string =>
  JSON.stringify([s0Epoch, personaHandle])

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

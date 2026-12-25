/**
 * The broker jar one live page lease rides ({@link livePageJarOf}): its session handle (the lease custody's `jarRef`),
 * the broker scope every page hop, jar mirror and rotation re-mirror keys, and who releases it.
 *
 *   const a = await kovo.users.anon.newPage()   // own fork of the round jar: jarRef `lp_<a>`
 *   const b = await kovo.users.anon.newPage()   // another fork: jarRef `lp_<b>`; `a`'s Set-Cookie never reaches `b`
 *   const o = await owner.newPage()             // the round jar itself (shared with owner's `user.fetch`)
 *
 * Soundness direction: two leases with distinct `jarRef`s never share a jar (a `kovo.diff` control / probe fork of a
 * credentialed persona keeps the round's handle, so its `jarRef` may only over-report sharing, never under-report it).
 */
import { randomBytes } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import { BrokerDenied } from '../transport/broker.ts'
import type { LiveJarBinding, LiveRoundTap } from './scoped-browser-live-page-types.ts'
import type { WireTapBrokerScope } from './wire-tap.ts'

/**
 * `owner: 'lease'` = a jar only this lease rides (released on its teardown); `owner: 'round'` = the round's own jar
 * handle (the round releases it with every fork keyed under it).
 */
export interface LivePageJar {
  readonly session: string
  readonly scope: WireTapBrokerScope
  readonly owner: 'lease' | 'round'
}

/** A fresh per-lease broker session handle (`[a-z0-9_-]{1,32}`). */
const leaseSessionHandle = (): string => `lp_${randomBytes(12).toString('hex')}`

/**
 * The jar a live page lease rides. A `lease` binding: its own handle, forked by the broker from the persona's baseline.
 * A `round` binding: a credentialed persona rides the round jar itself (its logins and rotations are the round's); the
 * unauthenticated persona's root page rides its OWN fork of the round jar (Playwright `browser.newPage()`: a fresh
 * context), seeded from the round jar and never writing back into it or a sibling page, so two `anon.newPage()` arms
 * are isolated jars with distinct `jarRef`s.
 */
export function livePageJarOf(
  runId: string | null,
  binding: LiveJarBinding,
  persona: string | null,
  universe: LoginUniverse,
): LivePageJar {
  switch (binding.jar) {
    case 'lease': {
      const session = leaseSessionHandle()
      return { session, scope: liveJarScopeOf(runId, null, session, universe), owner: 'lease' }
    }
    case 'round': {
      const tap = binding.tap
      if (persona !== null)
        return {
          session: tap.scopeRef,
          scope: liveJarScopeOf(runId, tap, tap.scopeRef, universe),
          owner: 'round',
        }
      const session = leaseSessionHandle()
      // A `kovo.diff` phase fork already names the round as its parent; a page outside one forks it under `default`.
      const scope = {
        forkFromRound: tap.scopeRef,
        ...liveJarScopeOf(runId, tap, session, universe),
      }
      return { session, scope, owner: 'lease' }
    }
    default:
      return assertNever(binding, 'LiveJarBinding')
  }
}

/**
 * The broker jar key `(runId, assignmentId, session)` every hop of a live page rides. A `round` jar keys it under the
 * round's assignment (the one its `kovo.http` hops and `user.loginAs` mints ride), on any admission: a per-hop lease
 * presents no worker, so the scope must. A `lease` jar (its own session handle) carries none. A round page opened in a
 * `kovo.diff` `control` / `probe` phase (`round.jarFork()`, read in the opener's async context) rides the broker's fork
 * of the round jar: `sessionGroupRole` + `forkFromRound` (the round's session handle). In a lab fork the scope carries the
 * fork's dial, so its hops, their jar mirror and the rotation re-mirror all read that fork's own jar.
 */
export function liveJarScopeOf(
  runId: string | null,
  round: LiveRoundTap | null,
  session: string,
  universe: LoginUniverse,
): WireTapBrokerScope {
  const scope = {
    ...{ runId: runId ?? undefined, session, ...roundJarAssignmentOf(round) },
    ...(universe.kind === 'fork' ? { forkDial: universe.dial } : {}),
  }
  if (round === null) return scope
  const fork = round.jarFork()
  switch (fork.kind) {
    case 'round':
      return scope
    case 'fork':
      return { ...scope, sessionGroupRole: fork.sessionGroupRole, forkFromRound: round.scopeRef }
    default:
      return assertNever(fork, 'LiveRoundJarFork')
  }
}

/**
 * The broker assignment a round-jar page keys the round's jar under; a `lease` jar carries none. A round tap with no
 * known assignment fails closed: a page on a guessed key would ride a split jar while its exchanges commit into the
 * round ledger as if shared.
 */
function roundJarAssignmentOf(round: LiveRoundTap | null): { readonly assignmentId?: string } {
  if (round === null) return {}
  switch (round.assignment.kind) {
    case 'bound':
      return { assignmentId: round.assignment.assignmentId }
    case 'unavailable':
      throw new BrokerDenied(`live_page_round_jar_unbound: ${round.assignment.reason}`)
    default:
      return assertNever(round.assignment, 'LiveRoundJarAssignment')
  }
}

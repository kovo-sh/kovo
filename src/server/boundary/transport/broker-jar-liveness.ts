/**
 * Pure session-jar checks: whether an in-flight jar was torn down before it settles, and whether a jar pairs with the
 * run's shared login.
 *
 * Split out of `broker-jar.ts` (behavior-preserving); `BrokerJarBase` is the only caller.
 */
import { resolveIsolatedSessionKey } from '../../broker-session-isolation.ts'
import { isFrozenForkRole } from './broker-jar-key.ts'
import type { JarTeardownCause } from './broker-jar-policy.ts'
import type { SessionJar } from './broker-jar-types.ts'

/**
 * Why `jar` may not settle into the table: it was torn down while in flight, or (a detached jar that was never in the
 * table to be torn down) its scope revision is below the run's revoked floor. `null` = live.
 */
export function jarTeardownAtSettle(jar: SessionJar, scopeFloor: number): JarTeardownCause | null {
  if (jar.lifecycle.kind === 'torn_down') return jar.lifecycle.cause
  return jar.scopeRevision < scopeFloor ? 'scope_revoked' : null
}

/** Whether a persona jar pairs with the run's live shared login. */
export function ridesSharedLogin(jar: SessionJar): boolean {
  if (jar.csrfWorkers !== null) return true
  const { runId, assignmentId, session, persona } = jar
  if (jar.assignmentKey !== `${runId}\0${assignmentId}` || isFrozenForkRole(jar.role)) return false
  const sessionGroupRole = jar.role === 'default' ? {} : { sessionGroupRole: jar.role }
  const scope = { assignmentId, session, ...sessionGroupRole }
  return resolveIsolatedSessionKey(scope, persona ? { personaHandle: persona } : {}) === null
}

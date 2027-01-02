/**
 * Request-broker jar-key resolution: the single authoritative (run, assignment, role, persona, session) -> jar key
 * mapping shared by HTTP session jars and the browser cookie mirror.
 *
 * Split out of `broker-jar.ts` (behavior-preserving).
 */
import { FORK_JAR_SCOPE } from './broker-contracts.ts'
import { normalizeRunKey } from './broker-types.ts'
import type { Grant, JarKeyScope } from './broker.ts'

/**
 * Jar identity: one jar per (worker session, group role, persona, session label).
 *
 * Persona scope is a **request attribute**, never ambient state: `RequestBroker.executeHttp(req)`
 * carries `req.persona` on every call, and the jar it may read or write is derived exclusively from
 * that value. Two personas therefore can never observe each other's Set-Cookie rotations even when
 * a caller passes the same `session` label for both.
 */
export function sessionJarKey(
  assignmentKey: string,
  role: string,
  persona: string | undefined,
  session: string | undefined,
): string {
  return `${assignmentKey}\0${role}\0${persona ? `p:${persona}` : 'p:'}\0${session ? `s:${session}` : 's:'}`
}

export interface ResolvedJarKey {
  runId: string
  assignmentId: string
  role: string
  persona: string | undefined
  session: string | undefined
  assignmentKey: string
  jarKey: string
  /** True when the jar is the run-scoped baseline persona jar shared across assignments of one run. */
  runScoped: boolean
}

/** Assignment-key suffix of the run-scoped baseline persona jar. */
export const RUN_SCOPED_PERSONA_JAR = 'persona_base'

const FROZEN_FORK_ROLE = '@frozen-fork:'

/** Whether a resolved jar role names a frozen fork (it replays one past session, whatever the live one becomes). */
export const isFrozenForkRole = (role: string): boolean => role.includes(FROZEN_FORK_ROLE)

/**
 * Optional structural isolation marker: `'isolated'` keeps a baseline persona request on its own
 * assignment-siloed jar (verification / ephemeral clones). Verification group roles
 * (`setup` / `control` / `probe` / `cleanup`) and explicit `session` labels are always isolated. With a `session` label
 * the jar also stands alone: it neither clones nor fills the persona's baseline (`JarPolicyInput.standsAlone`).
 */
export interface JarIsolationScope {
  jarIsolation?: 'isolated'
}

/**
 * Single authoritative jar-key resolver shared by HTTP session jars and `sessionCookiesForBrowser()`.
 * Always consults both `req.runId` and `grant?.scopePolicy?.runId` (or `req.scopePolicy?.runId`)
 * so the browser mirror and HTTP transport never disagree.
 *
 * Baseline persona jars (persona set, default group role, no session label, not explicitly isolated) are
 * promoted to the run-scoped key `${runId}\0persona_base`, so CSRF tokens and rotated cookies harvested in
 * one assignment (Phase-0 `threat_model`) stay live for later assignments (`investigation`, `-repl-*`) of
 * the SAME run. Different runs never share a jar.
 *
 * A hop inside a lab fork (`forkDial`) resolves a jar of that fork alone, under its own assignment key (so its own jar
 * budget too) and never run-scoped: a session the fork issued never rides a live hop, nor another fork's.
 */
export function resolveJarKey(
  req: JarKeyScope & JarIsolationScope,
  grant?: Pick<Grant, 'scopePolicy'>,
): ResolvedJarKey {
  const runId = normalizeRunKey(req.runId ?? grant?.scopePolicy?.runId ?? req.scopePolicy?.runId)
  const assignmentId = req.assignmentId ?? 'default'
  const groupRole = req.sessionGroupRole ?? 'default'
  // A round fork never shares a key with a verification-group jar of the same role and session label.
  // A frozen fork is keyed by its source, so one frozen session never serves a clone of another source's jar.
  const role =
    req.frozenForkFromJarId !== undefined
      ? `${groupRole}${FROZEN_FORK_ROLE}${req.frozenForkFromJarId}`
      : req.forkFromRound === undefined
        ? groupRole
        : `${groupRole}@fork:${req.forkFromRound}`
  const persona = req.persona ?? req.personaHandle
  const session = req.session
  const runScoped =
    persona !== undefined &&
    req.forkDial === undefined &&
    role === 'default' &&
    session === undefined &&
    req.jarIsolation !== 'isolated'
  const assignmentKey = runScoped
    ? `${runId}\0${RUN_SCOPED_PERSONA_JAR}`
    : req.forkDial === undefined
      ? `${runId}\0${assignmentId}`
      : `${runId}\0${assignmentId}${FORK_JAR_SCOPE}${req.forkDial.forkId}`
  const jarKey = sessionJarKey(assignmentKey, role, persona, session)
  return { runId, assignmentId, role, persona, session, assignmentKey, jarKey, runScoped }
}

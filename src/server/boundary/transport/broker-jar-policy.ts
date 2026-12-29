/**
 * C93 M1 session-jar policy: which jar one broker dispatch binds, which jars the per-assignment jar table may evict, and
 * how a lazily-skipped jar that learned session state late joins the table.
 *
 * - A jar is created eagerly only when the dispatch needs session state up front: a seed jar to clone (`setup` ->
 *   `control`/`probe`, persona baseline -> round), a CSRF bind, or a persona's run-scoped baseline jar (every dispatch
 *   of the persona, plain reads included: a header-credential persona holds no vault cookie, so the server session and
 *   anti-forgery cookies its first read is issued are what its later bound write must present). A session-labelled
 *   dispatch with none of those is stateless: it binds a detached jar built from its (empty) dispatch-time snapshot
 *   and only joins the table when its response writes cookie / CSRF custody or clears a cookie
 *   (`broker.session_jar.lazy_skipped`).
 * - A labelled dispatch with `jarIsolation: 'isolated'` (a sign-in check of an account) stands alone: its jar neither
 *   clones nor fills the persona's baseline, and it is in the table before the first byte leaves, so releasing its label
 *   (`releaseRoundSessionJar`) leaves nothing behind, whatever a late answer still sets.
 * - Past `MAX_JARS_PER_ASSIGNMENT`, only stateless jars are evicted (`broker.session_jar.evicted`); a jar holding
 *   custody — and every run-scoped `persona_base` jar — is pinned, and an all-pinned table fails closed with
 *   `jar_budget_exhausted` (never a silent LRU eviction of a live session). A jar holding only cleared-cookie records is
 *   no live session: it stays evictable (after the empty jars) and never exhausts the table.
 */
import type { SecondOrderStore } from './canary-broker.ts'
import type { NamedSecret } from '../../redact.ts'
import { MAX_JARS_PER_ASSIGNMENT } from '../../run-safety-budgets.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { BrokerDenied } from './broker-types.ts'
import { csrfMapsOf } from './broker-jar-csrf.ts'
import type { ResolvedJarKey, SessionJar } from './broker-jar.ts'
import {
  bumpJarIncarnation,
  type PrincipalLineageRegistry,
  writeJarCookies,
} from './broker-jar-incarnation.ts'

/** Why a jar left the table for good (scope revoke, run purge, round release) — never stateless eviction. */
export type JarTeardownCause =
  | 'scope_revoked'
  | 'run_purged'
  | 'round_released'
  | 'persona_invalidated'

/**
 * Jar-table lifecycle. Only a `live` jar may (re)join the table, seed a clone, or gap-fill a baseline; a `torn_down`
 * jar an in-flight exchange still holds drains on its next settle instead of resurrecting (stateless eviction keeps a
 * jar `live`: it rejoins on late custody).
 */
export type JarLifecycle =
  | { readonly kind: 'live' }
  | { readonly kind: 'torn_down'; readonly cause: JarTeardownCause }

/** Closed denial code of an all-pinned jar table overflow. */
export const JAR_BUDGET_EXHAUSTED = 'jar_budget_exhausted'

/** Whether `err` is Kovo's own limit on sessions: it says nothing about the account or the app. */
export const isJarBudgetExhausted = (err: unknown): err is BrokerDenied =>
  err instanceof BrokerDenied && err.reasonCode === JAR_BUDGET_EXHAUSTED

/** The jar one dispatch binds. */
export type JarPolicy =
  /** The dispatch carries and needs no session state: no jar. */
  | { readonly kind: 'unbound' }
  | { readonly kind: 'reuse'; readonly jar: SessionJar }
  /** Created now (cloning `seed` when present) and admitted into the jar table before any wire byte. */
  | { readonly kind: 'create'; readonly seed: SessionJar | undefined }
  /** Stateless dispatch: a detached jar from the empty dispatch-time snapshot; admitted only on late custody. */
  | { readonly kind: 'lazy_skipped' }

export interface JarPolicyInput {
  readonly resolved: ResolvedJarKey
  readonly existing: SessionJar | undefined
  readonly seed: SessionJar | undefined
  readonly sessionLabel: boolean
  readonly csrfBind: boolean
  /** The dispatch has a jar of its own, apart from the persona's baseline. */
  readonly standsAlone: boolean
}

export function resolveJarPolicy(input: JarPolicyInput): JarPolicy {
  const { resolved, existing, seed } = input
  // A persona's run-scoped baseline jar (keyed by that persona alone) binds on every dispatch of it, plain reads
  // included, and serves every later assignment of the run: a read's `Set-Cookie` session + anti-forgery cookies land
  // in it, so the persona's later bound write presents them.
  const eager = input.csrfBind || resolved.runScoped || input.standsAlone
  if (!input.sessionLabel && !eager) return { kind: 'unbound' }
  if (existing) return { kind: 'reuse', jar: existing }
  if (seed || eager) return { kind: 'create', seed }
  return { kind: 'lazy_skipped' }
}

/** True when `jar` holds cookie or CSRF custody (in any worker sub-map). */
export function jarHoldsCustody(jar: SessionJar): boolean {
  return jar.cookies.size > 0 || csrfMapsOf(jar).some(([, tokens]) => tokens.size > 0)
}

/** True when a detached `jar` learned something the table must keep: custody, or slots its response cleared. */
export function jarLearnedState(jar: SessionJar): boolean {
  return jarHoldsCustody(jar) || jar.cleared.size > 0
}

/** Pinned jars are never evicted: custody holders and every run-scoped (`persona_base`) baseline jar. */
function jarPinned(jar: SessionJar): boolean {
  return jar.csrfWorkers !== null || jarHoldsCustody(jar)
}

export type JarAdmission =
  | { readonly kind: 'admit'; readonly evict: readonly SessionJar[] }
  | { readonly kind: 'exhausted'; readonly ceiling: number; readonly pinned: number }

/** Admission of one more jar into an assignment's jar table: evict stateless jars only, empty ones first, then by LRU. */
export function admitSessionJar(assignmentJars: readonly SessionJar[]): JarAdmission {
  const overflow = assignmentJars.length - MAX_JARS_PER_ASSIGNMENT + 1
  if (overflow <= 0) return { kind: 'admit', evict: [] }
  const clears = (j: SessionJar) => Number(j.cleared.size > 0)
  const idle = assignmentJars
    .filter(j => !jarPinned(j))
    .sort((a, b) => clears(a) - clears(b) || a.lastUsedAt - b.lastUsedAt)
  if (idle.length < overflow) {
    const pinned = assignmentJars.length - idle.length
    return { kind: 'exhausted', ceiling: MAX_JARS_PER_ASSIGNMENT, pinned }
  }
  return { kind: 'admit', evict: idle.slice(0, overflow) }
}

export type JarAdmissionPhase = 'dispatch' | 'late_custody' | 'baseline_gap_fill'

/** What became of the exchange that met the limit. */
const REFUSED_AT: Readonly<Record<JarAdmissionPhase, string>> = {
  dispatch: 'so it did not send this request',
  late_custody: 'so it dropped the session that the answer to this request started',
  baseline_gap_fill: 'so it did not keep another one',
}

export function jarBudgetExhausted(
  jar: SessionJar,
  admission: Extract<JarAdmission, { kind: 'exhausted' }>,
  phase: JarAdmissionPhase,
): BrokerDenied {
  return new BrokerDenied(
    `Kovo already holds ${admission.ceiling} sessions for this work, the most it keeps at once, ` +
      `${REFUSED_AT[phase]}. The sessions it holds go on. ` +
      (jar.csrfWorkers === null
        ? 'Let what is still running finish, which gives its sessions back, then try again, or use fewer accounts at once.'
        : 'A scan keeps one for each account it uses until it ends: use fewer accounts in one scan.'),
    JAR_BUDGET_EXHAUSTED,
  )
}

/**
 * Fresh empty jar for `resolved` at `scopeRevision` (seed clones are filled by the caller), stamped with a fresh
 * run-global incarnation (DJ-RCP S2 CE-6a: a torn-down and recreated jar of the same key never re-reads an old value).
 */
export function newSessionJar(
  registry: PrincipalLineageRegistry,
  resolved: Pick<
    ResolvedJarKey,
    'jarKey' | 'assignmentKey' | 'runId' | 'assignmentId' | 'role' | 'runScoped'
  >,
  fields: Pick<SessionJar, 'session' | 'scopeRevision' | 'roundBaseKey'> & {
    readonly persona: string | undefined
    readonly vaultRefreshedAt: number | undefined
  },
): SessionJar {
  return {
    lineage: { value: registry.nextJarIncarnation(resolved.runId) },
    jarKey: resolved.jarKey,
    assignmentKey: resolved.assignmentKey,
    runId: resolved.runId,
    assignmentId: resolved.assignmentId,
    role: resolved.role,
    session: fields.session,
    ...(fields.persona !== undefined ? { persona: fields.persona } : {}),
    scopeRevision: fields.scopeRevision,
    cookies: new Map(),
    cleared: new Map(),
    csrfTokens: new Map(),
    csrfWorkers: resolved.runScoped ? new Map() : null,
    csrfWorker: null,
    roundBaseKey: fields.roundBaseKey,
    browserEchoedCsrfValues: new Map(),
    secretSlots: new Map(),
    lifecycle: { kind: 'live' },
    ...(fields.vaultRefreshedAt !== undefined ? { vaultRefreshedAt: fields.vaultRefreshedAt } : {}),
    lastUsedAt: Date.now(),
  }
}

/** Secret-slot release port of the jar layer (ref-counted redaction bindings). */
export type JarSlotRelease = (jar: SessionJar, slotId: string, retired: NamedSecret[]) => void

/**
 * A detached (lazily-skipped / idle-evicted) jar learned custody while a sibling dispatch of the same key already joined
 * the table: its writes and clears land in that jar as if they had been written there (newest wins), moving each
 * secret-slot ref. The merge drains `from`, its cleared records included: exchanges that share one evicted jar each settle
 * only what was learned since the last merge (eviction empties the records too).
 */
export function mergeDetachedJar(
  registry: PrincipalLineageRegistry,
  into: SessionJar,
  from: SessionJar,
  release: JarSlotRelease,
  retired: NamedSecret[],
): void {
  const moveSlot = (slot: string): void => {
    const value = from.secretSlots.get(slot)
    const prev = into.secretSlots.get(slot)
    if (value === undefined || value === prev) {
      if (value === undefined && prev !== undefined) release(into, slot, retired)
      if (value !== undefined) release(from, slot, retired) // `into` keeps its own ref to the same value
      return
    }
    if (prev !== undefined) release(into, slot, retired)
    into.secretSlots.set(slot, value)
    from.secretSlots.delete(slot)
  }
  // A refresh the detached jar saw replaced the session of `into` too: its older tokens no longer pair.
  const refreshedAt = Math.max(into.vaultRefreshedAt ?? 0, from.vaultRefreshedAt ?? 0)
  if (refreshedAt > 0) into.vaultRefreshedAt = refreshedAt
  for (const [key] of from.cookies) moveSlot(`cookie:${key}`)
  const moved = [...from.cookies].map(([key, entry]) => ({ kind: 'set' as const, key, entry }))
  writeJarCookies(registry, into, moved, 'bump')
  const dropped = [...from.cleared.keys()].filter(key => !from.cookies.has(key))
  for (const key of dropped) release(into, `cookie:${key}`, retired)
  const deletes = dropped.map(key => ({ kind: 'delete' as const, key }))
  writeJarCookies(registry, into, deletes, 'bump')
  for (const [key, slot] of from.cleared) into.cleared.set(key, slot)
  from.cleared.clear() // another exchange may still hold `from`: its own settle must not replay these clears
  for (const [key, token] of from.csrfTokens) {
    moveSlot(`csrf:${key}`)
    moveSlot(`csrf_raw:${key}`)
    into.csrfTokens.delete(key)
    into.csrfTokens.set(key, token)
  }
  for (const slot of [...from.secretSlots.keys()]) release(from, slot, retired)
  writeJarCookies(registry, from, [{ kind: 'clear' }], 'bump')
  from.csrfTokens.clear()
  // The merged jar's cookie + CSRF custody changed as one unit (a token-only merge moves it too).
  bumpJarIncarnation(registry, into.runId, into)
  into.lastUsedAt = Date.now()
}

export type SessionJarEvent =
  | { readonly kind: 'lazy_skipped'; readonly jar: SessionJar }
  | { readonly kind: 'evicted'; readonly jar: SessionJar }
  /** An in-flight exchange's jar was torn down mid-flight; the custody its response wrote was dropped, not admitted. */
  | {
      readonly kind: 'torn_down_settle'
      readonly jar: SessionJar
      readonly cause: JarTeardownCause
    }
  | {
      readonly kind: 'budget_exhausted'
      readonly jar: SessionJar
      readonly admission: Extract<JarAdmission, { kind: 'exhausted' }>
      readonly phase: JarAdmissionPhase
    }

/** Structured `broker.session_jar.*` telemetry (best-effort: never alters the exchange). */
export function emitSessionJarEvent(
  storage: SecondOrderStore | undefined,
  event: SessionJarEvent,
): void {
  const { jar } = event
  const base = {
    runId: jar.runId,
    assignmentId: jar.assignmentId,
    role: jar.role,
    session: jar.session,
    runScoped: jar.csrfWorkers !== null,
  }
  const [message, detail] = ((): [string, Record<string, unknown>] => {
    switch (event.kind) {
      case 'lazy_skipped':
        return [
          'Stateless dispatch bound no session jar; it joins the jar table only on late custody.',
          base,
        ]
      case 'evicted':
        return [
          'Evicted a stateless session jar (no cookie / CSRF custody) past the per-assignment ceiling.',
          base,
        ]
      case 'torn_down_settle':
        return [
          'A session jar torn down mid-flight learned custody late; it was dropped instead of rejoining the table.',
          { ...base, cause: event.cause },
        ]
      case 'budget_exhausted':
        return [
          'Every session jar of the assignment holds live custody; failing closed instead of evicting one.',
          {
            ...base,
            ceiling: event.admission.ceiling,
            pinned: event.admission.pinned,
            phase: event.phase,
          },
        ]
      default:
        return assertNever(event)
    }
  })()
  try {
    storage?.event(
      jar.runId === 'default' ? null : jar.runId,
      `broker.session_jar.${event.kind}`,
      message,
      detail,
    )
  } catch {
    /* telemetry is best-effort and must never alter the exchange */
  }
}

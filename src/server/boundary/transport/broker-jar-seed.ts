/**
 * Seeding of a first-used session jar: which jars it may clone (round, round fork, frozen fork), and the read-only
 * clone itself. The caller owns the jar table and the redaction reference counts and hands them in.
 *
 * Split out of `broker-jar.ts` (behavior-preserving); `BrokerJarBase` is the only caller.
 */
import { sessionScopeKey, sessionScopeOf } from '../../core/auth/principal-binding.ts'
import { FORK_JAR_SCOPE } from './broker-contracts.ts'
import { cloneSeedCsrfTokens, csrfSlotKey } from './broker-jar-csrf.ts'
import {
  type JarCookieWrite,
  type PrincipalLineageRegistry,
  writeJarCookies,
} from './broker-jar-incarnation.ts'
import { resolveJarKey } from './broker-jar-key.ts'
import type { JarCookieEntry, SessionJar } from './broker-jar-types.ts'
import { BrokerDenied } from './broker-types.ts'
import type { Grant, JarKeyScope } from './broker.ts'

/** Cookie entries a round clone copied from its seed jar (vs the round's own Set-Cookie rotations). */
const CLONED_COOKIES = new WeakSet<JarCookieEntry>()

/** Whether `entry` was copied from a seed jar (the round never rotated it itself). */
export const isClonedCookie = (entry: JarCookieEntry): boolean => CLONED_COOKIES.has(entry)

/**
 * The jars a first-used jar clones, in preference order, all in `req`'s own universe but the persona baseline. Only
 * `setup` jars may seed `control` or `probe`; `control` and `probe` remain strictly isolated from each other. A
 * persona's round-isolated jar (`explore:<n>`, `r1:<n>`, `r2:<n>` session label) starts as a read-only clone of THAT
 * persona's run-scoped baseline jar, so harvested form tokens and rotated session cookies seed every round while one
 * round's writes never reach a sibling round (nor the baseline, except the token-less gap-fill of
 * `adoptRoundCsrfPair`). A round fork (`forkFromRound`: a `kovo.diff` control / probe page) clones its parent round
 * jar, else the persona baseline that round jar itself clones on first use; the fork never writes back into either. A
 * round's `frozen_jar` clones its sibling `round_jar` (same jar id: the cookies and CSRF tokens the round holds at that
 * moment), else the persona baseline.
 */
export function jarSeedKeys(
  req: JarKeyScope,
  grant: Grant,
  baseKey: string | null,
): readonly (string | null)[] {
  if (req.forkFromRound !== undefined) {
    const parent = { sessionGroupRole: undefined, forkFromRound: undefined }
    const parentReq = { ...req, ...parent, session: req.forkFromRound }
    return [resolveJarKey(parentReq, grant).jarKey, baseKey]
  }
  if (req.sessionGroupRole === 'control' || req.sessionGroupRole === 'probe')
    return [resolveJarKey({ ...req, sessionGroupRole: 'setup' }, grant).jarKey]
  const scope = sessionScopeOf(req.session)
  if ((req.sessionGroupRole ?? 'default') === 'default' && scope?.kind === 'frozen_jar') {
    const session = sessionScopeKey({ kind: 'round_jar', jarId: scope.jarId })
    return [resolveJarKey({ ...req, session }, grant).jarKey, baseKey]
  }
  return [
    (req.sessionGroupRole ?? 'default') === 'default' && req.session !== undefined ? baseKey : null,
  ]
}

/**
 * DJ-AFL S2.5: the source jar key of a `frozenForkFromJarId` hop (`null`: no frozen fork). The hop's own session must
 * be a `frozen_jar` scope (its jar then never absorbs a response `Set-Cookie`), else the hop is refused.
 */
export function frozenForkSourceKey(req: JarKeyScope, grant: Grant): string | null {
  const source = req.frozenForkFromJarId
  if (source === undefined) return null
  if (sessionScopeOf(req.session)?.kind !== 'frozen_jar' || source === req.session)
    throw new BrokerDenied(
      'Frozen jar fork refused: the hop must ride its own frozen_jar session.',
      'exchange_hop_refused',
    )
  const parent = { ...req, sessionGroupRole: undefined, forkFromRound: undefined }
  return resolveJarKey({ ...parent, frozenForkFromJarId: undefined, session: source }, grant).jarKey
}

/**
 * Whether a clone of `source` for `req` goes on with the persona's own live session: the same persona in the same run,
 * not a lab fork (another universe) and not a frozen jar (one past session).
 */
export const clonesOwnSession = (
  req: JarKeyScope,
  source: Pick<SessionJar, 'persona' | 'runId'>,
  into: Pick<SessionJar, 'persona' | 'runId'>,
): boolean =>
  req.forkDial === undefined &&
  req.frozenForkFromJarId === undefined &&
  sessionScopeOf(req.session)?.kind !== 'frozen_jar' &&
  source.persona === into.persona &&
  source.runId === into.runId

/**
 * Read-only clone of `source` into a fresh (non-worker) jar: its cookies, per key the newest CSRF token paired with
 * those cookies (else the newest) across every worker sub-map (oldest-first, keeping LRU order), and their secret
 * slots re-keyed + ref-counted in `runRefs` (the source run's redaction reference counts). Never writes `source`.
 */
export function seedJarClone(
  registry: PrincipalLineageRegistry,
  source: SessionJar,
  into: SessionJar,
  runRefs: ReadonlyMap<string, { jarRefs: number }> | undefined,
): void {
  const copySlot = (from: string, to: string): void => {
    const secretVal = source.secretSlots.get(from)
    if (secretVal === undefined) return
    into.secretSlots.set(to, secretVal)
    const ref = runRefs?.get(secretVal)
    if (ref) ref.jarRefs += 1
  }
  const copies: JarCookieWrite[] = []
  const fromLive = !source.assignmentKey.includes(FORK_JAR_SCOPE)
  for (const [k, v] of source.cookies.entries()) {
    const copy = { ...v, liveSeeded: v.liveSeeded || fromLive }
    CLONED_COOKIES.add(copy)
    copies.push({ kind: 'set', key: k, entry: copy })
    copySlot(`cookie:${k}`, `cookie:${k}`)
  }
  writeJarCookies(registry, into, copies, 'bump')
  for (const [k, cleared] of source.cleared) into.cleared.set(k, cleared)
  for (const [k, { worker, token }] of cloneSeedCsrfTokens(source)) {
    into.csrfTokens.set(k, { ...token })
    copySlot(`csrf:${csrfSlotKey(worker, k)}`, `csrf:${k}`)
    copySlot(`csrf_raw:${csrfSlotKey(worker, k)}`, `csrf_raw:${k}`)
  }
}

/**
 * Host-custodied auth jar (`kovo.jar()`) and fail-closed `AuthJarTransitionFact` sealing (`layer: verify`).
 *
 * Each `kovo.jar()` call opens one fresh, isolated anonymous broker session jar scoped to the round (`jar-1`, ...),
 * disposed deterministically in `state.deferred` at round end. `jar.fetch(url, init?)` routes through the round's
 * normal `prepareExchange` -> `dispatchPreparedExchange` pipeline as `anonymous` on that isolated session key with
 * `disableAutoReauth: true` and refuses any script-injected cookies or principal credential headers (`CREDENTIAL_HEADERS`)
 * as well as `redirect: 'follow'`: every credential riding the jar must originate from a wire `Set-Cookie` transition.
 * A login replay may carry the persona's vault values through `user.secret(slot)` placeholders in its headers / body:
 * the host substitutes them on the wire only (`prepareJarExchange`; the round records the labeled form) and the ledger
 * marks the hop, so a vault value never rides `beforeRead` or `afterRead` of a sealed transition.
 *
 * `sealAuthJarTransition` proves from the host fact log's broker-projected `wireAuthCustody` (run-scoped HMAC atoms,
 * never script claims) that `before -> probe -> after` rode ONE `kovo.jar()` instance in strict order with zero
 * intervening jar exchanges, carried on `before` / `probe` only vault-free bootstrap cookies minted earlier on this jar
 * that rode `before` (`prove-auth-jar-atom-algebra.ts`), minted >= 1 strictly new fresh credential on `probe` (never
 * seen before `probe` in the round), and carried on `after` only those bootstrap atoms plus probe-minted ones with no
 * vault persona binding and no host-substituted vault value. Any gap fails closed (`kind: 'unattested'`).
 */
import { createHash } from 'node:crypto'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import {
  sealJarAtomAlgebra,
  type JarAtomAlgebraGap,
  type JarWireHop,
} from './prove-auth-jar-atom-algebra.ts'
import type { ProofCleanupWarning } from '../../core/ports/kovo-scan-runtime.ts'
import { postVerdictSubRound } from './choreography/spine.ts'
import { armerCounterSinkOf } from './support/prove-armer-helpers.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { assertNoPostSyncSerialTwin } from './prove-actor-surface.ts'
import { refuseRedirectResponse } from './prove-fetch-init.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchPreparedExchange, prepareJarExchange } from './prove-host-dispatch.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { urlArgumentOf } from './prove-realm-shim-bridge.ts'
import { NO_REALM_HANDLES, snapshotRealmInput } from './prove-realm-snapshot.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { inAfterEachCleanup } from './prove-round-lifecycle.ts'
import { scrubMintedSecretsFromBody, type RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError, type normalizeProveHttpCall } from './prove-sandbox-api.ts'

type NormalizedProveHttpCall = ReturnType<typeof normalizeProveHttpCall>
import {
  captureScriptCall,
  stampScriptCall,
  type ScriptCallCapture,
} from './unsat-callsite-table.ts'

const JAR_USAGE = 'const jar = kovo.jar(); await jar.fetch(url, init?)'

/** Ambient `kovo.d.ts` declaration for `kovo.jar()`, rendered by `kovo-sdk-dts.ts` (single-paragraph JSDoc). */
export const KOVO_AUTH_JAR_DECLARATIONS = [
  '/** Isolated host-custodied anonymous cookie jar for login / step-up transitions (no manual cookies or auth headers; user.secret(slot) placeholders resolve in headers / body on the wire only). */',
  'interface KovoAuthJar {',
  '  readonly id: string',
  "  fetch(url: string | URL, init?: Omit<KovoFetchInit, 'cookies' | 'redirect'> & { redirect?: 'manual' | 'error' }): Promise<KovoResponse>",
  '}',
  '',
].join('\n')

/**
 * Host-attested session transition on one isolated `kovo.jar()` instance.
 * Every field rests on host fact-log wire custody (run-scoped broker HMACs, never script claims).
 */
export interface AuthJarTransitionFact {
  /** Host-allocated identifier of the round-scoped `kovo.jar()` instance (`jar-1`, `jar-2`, ...). */
  readonly jarId: string
  /** Broker session key backing this isolated jar (`${state.session}:auth-jar:${jarId}`). */
  readonly sessionKey: string
  /** Pre-probe unauthenticated read exchange id on this jar. */
  readonly beforeExchangeId: string
  /** Unauthenticated login / step-up probe exchange id on this jar whose response minted the credential. */
  readonly probeExchangeId: string
  /** Post-probe readback exchange id on this same jar carrying the probe-minted credential. */
  readonly afterExchangeId: string
  /** Sorted run-scoped broker HMACs minted by `probeExchangeId` and carried by `afterExchangeId`. */
  readonly carriedMintedHmacs: readonly WireBindingHmac[]
  /** Sorted cookie names transitioned from absent (before & probe) to minted (probe) to carried (after). */
  readonly transitionedCookies: readonly string[]
  /** Host-sealed credential fingerprint for `afterExchangeId`, distinct from every pre-probe / vault credential. */
  readonly elevatedCredentialFingerprint: string
}

/** Closed set of host-custody gaps why a `(before, probe, after)` triple does not seal an auth jar transition. */
export type AuthJarTransitionGapReason =
  | 'no_auth_jar_opened'
  | 'arms_not_on_same_jar'
  | 'jar_order_invalid'
  | 'intervening_jar_exchange'
  | 'wire_auth_custody_unprojected'
  | JarAtomAlgebraGap
  | 'minted_credential_not_fresh'
  | 'after_bound_to_vault_persona'

/** Result of sealing a `(before, probe, after)` transition on a round's `kovo.jar()` ledger. */
export type AuthJarTransitionSeal =
  | { readonly kind: 'attested'; readonly fact: AuthJarTransitionFact }
  | {
      readonly kind: 'unattested'
      readonly reason: AuthJarTransitionGapReason
      readonly detail: string
    }

/** Sandbox-facing `kovo.jar()` handle (frozen; never exposes jar secrets or session keys). */
export interface SandboxAuthJar {
  readonly id: string
  readonly fetch: (url: unknown, init?: unknown) => Promise<unknown>
}

interface JarRecord {
  readonly jarId: string
  readonly sessionKey: string
  readonly exchangeIds: string[]
  /** Exchanges whose request carried >= 1 host-substituted `user.secret` vault value (a login replay). */
  readonly vaultSecretExchangeIds: Set<string>
}

interface RoundAuthJarLedger {
  nextId: number
  readonly jars: Map<string, JarRecord>
  readonly byExchangeId: Map<string, JarRecord>
}

/** Round-scoped auth jar ledger, released deterministically by `state.deferred` at round end. */
const ROUND_AUTH_JARS = new WeakMap<RoundState, RoundAuthJarLedger>()

const jarMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.jar: ${problem}`, JAR_USAGE)

/** Dependencies injected by `openRoundSandbox` to bind `kovo.jar()` to the round's real wire & frame spine. */
export interface RoundAuthJarsDeps {
  readonly core: ProveHostCore
  readonly state: RoundState
  readonly scriptFile: string
  readonly normalizeScoped: (...args: unknown[]) => NormalizedProveHttpCall
  readonly frameAt: (site: ScriptCallCapture) => (recorded: RecordedProveExchange) => unknown
  readonly gate: <T>(op: () => Promise<T>) => Promise<T>
  readonly cleanupWarnings: ProofCleanupWarning[]
}

/** Reject `cookies` / `redirect: 'follow'` / principal credential headers so jar custody comes solely from the wire. */
function assertHostCustodiedJarInit(init: unknown, call: NormalizedProveHttpCall): void {
  if (init !== undefined) {
    const snapped = snapshotRealmInput(init, 'init', NO_REALM_HANDLES, jarMisuse)
    if (
      snapped !== null &&
      typeof snapped === 'object' &&
      !Array.isArray(snapped) &&
      Object.hasOwn(snapped, 'cookies')
    ) {
      throw jarMisuse('fetch refuses manual cookies; kovo.jar() cookies are host-custodied')
    }
  }
  if (call.redirect === 'follow') {
    throw jarMisuse(
      "fetch refuses redirect: 'follow'; send each Location hop yourself to keep hop custody",
    )
  }
  for (const name of Object.keys(call.req.headers ?? {})) {
    if (CREDENTIAL_HEADERS.has(name.trim().toLowerCase())) {
      throw jarMisuse(
        `fetch refuses credential header "${name}"; kovo.jar() credentials must come from wire transitions`,
      )
    }
  }
}

/** Open the round's `kovo.jar()` factory, wired into the round's isolated broker jars and deterministic teardown. */
export function openRoundAuthJars(deps: RoundAuthJarsDeps): (...args: unknown[]) => SandboxAuthJar {
  const { core, state, scriptFile, normalizeScoped, frameAt, gate, cleanupWarnings } = deps
  const ledger: RoundAuthJarLedger = {
    nextId: 0,
    jars: new Map(),
    byExchangeId: new Map(),
  }
  ROUND_AUTH_JARS.set(state, ledger)
  let afterEachRound: RoundState | null = null
  state.deferred.push(() => {
    for (const jar of ledger.jars.values()) core.wire.endSession(jar.sessionKey)
    ledger.jars.clear()
    ledger.byExchangeId.clear()
    ROUND_AUTH_JARS.delete(state)
  })

  return (...args: unknown[]): SandboxAuthJar => {
    if (args.length > 0) throw jarMisuse('kovo.jar() takes no arguments')
    const jarId = `jar-${++ledger.nextId}`
    const sessionKey = `${state.session}:auth-jar:${jarId}`
    const record: JarRecord = {
      jarId,
      sessionKey,
      exchangeIds: [],
      vaultSecretExchangeIds: new Set(),
    }
    ledger.jars.set(jarId, record)
    core.onCounter?.('coding_prove.auth_jar.opened')

    const fetch = (input: unknown, init?: unknown): Promise<unknown> => {
      const url = urlArgumentOf(input) // read at the call: the gate normalizes later
      const framed = frameAt(captureScriptCall(fetch, scriptFile, 'kovo.jar.fetch'))
      const cleanup = inAfterEachCleanup()
      return gate(async () => {
        const call =
          init === undefined
            ? normalizeScoped(ANONYMOUS_PERSONA, url)
            : normalizeScoped(ANONYMOUS_PERSONA, url, init)
        assertHostCustodiedJarInit(init, call)
        assertNoPostSyncSerialTwin(state, call)
        const on = cleanup
          ? (afterEachRound ??= postVerdictSubRound(state, armerCounterSinkOf(core)))
          : state
        const prepared = await prepareJarExchange(core, on, state, call.req)
        const recorded = await dispatchPreparedExchange(core, on, {
          ...prepared,
          sessionKey: record.sessionKey,
          disableAutoReauth: true,
        })
        if (cleanup) {
          if (recorded.status < 200 || recorded.status > 299) {
            cleanupWarnings.push({
              kind: 'non_2xx',
              round: state.round,
              method: recorded.method,
              path: scrubMintedSecretsFromBody(recorded.path, state),
              status: recorded.status,
            })
          }
        } else {
          record.exchangeIds.push(recorded.exchangeId)
          if (prepared.secrets.kind === 'carried')
            record.vaultSecretExchangeIds.add(recorded.exchangeId)
          ledger.byExchangeId.set(recorded.exchangeId, record)
        }
        const res = framed(recorded)
        refuseRedirectResponse(call.redirect, recorded.status)
        return res
      })
    }

    return Object.freeze({ id: jarId, fetch })
  }
}

const unattested = (
  reason: AuthJarTransitionGapReason,
  detail: string,
): Extract<AuthJarTransitionSeal, { kind: 'unattested' }> => ({
  kind: 'unattested',
  reason,
  detail,
})

/** Wire hops of `jar` strictly before index `end` in jar order (`null` = a hop lacks projected wire custody). */
function jarHopsBefore(
  factLog: ReturnType<typeof evidenceFactLog>,
  jar: JarRecord,
  end: number,
): JarWireHop[] | null {
  const hops: JarWireHop[] = []
  for (const id of jar.exchangeIds.slice(0, end)) {
    const wire = factLog?.getExchange(id)?.wireAuthCustody
    if (!wire) return null
    hops.push({
      presented: wire.wireCredentialAtoms,
      transitions: wire.setCookieTransitions,
      vaultReplay: jar.vaultSecretExchangeIds.has(id) || wire.hostPersonaBinding.kind !== 'unbound',
    })
  }
  return hops
}

/** True iff host order stamps (when present on both) strictly place `a` before `b`. */
function hostOrderPrecedes(
  state: RoundState,
  a: RecordedProveExchange,
  b: RecordedProveExchange,
): boolean {
  if (!(a.seq < b.seq)) return false
  const oa = roundHostOrder(state, a.exchangeId)
  const ob = roundHostOrder(state, b.exchangeId)
  if (
    typeof oa.doneOrder === 'number' &&
    typeof ob.sentOrder === 'number' &&
    !(oa.doneOrder < ob.sentOrder)
  ) {
    return false
  }
  return true
}

/**
 * Seal a host-attested `AuthJarTransitionFact` for `(before, probe, after)` from the round's `kovo.jar()` ledger
 * and the host fact log's broker-projected `wireAuthCustody`. Fails closed on any missing or unverified custody fact.
 */
export function sealAuthJarTransition(
  core: ProveHostCore,
  state: RoundState,
  arms: {
    readonly before: RecordedProveExchange
    readonly probe: RecordedProveExchange
    readonly after: RecordedProveExchange
  },
): AuthJarTransitionSeal {
  const ledger = ROUND_AUTH_JARS.get(state)
  if (!ledger || ledger.jars.size === 0) {
    return unattested(
      'no_auth_jar_opened',
      'no kovo.jar() was opened in this round (record beforeRead -> probe -> afterRead on one kovo.jar())',
    )
  }
  const beforeJar = ledger.byExchangeId.get(arms.before.exchangeId)
  const probeJar = ledger.byExchangeId.get(arms.probe.exchangeId)
  const afterJar = ledger.byExchangeId.get(arms.after.exchangeId)
  if (!beforeJar || !probeJar || !afterJar || beforeJar !== probeJar || probeJar !== afterJar) {
    return unattested(
      'arms_not_on_same_jar',
      'beforeRead, probe, and afterRead must all run on the same kovo.jar() instance (never a vault persona session)',
    )
  }
  const bi = probeJar.exchangeIds.indexOf(arms.before.exchangeId)
  const pi = probeJar.exchangeIds.indexOf(arms.probe.exchangeId)
  const ai = probeJar.exchangeIds.indexOf(arms.after.exchangeId)
  if (
    bi < 0 ||
    pi <= bi ||
    ai <= pi ||
    !hostOrderPrecedes(state, arms.before, arms.probe) ||
    !hostOrderPrecedes(state, arms.probe, arms.after)
  ) {
    return unattested(
      'jar_order_invalid',
      `jar ${probeJar.jarId} exchanges are not in strict host order beforeRead < probe < afterRead`,
    )
  }
  if (pi !== bi + 1 || ai !== pi + 1) {
    return unattested(
      'intervening_jar_exchange',
      `jar ${probeJar.jarId} recorded an intervening exchange inside beforeRead -> probe -> afterRead`,
    )
  }
  // A host-substituted vault value is persona custody the broker never projects as a wire atom (any header / body
  // carrier): `beforeRead` must start credential-free and `afterRead` may ride ONLY the probe-minted credential.
  if (probeJar.vaultSecretExchangeIds.has(arms.before.exchangeId)) {
    return unattested(
      'pre_probe_jar_not_credential_free',
      `beforeRead ${arms.before.exchangeId} carried a user.secret() vault value on jar ${probeJar.jarId}`,
    )
  }
  if (probeJar.vaultSecretExchangeIds.has(arms.after.exchangeId)) {
    return unattested(
      'after_carries_non_probe_credential',
      `afterRead ${arms.after.exchangeId} carried a user.secret() vault value on jar ${probeJar.jarId}`,
    )
  }
  const factLog = evidenceFactLog(core.evidence)
  const beforeFact = factLog?.getExchange(arms.before.exchangeId)
  const probeFact = factLog?.getExchange(arms.probe.exchangeId)
  const afterFact = factLog?.getExchange(arms.after.exchangeId)
  const beforeWire = beforeFact?.wireAuthCustody
  const probeWire = probeFact?.wireAuthCustody
  const afterWire = afterFact?.wireAuthCustody
  if (!beforeWire || !probeWire || !afterWire) {
    return unattested(
      'wire_auth_custody_unprojected',
      'broker wireAuthCustody is absent on beforeRead, probe, or afterRead',
    )
  }
  if (
    beforeWire.hostPersonaBinding.kind !== 'unbound' ||
    probeWire.hostPersonaBinding.kind !== 'unbound' ||
    afterWire.hostPersonaBinding.kind !== 'unbound'
  ) {
    return unattested(
      'after_bound_to_vault_persona',
      `jar ${probeJar.jarId} carried a vault persona binding instead of an isolated anonymous transition`,
    )
  }
  const priorHops = jarHopsBefore(factLog, probeJar, bi)
  if (!priorHops) {
    return unattested(
      'wire_auth_custody_unprojected',
      `a jar ${probeJar.jarId} exchange before beforeRead lacks projected wireAuthCustody`,
    )
  }
  // Pre-probe atoms are tolerated only as vault-free bootstrap mints of this jar riding beforeRead (pure wire algebra).
  const algebra = sealJarAtomAlgebra({
    priorHops,
    before: beforeWire.wireCredentialAtoms,
    probe: {
      presented: probeWire.wireCredentialAtoms,
      transitions: probeWire.setCookieTransitions,
    },
    after: afterWire.wireCredentialAtoms,
  })
  if (algebra.kind === 'unattested') {
    return unattested(algebra.reason, `jar ${probeJar.jarId}: ${algebra.detail}`)
  }
  const carriedMinted = algebra.carriedMinted
  // Freshness: none of the carried minted HMACs may appear in any earlier exchange of this round.
  const priorHmacs = new Set<string>()
  for (const ex of state.exchanges) {
    if (ex.seq >= arms.probe.seq) continue
    const priorWire = factLog?.getExchange(ex.exchangeId)?.wireAuthCustody
    if (!priorWire) {
      return unattested(
        'wire_auth_custody_unprojected',
        `prior exchange ${ex.exchangeId} lacks projected wireAuthCustody`,
      )
    }
    for (const a of priorWire.wireCredentialAtoms) priorHmacs.add(a.valueHmac)
    for (const t of priorWire.setCookieTransitions) {
      if (t.kind === 'minted') priorHmacs.add(t.valueHmac)
    }
  }
  const carriedMintedHmacs = [...new Set(carriedMinted.map(a => a.valueHmac))].sort()
  if (carriedMintedHmacs.some(h => priorHmacs.has(h))) {
    return unattested(
      'minted_credential_not_fresh',
      `credential carried on afterRead ${arms.after.exchangeId} was already observed before probe ${arms.probe.exchangeId}`,
    )
  }
  const transitionedCookies = [...new Set(carriedMinted.map(a => a.name))].sort()
  const elevatedCredentialFingerprint = `jar-elev:${createHash('sha256')
    .update(carriedMintedHmacs.join('\0'))
    .digest('hex')
    .slice(0, 32)}`
  core.onCounter?.('coding_prove.auth_jar.sealed')
  return {
    kind: 'attested',
    fact: Object.freeze({
      jarId: probeJar.jarId,
      sessionKey: probeJar.sessionKey,
      beforeExchangeId: arms.before.exchangeId,
      probeExchangeId: arms.probe.exchangeId,
      afterExchangeId: arms.after.exchangeId,
      carriedMintedHmacs: Object.freeze(carriedMintedHmacs),
      transitionedCookies: Object.freeze(transitionedCookies),
      elevatedCredentialFingerprint,
    }),
  }
}

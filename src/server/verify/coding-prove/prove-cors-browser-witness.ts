/**
 * Host-minted `BrowserCrossOriginReadWitness` producer (`layer: verify`) for the untouched `header_contract`
 * `cors_credentialed_read` kernel rule. The kernel alone decides when a witness is needed (it rejects
 * `cors_browser_witness_missing` only after every header / private-leaf check passed); this module then drives ONE real
 * Chromium credentialed read of the variant's exact URL from the host-minted canary origin through the run browser's
 * persona-scoped port (`ProveCorsReadPort`, boundary-owned credential custody: this layer never sees a cookie). Only when
 * Chromium's own CORS enforcement let the canary page script read the body AND that body carries one of the victim
 * read's private leaves (absent from the anonymous control) does it mint the witness; a blocked read, a read missing every
 * private leaf (e.g. `SameSite` kept the cookie home), or no browser runtime returns no witness, so the kernel keeps its
 * fail-closed rejection. Never fabricated: the leaked-leaf digest is computed from the bytes the page script read.
 */
import { createHash, randomUUID } from 'node:crypto'
import type {
  CorsCrossOriginReadOutcome,
  PersonaCorsReadTarget,
} from '../../boundary/browser/cross-site-browser-session.ts'
import { createHostVerifiedExchangeWitness } from '../../kernel/index.ts'
import type { BrowserCrossOriginReadWitness } from '../../kernel/index.ts'
import { evaluateHeaderContract } from '../../kernel/oracles/header-contract.ts'
import {
  extractWireLeafSet,
  privateWireLeaves,
  wireLeafValueDigest,
  type WitnessedWireExchange,
} from '../../kernel/wire-leaves.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'

/** The kernel's own "needs a browser witness" rejection (every header and private-leaf check already passed). */
const CORS_BROWSER_WITNESS_MISSING = 'cors_browser_witness_missing'

/**
 * The run browser's persona-scoped cross-origin read (`bound`: seeds ONLY that persona's issued cookies for the target
 * origin into an isolated Chromium); `unavailable` => no witness is ever produced (the kernel rejects fail-closed).
 */
export type ProveCorsReadPort =
  | {
      readonly kind: 'bound'
      readonly read: (
        persona: string,
        target: PersonaCorsReadTarget,
      ) => Promise<CorsCrossOriginReadOutcome>
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface CorsBrowserWitnessInput {
  readonly canaryOrigin: string
  /** The sealed credentialed variant (its persona, method and exact URL are replayed). */
  readonly victimRead: WitnessedWireExchange
  readonly anonControl: WitnessedWireExchange
  readonly signal: AbortSignal
}

export type CorsBrowserWitnessResult =
  | { readonly kind: 'witnessed'; readonly witness: BrowserCrossOriginReadWitness }
  | { readonly kind: 'none'; readonly code: CorsBrowserWitnessGap; readonly detail: string }

export type CorsBrowserWitnessGap =
  | 'cors_browser_port_unavailable'
  | 'cors_browser_method_not_read'
  | 'cors_browser_no_private_leaf'
  | 'cors_browser_runtime_unavailable'
  | 'cors_browser_read_blocked'
  | 'cors_browser_read_missing_private_leaf'

const none = (code: CorsBrowserWitnessGap, detail: string): CorsBrowserWitnessResult => ({
  kind: 'none',
  code,
  detail,
})

const readMethodOf = (method: string): 'GET' | 'HEAD' | null => {
  const m = method.toUpperCase()
  return m === 'GET' || m === 'HEAD' ? m : null
}

/** Seeded vs Chromium-attached cookie counts (CDP ExtraInfo; `unobserved` when no ExtraInfo arrived). */
function cookieCustodyOf(
  outcome: Exclude<CorsCrossOriginReadOutcome, { kind: 'unavailable' }>,
): string {
  const attached = outcome.attachedCookies === null ? 'unobserved' : String(outcome.attachedCookies)
  return `${outcome.seededCookies} cookie(s) seeded, ${attached} attached by Chromium`
}

/** The first leaf of the page-read body whose value digest is a victim-private leaf of the witnessed read. */
function leakedLeafDigest(
  outcome: Extract<CorsCrossOriginReadOutcome, { kind: 'read' }>,
  privateDigests: ReadonlySet<string>,
): string | null {
  const read = extractWireLeafSet({ body: outcome.body, contentType: outcome.contentType })
  for (const leaf of read.leaves) {
    const digest = wireLeafValueDigest(leaf.value)
    if (privateDigests.has(digest)) return digest
  }
  return null
}

/** Drive one real Chromium cross-origin read and mint the witness only from what the canary page actually read. */
export async function produceCorsBrowserWitness(
  port: ProveCorsReadPort,
  input: CorsBrowserWitnessInput,
): Promise<CorsBrowserWitnessResult> {
  if (port.kind === 'unavailable') return none('cors_browser_port_unavailable', port.reason)
  const v = input.victimRead
  const method = readMethodOf(v.method)
  if (!method) return none('cors_browser_method_not_read', v.method)
  const diff = privateWireLeaves(v, input.anonControl)
  if (diff.reason) return none('cors_browser_no_private_leaf', diff.reason)
  const privateDigests = new Set(diff.leaves.map(l => wireLeafValueDigest(l.value)))
  const outcome = await port.read(v.principal, {
    canaryOrigin: input.canaryOrigin,
    targetUrl: new URL(v.path, v.origin).href,
    method,
    signal: input.signal,
  })
  switch (outcome.kind) {
    case 'unavailable':
      return none('cors_browser_runtime_unavailable', outcome.reason)
    case 'blocked':
      return none('cors_browser_read_blocked', `${outcome.detail}; ${cookieCustodyOf(outcome)}`)
    case 'read':
      break
  }
  const digest = leakedLeafDigest(outcome, privateDigests)
  if (!digest) {
    return none(
      'cors_browser_read_missing_private_leaf',
      `status ${outcome.status}, ${cookieCustodyOf(outcome)}`,
    )
  }
  const bodyDigest = createHash('sha256').update(outcome.body, 'utf8').digest('hex')
  return {
    kind: 'witnessed',
    witness: Object.freeze({
      hostWitness: createHostVerifiedExchangeWitness(
        `cors-browser-${randomUUID()}`,
        'proof_receipt',
        bodyDigest,
      ),
      engine: 'chromium' as const,
      isolated: true,
      crossOriginRead: true,
      canaryOrigin: input.canaryOrigin,
      leakedLeafDigest: digest,
    }),
  }
}

/** The round's live browser binding (`unavailable` => no cross-origin read port). */
function corsReadPortOf(core: Pick<ProveHostCore, 'browser'>): ProveCorsReadPort {
  return core.browser.kind === 'bound'
    ? core.browser.crossOriginRead
    : { kind: 'unavailable', reason: core.browser.reason }
}

/**
 * `cors_credentialed_read` settlement: the kernel first judges the round with no browser witness; only its own
 * `cors_browser_witness_missing` rejection (every header / private-leaf check already passed) triggers the real Chromium
 * read, and the kernel re-judges with the host-minted witness. Any gap keeps the kernel's fail-closed rejection and is
 * returned as `witnessGap` (code + host detail) for the rejection hint; the kernel verdict is relayed untouched.
 */
export async function settleCorsCredentialedRead(
  core: Pick<ProveHostCore, 'browser' | 'onCounter'>,
  state: Pick<RoundState, 'signal'>,
  arms: Omit<CorsBrowserWitnessInput, 'signal'>,
) {
  const judge = (browserExecWitness: BrowserCrossOriginReadWitness | null) =>
    evaluateHeaderContract({ mode: 'cors_credentialed_read', ...arms, browserExecWitness })
  const first = judge(null)
  if (first.confirmed || first.rejectedBy !== CORS_BROWSER_WITNESS_MISSING)
    return { verdict: first, witnessGap: '' }
  const produced = await produceCorsBrowserWitness(corsReadPortOf(core), {
    ...arms,
    signal: effectiveRoundSignal(state.signal),
  })
  if (produced.kind === 'none') {
    core.onCounter?.(`coding_prove.cors_browser_witness.${produced.code}`)
    return {
      verdict: first,
      witnessGap: `host browser witness: ${produced.code} (${produced.detail})`,
    }
  }
  core.onCounter?.('coding_prove.cors_browser_witness.minted')
  return { verdict: judge(produced.witness), witnessGap: '' }
}

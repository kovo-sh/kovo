/**
 * Live principal-write seal (`layer: verify`). A proof round dials the live target while an explore round of a forkable
 * lab dials a disposable fork, so a proof write that elevates a shared persona on the live target cannot be reverted by
 * a later explore round: the revert dies with its fork and the persona stays elevated for the rest of the run.
 *
 * On a forkable target a state-changing hop that would dial the live target AND addresses a shared run persona's own
 * principal is therefore refused before the wire, in explore and proof rounds, on `kovo.http` hops (every host arm
 * included), `user.loginAs` handshake hops, every scoped browser page's requests (`prove-live-page-write-seal.ts`; a `user.newPage` hop once more at its
 * send tick) and cross-site page hops (judged at their proxy, `prove-cross-site-port.ts`) alike. The same script inside
 * `kovo.fork` runs its setup, probe and revert in one universe, which is discarded whole.
 *
 * Which principal a path addresses is the run broker's wire-attested self-principal ledger, never a name, route or field
 * list. The ledger learns ids as the run reads them, so a round whose live write to that path was already admitted keeps
 * the path: its own revert must reach the universe the write changed. Not covered: a write naming its subject only in
 * the body or through another record's id. A target that cannot fork keeps its live rounds. An approved origin the fork
 * does not serve is the live target too, and is judged like the primary one.
 *
 * Every refusal is also handed to the round's agent (`refusedWrites`), so the write stays open work of the run.
 */
import type { PageClientMessage } from '../../boundary/browser/wire-tap-request-guard.ts'
import { normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { WS_EXCHANGE_METHOD } from '../../core/http/request-method.ts'
import type { RefusedWriteForkFact } from '../../core/ports/kovo-scan-runtime.ts'
import {
  liveHopConcern,
  liveHopRefusalMessage,
  type LiveHop,
  type LiveHopConcern,
} from '../../protocol/live-hop-concern.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { targetIsForkable } from './prove-fork-checkout.ts'
import { KOVO_FORK_USAGE, type HopDial } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { addressesSharedRunPrincipal } from './prove-temporal-subject-custody.ts'

const CROSS_SITE_USAGE =
  "const page = await xs.newPage(owner) // the page's form / fetch acts on a record this round created"

const CROSS_SITE_SOCKET_USAGE =
  "const page = await xs.newPage(owner) // the page's script opens the socket and only reads what arrives"

/** The plane a guarded hop rides: one a script can move into `kovo.fork`, or a cross-site page, whose round forks whole. */
type LiveWritePlane = 'forkable' | 'cross_site'

/** The broker plane each guarded hop kind rides, so the refusal reads as the broker's would. */
const PLANES = {
  forkable: { http: 'script_http', tunnel: 'page_http', ws: 'page_ws' },
  cross_site: { http: 'cross_site_http', tunnel: 'cross_site_tunnel', ws: 'cross_site_ws' },
} as const satisfies Record<LiveWritePlane, Record<'http' | 'tunnel' | 'ws', LiveHop['plane']>>

/** Whether the round already recorded a state-changing hop to `url`'s path on the live target. */
const wroteLive = ({ exchanges, fork }: Pick<RoundState, 'exchanges' | 'fork'>, url: URL) =>
  exchanges.some(
    e =>
      e.origin === url.origin &&
      e.path === url.pathname &&
      !isReplaySafeReadMethod(e.method) &&
      !fork.scopes.some(s => s.exchangeId === e.exchangeId),
  )

/** The concern of `hop` (`null`: none), read by the one rule every live-target guard applies. */
const concernOf = (core: ProveHostCore, hop: LiveHop) =>
  liveHopConcern(hop, path => addressesSharedRunPrincipal(core, path))

/** The round a seal judges a hop of. */
type SealedRound = Pick<RoundState, 'signal' | 'clock' | 'caller'>

/** What a refused hop would have written to: its method and route shape, or an unread tunnel's authority. */
function refusedOperationOf(hop: LiveHop): { readonly method: string; readonly route: string } {
  switch (hop.kind) {
    case 'http_request':
      return { method: hop.method, route: normalizeRouteShape(hop.url.pathname) }
    case 'ws_upgrade':
      return { method: WS_EXCHANGE_METHOD, route: normalizeRouteShape(hop.url.pathname) }
    case 'ws_c2s_frame':
      return { method: WS_EXCHANGE_METHOD, route: normalizeRouteShape(hop.upgradeUrl.pathname) }
    case 'opaque_tunnel':
      return { method: 'CONNECT', route: hop.authority }
    default:
      return assertNever(hop, 'LiveHop')
  }
}

/** Keep a refused hop as open work of the agent whose round sent it; a round the run itself started has none. */
function keepRefusedWrite(
  { forkUniverse }: ProveHostCore,
  { caller }: SealedRound,
  hop: LiveHop,
): void {
  switch (caller.kind) {
    case 'run_session':
      return
    case 'swarm_worker':
    case 'root_agent': {
      const { method, route } = refusedOperationOf(hop)
      const fork: RefusedWriteForkFact =
        forkUniverse.kind === 'bound'
          ? { kind: 'fork_available' }
          : { kind: 'fork_unavailable', reason: forkUniverse.reason }
      const refusal = { kind: 'live_principal_fork_required', plane: hop.plane } as const
      return caller.refusedWrites.refusedWrite(method, route, fork, refusal)
    }
    default:
      return assertNever(caller, 'RuntimeRoundCaller')
  }
}

/** Refuse `hop`, whose `concern` keeps it off the live target, when the target can fork. */
async function refuseOnForkable(
  core: ProveHostCore,
  state: SealedRound,
  hop: LiveHop,
  concern: LiveHopConcern | null,
  usage: string,
): Promise<void> {
  if (concern === null || !(await targetIsForkable(core, state))) return
  core.onCounter?.('coding_prove.fork.live_principal_write_refused')
  keepRefusedWrite(core, state, hop)
  // The misuse error appends `. Usage: …`, so the sentence's own full stop goes.
  const sentence = liveHopRefusalMessage(concern, hop.plane)
  const message = sentence.endsWith('.') ? sentence.slice(0, -1) : sentence
  throw new ProveSandboxApiMisuseError(
    `fork_scope_unsupported — ${message}`,
    usage,
    'fork_scope_unsupported',
  )
}

/** The host and port `url` dials: a tunnel's scheme says nothing about what it carries (`ws:` rides a CONNECT too). */
const authorityOf = (url: URL): string =>
  `${url.hostname}:${url.port || (url.protocol === 'https:' ? '443' : '80')}`

/**
 * Whether `url` dials the run's live target: every origin the run approved, not its primary one alone, as the broker's
 * judge reads its seal. A page's grant reads no other origin, so none of its sockets opens elsewhere.
 */
const dialsTarget = (core: ProveHostCore, url: URL): boolean =>
  [...core.allowedOrigins].some(origin => authorityOf(new URL(origin)) === authorityOf(url))

/**
 * Refuse a CONNECT tunnel to a forkable live target when no relayed socket dialed it: what it carries is unreadable, so
 * no principal write inside it could be refused one by one. A tunnel to any other host and port is not the target's.
 */
export async function assertNoOpaqueLiveTunnel(
  core: ProveHostCore,
  state: SealedRound,
  url: URL,
  plane: LiveWritePlane,
): Promise<void> {
  if (!dialsTarget(core, url)) return
  const hop: LiveHop = {
    ...{ kind: 'opaque_tunnel', plane: PLANES[plane].tunnel },
    ...{ authority: authorityOf(url), wsPermit: null },
  }
  await refuseOnForkable(core, state, hop, concernOf(core, hop), KOVO_FORK_USAGE)
}

/**
 * Refuse a WebSocket message to a forkable live target unless it is proven read-only. Naming no principal proves
 * nothing: the socket's own session is the subject of a form submit.
 */
export async function assertNoUnprovenLiveMessage(
  core: ProveHostCore,
  state: SealedRound,
  message: PageClientMessage,
  plane: LiveWritePlane,
): Promise<void> {
  if (!dialsTarget(core, message.upgradeUrl)) return
  const hop: LiveHop = { ...message, kind: 'ws_c2s_frame', plane: PLANES[plane].ws }
  const usage = plane === 'cross_site' ? CROSS_SITE_SOCKET_USAGE : KOVO_FORK_USAGE
  await refuseOnForkable(core, state, hop, concernOf(core, hop), usage)
}

/** Refuse `hop` when it would change a shared persona's own principal on the live side of a forkable target. */
export async function assertNoLivePrincipalWrite(
  core: ProveHostCore,
  state: SealedRound & Pick<RoundState, 'exchanges' | 'fork'>,
  hop: { readonly dial: HopDial; readonly method: string; readonly url: URL },
  plane: LiveWritePlane = 'forkable',
): Promise<void> {
  if (hop.dial.kind === 'fork' || !core.allowedOrigins.has(hop.url.origin)) return
  const { method, url } = hop
  const live: LiveHop = { kind: 'http_request', plane: PLANES[plane].http, method, url }
  const concern = concernOf(core, live)
  // The round's own admitted live write to the path: its revert must reach the universe the write changed.
  if (concern === null || wroteLive(state, url)) return
  const usage = plane === 'cross_site' ? CROSS_SITE_USAGE : KOVO_FORK_USAGE
  await refuseOnForkable(core, state, live, concern, usage)
}

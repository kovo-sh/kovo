/**
 * Live principal-write seal (`layer: verify`). A proof round dials the live target while an explore round of a forkable
 * lab dials a disposable fork, so a proof write that elevates a shared persona on the live target cannot be reverted by
 * a later explore round: the revert dies with its fork and the persona stays elevated for the rest of the run.
 *
 * On a forkable target a state-changing hop that would dial the live target AND addresses a shared run persona's own
 * principal is therefore refused before the wire, in explore and proof rounds, on `kovo.http` hops (every host arm
 * included), every scoped browser page's requests (`prove-live-page-write-seal.ts`; a `user.newPage` hop once more at its
 * send tick) and cross-site page hops (judged at their proxy, `prove-fork-cross-site.ts`) alike. The same script inside
 * `kovo.fork` runs its setup, probe and revert in one universe, which is discarded whole.
 *
 * Which principal a path addresses is the run broker's wire-attested self-principal ledger, never a name, route or field
 * list. The ledger learns ids as the run reads them, so a round whose live write to that path was already admitted keeps
 * the path: its own revert must reach the universe the write changed. Not covered: a write naming its subject only in
 * the body or through another record's id. A target that cannot fork keeps its live rounds, and so does an origin the
 * fork does not serve.
 */
import type { PageClientMessage } from '../../boundary/browser/wire-tap-request-guard.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { isProvenReadOnlyClientMessage } from '../../protocol/ws-client-message-proof.ts'
import { targetIsForkable } from './prove-fork-checkout.ts'
import { KOVO_FORK_USAGE, type HopDial } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { addressesSharedRunPrincipal } from './prove-temporal-subject-custody.ts'

const LIVE_PRINCIPAL_WRITE =
  'fork_scope_unsupported — this write addresses the account of a persona every other round shares, and this round ' +
  'runs on the live target: the change would outlive the round, and a revert in an explore round reaches only a ' +
  'disposable fork. Wrap the whole script (setup, probe, revert) in kovo.fork and send it with user.fetch'

const CROSS_SITE_USAGE =
  "const page = await xs.newPage(owner) // the page's form / fetch acts on a record this round created"

const CROSS_SITE_SOCKET_USAGE =
  "const page = await xs.newPage(owner) // the page's script opens the socket and only reads what arrives"

const CROSS_SITE_PRINCIPAL_WRITE =
  'fork_scope_unsupported — this cross-site request changes the account of a persona every other round shares, on the ' +
  'live target (kovo.crossSite never runs on a fork). It was not sent. Aim the page at a record this round created, or ' +
  'at a kovo.users.disposableUser account'

const PAGE_TUNNEL =
  'fork_scope_unsupported — this page opened a TLS tunnel to the live target, and this target can fork: ' +
  'the host cannot judge what such a connection writes, so it cannot keep the page off the accounts other rounds ' +
  'share. It was not opened. Send the request with user.fetch inside kovo.fork instead'

const CROSS_SITE_TLS_TUNNEL =
  'fork_scope_unsupported — this lab target is https and can fork: the host cannot read a cross-site request inside ' +
  'its TLS tunnel, so it cannot keep the page off the accounts other rounds share. It was not sent. Send the ' +
  'request with user.fetch inside kovo.fork instead'

const UNPROVEN_MESSAGE =
  'fork_scope_unsupported — this page sent a WebSocket message to the live target that the host cannot prove read-only, ' +
  'and this target can fork: the message may change the account of a persona every other round shares, even when it ' +
  'names none. It was not sent. '

const PAGE_MESSAGE = `${UNPROVEN_MESSAGE}Send the request with user.fetch inside kovo.fork instead`

const CROSS_SITE_MESSAGE =
  UNPROVEN_MESSAGE +
  'kovo.crossSite never runs on a fork: prove the handshake and what the server sends back on its own'

/** The plane a guarded hop rides: one a script can move into `kovo.fork`, or a cross-site page, which never forks. */
type LiveWritePlane = 'forkable' | 'cross_site'

/** Whether the round already recorded a state-changing hop to `url`'s path on the live target. */
const wroteLive = ({ exchanges, fork }: Pick<RoundState, 'exchanges' | 'fork'>, url: URL) =>
  exchanges.some(
    e =>
      e.origin === url.origin &&
      e.path === url.pathname &&
      !isReplaySafeReadMethod(e.method) &&
      !fork.scopes.some(s => s.exchangeId === e.exchangeId),
  )

const refuseLiveWrite = (
  core: Pick<ProveHostCore, 'onCounter'>,
  problem: string,
  usage: string,
): never => {
  core.onCounter?.('coding_prove.fork.live_principal_write_refused')
  throw new ProveSandboxApiMisuseError(problem, usage, 'fork_scope_unsupported')
}

/** The host and port `url` dials: a tunnel's scheme says nothing about what it carries (`ws:` rides a CONNECT too). */
const authorityOf = (url: URL): string =>
  `${url.hostname}:${url.port || (url.protocol === 'https:' ? '443' : '80')}`

/**
 * Refuse a CONNECT tunnel to a forkable live target when no relayed socket dialed it: what it carries is unreadable, so
 * no principal write inside it could be refused one by one. A tunnel to any other host and port is not the target's.
 */
export async function assertNoOpaqueLiveTunnel(
  core: ProveHostCore,
  state: Pick<RoundState, 'signal' | 'clock'>,
  url: URL,
  plane: LiveWritePlane,
): Promise<void> {
  if (authorityOf(url) !== authorityOf(new URL(core.targetOrigin))) return
  if (!(await targetIsForkable(core, state))) return
  refuseLiveWrite(
    core,
    plane === 'cross_site' ? CROSS_SITE_TLS_TUNNEL : PAGE_TUNNEL,
    KOVO_FORK_USAGE,
  )
}

/**
 * Refuse a WebSocket message to a forkable live target unless it is proven read-only. Naming no principal proves
 * nothing: the socket's own session is the subject of a form submit.
 */
export async function assertNoUnprovenLiveMessage(
  core: ProveHostCore,
  state: Pick<RoundState, 'signal' | 'clock'>,
  message: PageClientMessage,
  plane: LiveWritePlane,
): Promise<void> {
  if (authorityOf(message.upgradeUrl) !== authorityOf(new URL(core.targetOrigin))) return
  if (isProvenReadOnlyClientMessage(message)) return
  if (!(await targetIsForkable(core, state))) return
  if (plane === 'cross_site') refuseLiveWrite(core, CROSS_SITE_MESSAGE, CROSS_SITE_SOCKET_USAGE)
  refuseLiveWrite(core, PAGE_MESSAGE, KOVO_FORK_USAGE)
}

/** Refuse `hop` when it would change a shared persona's own principal on the live side of a forkable target. */
export async function assertNoLivePrincipalWrite(
  core: ProveHostCore,
  state: Pick<RoundState, 'signal' | 'clock' | 'exchanges' | 'fork'>,
  hop: { readonly dial: HopDial; readonly method: string; readonly url: URL },
  plane: LiveWritePlane = 'forkable',
): Promise<void> {
  if (hop.dial.kind === 'fork' || isReplaySafeReadMethod(hop.method)) return
  if (hop.url.origin !== new URL(core.targetOrigin).origin) return
  if (!addressesSharedRunPrincipal(core, hop.url.pathname)) return
  if (wroteLive(state, hop.url)) return
  if (!(await targetIsForkable(core, state))) return
  if (plane === 'cross_site') refuseLiveWrite(core, CROSS_SITE_PRINCIPAL_WRITE, CROSS_SITE_USAGE)
  refuseLiveWrite(core, LIVE_PRINCIPAL_WRITE, KOVO_FORK_USAGE)
}

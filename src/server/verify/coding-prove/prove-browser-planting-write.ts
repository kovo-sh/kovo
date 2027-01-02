/**
 * Host-observed stored-XSS planting writes of a `browser_exec` round (`layer: verify`, C104b Change 4 / Edge E4).
 *
 * A planting write is a non-read exchange that carried the round's minted handle and that the target accepted
 * (`WriteAcceptance`, stamped by the round ledger's one commit). Three commit shapes exist:
 *   - `accepted_2xx`: the write answered `2xx`;
 *   - `post_redirect_get`: the write answered the kernel's own Post-Redirect-Get (`exchangeIsPostRedirectGet`: a
 *     same-origin `302` / `303` that is never a login / SSO sink);
 *   - `ws_conversation`: a settled WebSocket conversation that sent every planned frame. A refused upgrade, or a
 *     conversation that failed, was cut or left a frame unsent after its `101`, is no write.
 *
 * A PRG response alone is not a commit witness: a server-rendered form that fails validation also answers `302` /
 * `303` back to the form and flashes the submitted value into the WRITER's own session, so the writer re-renders its
 * own unsaved input. A PRG write therefore binds a render only when the viewer is a principal DISTINCT from the writer
 * (`bindPlantingWriteViewer`): a distinct session cannot see the writer's flash, so its render is the commit witness.
 * A WebSocket conversation binds the same way: a server may refuse a frame in-band, and no status says so.
 */
import { exchangeIsPostRedirectGet } from '../../kernel/support/typed-outcome.ts'
import { assertNever } from '../../run-status.ts'
import { hostHopOf, type WriteAcceptance } from './prove-host-hop.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf, isHttp2xx, pathSegmentsOf } from './prove-request-targets.ts'

/** How the planting write committed on the wire. */
export type PlantingWriteCommit = 'accepted_2xx' | 'post_redirect_get' | 'ws_conversation'

export interface HandlePlantingWrite {
  readonly exchange: RecordedProveExchange
  readonly commit: PlantingWriteCommit
}

export type PlantingWriteViewerBinding =
  | { readonly kind: 'bound'; readonly write: HandlePlantingWrite }
  /** A PRG or WebSocket write viewed by its own writer: its own unsaved input is indistinguishable from a commit. */
  | { readonly kind: 'self_render_unwitnessed'; readonly write: HandlePlantingWrite }

/**
 * Commit shape of a non-read exchange; `null` = refused, a non-PRG redirect (an auth bounce stored nothing), or a
 * WebSocket conversation that never settled. Shared with the OOB stored-flow create (`oob/host-arms.ts`). A hop no
 * persona sent has no stamped acceptance and is read by its status, under which a bare `101` is never a commit.
 */
export function plantingWriteCommitOf(e: RecordedProveExchange): PlantingWriteCommit | null {
  const acceptance: WriteAcceptance = hostHopOf(e)?.acceptance ?? { kind: 'http', status: e.status }
  switch (acceptance.kind) {
    case 'http':
      if (isHttp2xx(acceptance.status)) return 'accepted_2xx'
      return exchangeIsPostRedirectGet(e) ? 'post_redirect_get' : null
    case 'ws_conversation':
      return 'ws_conversation'
    case 'ws_refused':
    case 'ws_unsettled':
      return null
    default:
      return assertNever(acceptance, 'WriteAcceptance')
  }
}

/**
 * Every planting write among the first `priorCount` exchanges (those completed before the render began) that carried
 * `handle`, decoded as a non-read operation, and committed (`plantingWriteCommitOf`), in ledger order.
 */
export function findHandlePlantingWrites(
  exchanges: readonly RecordedProveExchange[],
  priorCount: number,
  handle: string,
): readonly HandlePlantingWrite[] {
  const writes: HandlePlantingWrite[] = []
  for (const exchange of exchanges.slice(0, priorCount)) {
    if (!exchange.usedHandles.includes(handle) || decodedRequestOf(exchange).isReadOperation)
      continue
    const commit = plantingWriteCommitOf(exchange)
    if (commit !== null) writes.push({ exchange, commit })
  }
  return writes
}

/**
 * Bind a planting write to the persona whose render settles it. A `2xx` write binds any viewer (the kernel still
 * demands writer / viewer separation itself); a PRG or WebSocket write binds only a distinct-principal viewer, the commit
 * witness that rules out the writer's own echo, and emits `coding_prove.browser_exec.{prg,ws}_planting_write_bound`.
 */
export function bindPlantingWriteViewer(
  write: HandlePlantingWrite,
  viewer: string,
  emitCounter: (name: string) => void,
): PlantingWriteViewerBinding {
  switch (write.commit) {
    case 'accepted_2xx':
      return { kind: 'bound', write }
    case 'post_redirect_get':
      if (viewer === write.exchange.actorPersona) return { kind: 'self_render_unwitnessed', write }
      emitCounter('coding_prove.browser_exec.prg_planting_write_bound')
      return { kind: 'bound', write }
    case 'ws_conversation':
      if (viewer === write.exchange.actorPersona) return { kind: 'self_render_unwitnessed', write }
      emitCounter('coding_prove.browser_exec.ws_planting_write_bound')
      return { kind: 'bound', write }
    default:
      return assertNever(write.commit, 'PlantingWriteCommit')
  }
}

const resourceSegmentsOf = (path: string): string[] => pathSegmentsOf(path).filter(s => s !== '')

/**
 * The write path equals the read-back path or extends it segment-wise (an action on the read resource). A root read
 * (`/`, zero segments) names no resource, so it binds only a write that is itself the root: the empty prefix never
 * vacuously matches every write path.
 */
function writeActsOnReadResource(writePath: string, readPath: string): boolean {
  const write = resourceSegmentsOf(writePath)
  const read = resourceSegmentsOf(readPath)
  if (read.length === 0) return write.length === 0
  return read.length <= write.length && read.every((s, i) => write[i] === s)
}

/**
 * The planting writes that ORIGINATE the minted nonce, in ledger order (the attribution set for the one-writer check).
 *
 * A handle-carrying write by actor X is a read-back echo, not an independent plant, when an earlier originating write
 * by a distinct actor Y exists and, strictly between the two on the host ledger, an exchange of X that did NOT carry
 * the handle received a response body holding the nonce under a credential other than Y's: the server already served
 * Y's stored nonce to X, so X re-submitted server-held content (a form round-tripping a stored field). The read-back
 * binds only a write to the resource that served the nonce: same origin, and the write path equals the read-back path
 * or extends it segment-wise (an action on that resource). A write elsewhere, including a shorter collection path that
 * may create a fresh record, is X's own plant, which a later X render may execute instead of Y's (escaped) stored copy. Without that bound host-observed read-back (a self-plant elsewhere, a reflected
 * echo, a shared session, a clipped body), X's write stays an originator and several originating actors still fail
 * closed (`browser_exec_write_actor_ambiguous`).
 */
export function originatingPlantingWrites(
  exchanges: readonly RecordedProveExchange[],
  writes: readonly HandlePlantingWrite[],
  mint: { readonly handle: string; readonly nonce: string },
): readonly HandlePlantingWrite[] {
  if (mint.nonce.length === 0) return writes
  const indexOf = new Map(exchanges.map((e, i) => [e.exchangeId, i]))
  const originators: { readonly write: HandlePlantingWrite; readonly at: number }[] = []
  for (const write of writes) {
    const at = indexOf.get(write.exchange.exchangeId)
    if (at === undefined) return writes
    const { actorPersona: actor, origin, path } = write.exchange
    const echoes = originators.some(
      o =>
        o.write.exchange.actorPersona !== actor &&
        exchanges
          .slice(o.at + 1, at)
          .some(
            r =>
              r.actorPersona === actor &&
              r.origin === origin &&
              writeActsOnReadResource(path, r.path) &&
              r.credentialFingerprint !== o.write.exchange.credentialFingerprint &&
              !r.usedHandles.includes(mint.handle) &&
              r.responseBody.includes(mint.nonce),
          ),
    )
    if (!echoes) originators.push({ write, at })
  }
  return originators.map(o => o.write)
}

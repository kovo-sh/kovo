/**
 * The hop types of prove-host wire dispatch (`layer: verify`): one `kovo.http` hop prepared for the wire and its answered
 * send, with what one send of it reads off it. `prove-host-dispatch.ts` builds, sends and records both.
 */
import type { NoOriginTurn } from '../../boundary/transport/origin-quiesce-barrier.ts'
import { mapResult, type Result } from '../../core/fx/result.ts'
import type {
  RuntimeHostCookieCustody,
  RuntimeHttpResponse,
  RuntimeRouteStamp,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { HopRide } from './prove-auth-jar-account.ts'
import type { HopJarBearer } from './prove-auth-jar-bearer.ts'
import type { HopDial } from './prove-fork-universe.ts'
import {
  NO_HOP_VAULT_SECRETS,
  type HopSecretDraw,
  type HopWireForm,
} from './prove-hop-vault-secrets.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { NonceRecipient, NonceRelease } from './prove-handle-subst.ts'
import type { DbWriteBracketOpening } from './prove-db-row-bracket.ts'
import type { HopPlantProvenance } from './prove-quiet-window.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import type { ProveWireBody } from './prove-http-body.ts'
import type { ProveHopQuiesce } from './prove-round-quiesce.ts'
import type { RoundState } from './prove-round-state.ts'
import { atUnspentFactorStep } from './prove-step-up-factor-mint.ts'
import { wireRouteOf } from './prove-wire-diff.ts'

/** One `kovo.http` request resolved for the wire (handles substituted, scope pinned) but not yet sent. */
export interface PreparedExchange {
  readonly persona: string
  /** `jar`: sent as `anonymous` on the jar's session, and recorded as whom its wire credentials prove. */
  readonly ride: HopRide
  readonly rawReq: ProveHttpRequest
  readonly followRedirects: boolean
  readonly signal: AbortSignal
  readonly method: string
  readonly rawHeaders: NonNullable<HeaderBag>
  readonly rawBody: string | undefined
  readonly wireBody: ProveWireBody | undefined
  readonly usedHandles: ReadonlySet<string>
  readonly resolvedHref: string
  readonly resolvedUrl: URL
  readonly resolvedHeaders: NonNullable<HeaderBag>
  readonly resolvedWireBody: ProveWireBody | undefined
  readonly resolvedBody: string | undefined
  /** Who the hop hands its substituted plaintext to. */
  readonly recipient: NonceRecipient
  /**
   * `carried`: `resolvedHeaders` / `resolvedBody` still hold secret placeholders. Each send draws its own wire form
   * ({@link SentExchange.wire}) and the round records the labeled one (`prove-hop-vault-secrets.ts`).
   */
  readonly secrets: HopSecretDraw
  /** The `kovo.jar({ bearer })` custody the hop runs under; `none` on every other hop. */
  readonly jarBearer: HopJarBearer
  /** Broker 401 re-auth retry off: after a recorded revocation event. */
  readonly disableAutoReauth: boolean
  /**
   * `chain_ablation_decoy`: a chain value ablation control (stamped `ablation_control`, never custody).
   */
  readonly wireArm: 'hop' | 'chain_ablation_decoy'
  /** P5C: where the hop's socket dials (captured at prepare time: the live target, or a checked-out fork universe). */
  readonly dial: HopDial
  /** C100 M3: the hop's host plant provenance (its URL's planted twin keys), input of its isolation witness. */
  readonly plant: HopPlantProvenance
  /** The round jar session key the hop rides (the round's own, or one of its ephemeral anonymous control jars). */
  readonly sessionKey: string
  /** The hop's settlement tag at send time: a host arm's own tag, or `probe` on a claimed `kovo.diff` probe hop. */
  readonly hopRole: string | undefined
  /** P27-KU1: whether the round's DB write bracket opened on this hop (its landing reads `s2PostProbe`, E8). */
  readonly dbPreWindow: DbWriteBracketOpening
  /**
   * DJ-AFL S3b: the host readback bracket's raw `Cookie` custody / frozen-fork swap, or the one vault credential a
   * session read presents alone (`hopVaultAtomOf`); `none` on every other hop.
   */
  readonly hostCookieCustody: { readonly kind: 'none' } | RuntimeHostCookieCustody
}

/** A hop's response with its BH83 host order stamps (handed to the transport / response landed). */
export interface SentExchange {
  readonly res: RuntimeHttpResponse
  readonly sentOrder: number
  readonly doneOrder: number
  /** The headers / body the answered send put on the wire, and what of them the round may record. */
  readonly wire: HopWireForm
  /** The sink nonces the hop released, recorded before it was handed to the transport. */
  readonly releases: readonly NonceRelease[]
}

/** The hop's surfaceable route; a decoy, fork replay or host cookie-custody readback is host-internal (no stamp). */
export function routeStampOf(
  state: RoundState,
  p: PreparedExchange,
): { readonly routeStamp?: RuntimeRouteStamp } {
  const { kind } = p.hostCookieCustody
  if (p.wireArm !== 'hop' || (kind !== 'none' && kind !== 'cookies_alone')) return {}
  const { origin, pathname: path } = p.resolvedUrl
  const wireRoute = wireRouteOf({ rawRequestUrl: p.rawReq.url, origin, path })
  return { routeStamp: { round: state.round, wireRoute } }
}

/** What one send of a hop goes out with: its wire form, and the admission that was good when that form was drawn. */
export interface DrawnSend {
  readonly wire: HopWireForm
  readonly admission: ProveHopQuiesce
}

/**
 * The wire form a send of `p` carries now (a factor code whose step was spent meanwhile waits for the next one). `pause`
 * may give the round's hold back and ask again, so `admissionOf` is read right before each draw: after a refusal no code
 * is drawn.
 */
export async function drawHopWire(
  core: ProveHostCore,
  state: RoundState,
  p: PreparedExchange,
  admissionOf: () => Result<ProveHopQuiesce, NoOriginTurn>,
  pause: (wait: () => Promise<void>) => Promise<void>,
): Promise<Result<DrawnSend, NoOriginTurn>> {
  const { secrets } = p
  if (secrets.kind === 'none') {
    const wire = { headers: p.resolvedHeaders, body: p.resolvedBody, secrets: NO_HOP_VAULT_SECRETS }
    return mapResult(admissionOf(), admission => ({ admission, wire }))
  }
  const draw = () => mapResult(admissionOf(), admission => ({ admission, wire: secrets.draw(p) }))
  return atUnspentFactorStep(core, state, p.signal, draw, pause)
}

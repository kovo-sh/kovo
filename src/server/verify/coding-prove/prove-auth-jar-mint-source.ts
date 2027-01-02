/**
 * `kovo.jar({ bearer, from })` (`layer: verify`): bind a jar to the token a response of this round already minted.
 *
 * `from` names one recorded exchange, never bytes the script holds: only the very response object the host handed the
 * script resolves (`roundExchangeIdOfResponse`), and only to a row of the running round. That row must be
 *  - a whole `2xx` answer to a state-changing request: a token a read serves may be a standing key no one just minted;
 *  - of the copy of the target the round dials now;
 *  - sent without a persona's vault value: that login is the persona's own session, never a fresh credential;
 *  - on a `kovo.jar()`, sent before any hop that carried a persona's own secret: from that login on the jar may act as the
 *    persona while its hops are recorded as `anonymous`, so its token would be stated as minted by nobody signed in.
 * `JarBearerCustody.adopt` then applies its freshness rules. A held token is masked out of the
 * recorded row, which was committed before the host knew the leaf held a credential.
 */
import { redeemedForkScopeOf } from '../../boundary/transport/broker-redeemed-tokens.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { isWholeOkStatus } from '../../protocol/wire-outcome.ts'
import {
  countBearerOutcome,
  sameCopy,
  type JarBearerCustody,
  type JarBearerGap,
  type JarBearerRefusal,
  type MintSourceGap,
  type MintSourceRefusal,
} from './prove-auth-jar-bearer.ts'
import { roundExchangeIdOfResponse } from './prove-diff.ts'
import { activeDialOf } from './prove-fork-round-ledger.ts'
import { forkDialWireOf } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RealmSnapshotKey, RealmSnapshotPolicy } from './prove-realm-snapshot.ts'
import { mintedForkScopeOf } from './prove-redeemed-token-custody.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { parseStructuredProveResponse } from './prove-sandbox-api.ts'

/** Why `from` binds no token (closed). */
type JarMintSourceGap = MintSourceGap | JarBearerGap

/** A gap read off the recorded mint, before the host looks at its token. */
type RecordedMintGap = Exclude<JarMintSourceGap, 'minted_bearer_custody_refused'>

/** What each refusal tells the script to do next. */
const GAP_MOVE = {
  from_not_round_response:
    'pass the response object a user.fetch / jar.fetch of this round returned (never a copy, a clone or its JSON)',
  from_safe_method:
    'only the response of a state-changing request mints a token; a GET may serve a standing key',
  from_carried_vault_secret:
    "that request carried a user.secret() value, so its token is the persona's own session; send the login on " +
    "kovo.jar({ bearer: '/access_token' }) instead",
  from_persona_signed_in_jar:
    "an earlier request of that jar carried a user's own secret, so its token may be that user's; mint it with that " +
    "user's own fetch (const mint = await user.fetch(url, { method: 'POST' })), or on a jar that never sent the secret",
  minted_bearer_universe_split:
    'the token was minted on another copy of the target than this round now reaches; mint and open the jar on one copy',
  mint_not_whole_2xx: 'the minting response must be a whole 2xx',
  minted_bearer_unreadable:
    'the response holds no single string at the bearer pointer; name the JSON leaf that holds the token',
  minted_bearer_request_echo:
    'the minting request already carried that value, so the target minted nothing',
  minted_bearer_not_fresh:
    'another exchange of the run already carried that token; mint a new one in this round',
  minted_bearer_prefix_unread:
    'the host did not record which copy of the target minted the token; mint a new one in this round',
  minted_bearer_custody_refused:
    'the value is no bearer the host may hold (a persona credential, a masked value, or off the token grammar); ' +
    'mint one token per jar',
} satisfies Record<JarMintSourceGap, string>

/** Snapshot policy of the `kovo.jar()` options: `from` crosses by reference, only ever as a `WeakMap` key (never read). */
export const JAR_OPTION_HANDLES: RealmSnapshotPolicy = Object.freeze({
  keepsHandle: (_v: object, path: readonly RealmSnapshotKey[]) =>
    path.length === 1 && path[0] === 'from',
})

/** What the jar that sent a mint knows of the secrets its hops carried. */
interface MintJar {
  /** Its exchanges, in the order they were sent. */
  readonly exchangeIds: readonly string[]
  readonly vaultSecretExchangeIds: ReadonlySet<string>
  readonly personaSecretExchangeIds: ReadonlySet<string>
}

/** The jar that sent an exchange (`undefined`: none did). */
type MintJarOf = (exchangeId: string) => MintJar | undefined

/** Why the secrets `jar` sent up to its hop `mintId` leave the token's minter unknown, or `null`. */
function jarSecretGapOf(jar: MintJar | undefined, mintId: string): RecordedMintGap | null {
  if (jar === undefined) return null
  if (jar.vaultSecretExchangeIds.has(mintId)) return 'from_carried_vault_secret'
  const before = jar.exchangeIds.slice(0, jar.exchangeIds.indexOf(mintId))
  return before.some(id => jar.personaSecretExchangeIds.has(id))
    ? 'from_persona_signed_in_jar'
    : null
}

/** The exchange `from` names, or why it can mint nothing. */
function mintOf(
  state: RoundState,
  from: unknown,
  jarOf: MintJarOf,
): RecordedProveExchange | RecordedMintGap {
  const id = roundExchangeIdOfResponse(from)
  const mint = typeof id === 'string' ? state.exchanges.find(e => e.exchangeId === id) : undefined
  if (mint === undefined) return 'from_not_round_response'
  if (isSafeMethod(mint.method)) return 'from_safe_method'
  const { status, responseHeaders } = mint
  if (!isWholeOkStatus(status) || status === 206 || carriesBrokerCutMark(responseHeaders))
    return 'mint_not_whole_2xx'
  return jarSecretGapOf(jarOf(mint.exchangeId), mint.exchangeId) ?? mint
}

/**
 * Bind `custody` to the token the response `from` minted and return the origin that minted it. Any refusal throws `fail(problem)` with nothing sent and nothing held.
 */
export function adoptMintedBearer(
  core: ProveHostCore,
  state: RoundState,
  custody: JarBearerCustody,
  from: unknown,
  jarOf: MintJarOf,
  fail: (problem: string) => Error,
): string {
  const refuse = (refusal: JarBearerRefusal | MintSourceRefusal): Error => {
    countBearerOutcome(core, refusal)
    const { reason } = refusal
    return fail(`from: ${reason}: ${GAP_MOVE[reason]}`)
  }
  const mint = mintOf(state, from, jarOf)
  if (typeof mint === 'string') throw refuse({ kind: 'refused', reason: mint })
  const mintedOn = mintedForkScopeOf(state.fork, mint.exchangeId)
  const { forkDial } = forkDialWireOf(activeDialOf(state.fork))
  if (!sameCopy(mintedOn, redeemedForkScopeOf(forkDial, requireCanonicalOrigin(mint.origin))))
    throw refuse({ kind: 'refused', reason: 'minted_bearer_universe_split' })
  const outcome = custody.adopt(core, state.session, mint, mintedOn)
  if (outcome.kind === 'refused') throw refuse(outcome)
  countBearerOutcome(core, outcome)
  state.choreography.transcript.rewrite(state, e =>
    e.exchangeId === mint.exchangeId ? maskedMint(custody, e) : e,
  )
  return mint.origin
}

/** `mint` with the held token masked out of every response plane it records. */
function maskedMint(custody: JarBearerCustody, mint: RecordedProveExchange): RecordedProveExchange {
  const { responseTrailers, binaryCustody } = mint
  const { headers, body, ...planes } = custody.masked({
    headers: mint.responseHeaders,
    body: mint.responseBody,
    ...(responseTrailers === undefined ? {} : { trailers: responseTrailers }),
    ...(binaryCustody === undefined ? {} : { binaryCustody }),
  })
  return {
    ...mint,
    responseHeaders: headers,
    responseBody: body,
    responseJson: parseStructuredProveResponse(body, headers),
    ...(planes.trailers === undefined ? {} : { responseTrailers: planes.trailers }),
    ...(planes.binaryCustody === undefined ? {} : { binaryCustody: planes.binaryCustody }),
  }
}

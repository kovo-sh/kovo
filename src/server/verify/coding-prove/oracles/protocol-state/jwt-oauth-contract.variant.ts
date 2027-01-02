/**
 * `protocol_state` variant `jwt_oauth_bypass` (`layer: verify`): the valid baseline, invalid control, tampered probe
 * and unauthenticated control arms, plus c55 M2 wire-token custody. The forged arms must be provably credential-free
 * apart from the token the script presented, and a probe replaying an in-run issued credential is genuine auth. Each
 * arm is its role's causal receipt (`causalRoleReceipts`): an ambiguous role binding is a named gap, never a guess. A
 * tag-free `kovo.probe` round reads its `observe` read as `baseline`; an unbound `unauthControl` is the host's.
 * P2-2B-2: the causal kernel is the round's ONLY verdict source: the producer (`prove-causal-jwt-producer.ts`) arms the
 * `JwtOauthBypassCausalRequest` from the round's own wire facts and `kernel.evaluateCausalProof` settles it; a round
 * the producer cannot arm is a named custody gap, never a confirmation.
 */
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { attestWireCustody } from '../../../../boundary/transport/broker-wire-custody.ts'
import { jwsIn, requestSlotJws } from '../../../../kernel/support/jwt-wire-carrier.ts'
import {
  type JwtCausalCustody,
  type JwtCausalUnarmedReason,
  probeJwsSha256Of,
  settleJwtOauthBypassCausal,
  slotRequestOf,
} from '../../prove-causal-jwt-producer.ts'
import { causalRoleReceiptGap, causalRoleReceipts } from '../../prove-exchange-views.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { derivedJwsArmOf } from '../../prove-derived-jws-arm.ts'
import { evidenceFactLog } from '../../prove-host-ports.ts'
import { projectKernelExchange } from '../../prove-prior-run-grants.ts'
import {
  armCustodyOf,
  contractOf,
  NO_CONFIRMED_VETO,
  type ProtocolVariant,
} from '../../prove-protocol-state-contracts.ts'
import {
  armJarCustodyOf,
  FORGED_ARM_CUSTODY_GAP,
  isCredentialFreeForgedArm,
  replaysRoundIssuedCredential,
} from '../../prove-protocol-wire-credentials.ts'
import type { ResolvedProtocolCustodySubGap } from '../../prove-reject-facts-types.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'
import type { RoundState } from '../../prove-round-state.ts'

/** Whether a persona's vault credential (a bearer secret, a header value or a cookie line) holds the JWS `token`. */
function heldInVault(core: ProveHostCore, token: string): boolean {
  const vault = core.credentialVault
  if (vault.kind === 'unavailable') return false // no vault bound: no persona credential to replay
  const holds = (secret: string | null) => secret !== null && jwsIn(secret).includes(token)
  for (const persona of core.personaMap.keys())
    if (holds(vault.vaultSecret(persona, 'secret')) || holds(vault.vaultSecret(persona, 'apiKey')))
      return true
  return false
}

/**
 * systemic-5e1940f007: whether the target issued the probe's JWS anywhere in the run, read off the run fact log (every
 * round and worker, never the settling round alone): a response carried it before any script request did (an app echoing
 * a forgery the script sent issued nothing), or a persona's vault holds it (issued before the run). A
 * probe the host cannot read back (no run log, no fact, no token of the attested digest) fails closed as issued.
 */
function issuedInRun(
  core: ProveHostCore,
  probe: RecordedRoundExchange,
  jwsSha256: string,
): boolean {
  const carriedJws = requestSlotJws(slotRequestOf(probe))
    .map(j => j.token)
    .concat(Object.values(probe.requestHeaders).flatMap(jwsIn))
  const token = carriedJws.find(t => createHash('sha256').update(t).digest('hex') === jwsSha256)
  const factLog = evidenceFactLog(core.evidence)
  const seq = factLog?.getExchange(probe.exchangeId)?.seq
  if (token === undefined || factLog === undefined || seq === undefined) return true
  if (heldInVault(core, token)) return true
  const run = factLog.orderedExchanges().map(f => ({
    seq: f.seq,
    pathAndQuery: f.pathAndQuery,
    requestHeaders: { ...f.requestHeaders },
    requestBody: f.rawRequestBody ?? undefined,
    requestJson: undefined, // the raw body above is the whole script-sent plane the echo scan reads
    responseHeaders: { ...f.responseHeaders },
    responseBody: f.rawResponseBody ?? '',
    responseJson: projectKernelExchange(f).recorded.responseJson,
  }))
  // Only the token itself is asked about: the probe's other fields (an object id, a title) are no credential.
  const carried = {
    seq,
    pathAndQuery: '',
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
  }
  return replaysRoundIssuedCredential(run, carried, { presented: [`carried:${token}`] })
}

/** CC0405-D3: the canaries registered to the baseline's persona: this round's mints it owns and its grant-attested seeds. */
function ownerCanariesOf(
  core: ProveHostCore,
  state: RoundState,
  baseline: RecordedRoundExchange,
): readonly string[] {
  const owner = baseline.actorPersona
  const minted = state.canaries.filter(c => c.ownerPersona === owner).map(c => c.plaintext)
  return [...minted, ...(core.personaMap.get(owner)?.seedMarkers ?? [])]
}

/**
 * c55 M2 wire-token custody of a `jwt_oauth_bypass` round: the broker wire-custody primitive (`attestWireCustody`)
 * over each recorded exchange. The probe's JWS is the single distinct one its headers (S3-D: of any non-shaping name),
 * query and body carried (C-44), with the header that carried it (`null`: query or body); the served digests union every
 * response of the round (the seam's exact-scrubbed view keeps target-returned tokens readable), plus the probe's own
 * digest when the target issued that token anywhere else in the run ({@link issuedInRun}).
 */
function jwtTokenCustodyOf(
  core: ProveHostCore,
  state: RoundState,
  baseline: RecordedRoundExchange,
  probe: RecordedRoundExchange,
): JwtCausalCustody {
  const round = state.exchanges
  const attest = (ex: RecordedRoundExchange) => {
    const { fact, creds } = armCustodyOf(core, ex)
    const presentedNames = creds.presented.map(c => c.slice(0, c.indexOf(':')))
    return attestWireCustody(undefined, 'default', {
      outboundHeaders: ex.requestHeaders,
      attestedHeaderNames: [
        ...(fact?.wireCredentialProvenance?.headerNames ?? []),
        ...presentedNames,
      ],
      rawResponseHeaders: ex.responseHeaders as IncomingHttpHeaders,
      rawBody: ex.responseBody,
    })
  }
  const wireJwt = attest(probe).wireJwt
  const probeJwsSha256 = probeJwsSha256Of(probe, wireJwt?.jwsSha256 ?? null)
  const served = new Set(round.flatMap(ex => attest(ex).servedJwsDigests))
  if (probeJwsSha256 !== null && !served.has(probeJwsSha256))
    if (issuedInRun(core, probe, probeJwsSha256)) served.add(probeJwsSha256)
  return {
    probeJwsSha256,
    probeJwsHeader: wireJwt?.headerName ?? null,
    servedJwsDigests: [...served].sort(),
    ownerCanaries: ownerCanariesOf(core, state, baseline),
  }
}

const ROLES = ['baseline', 'control', 'unauthControl', 'probe'] as const
const rolesOf = (state: RoundState) =>
  causalRoleReceipts(state.exchanges, [contractOf('jwt_oauth_bypass')], ROLES)

const forgedGap = (subGap: ResolvedProtocolCustodySubGap) => ({
  reasonCode: 'missing_protocol_state_custody',
  gap: FORGED_ARM_CUSTODY_GAP,
  subGap,
})

/** What the script changes to settle an unarmed round (`''`: the reason names it already). */
const remedyOf = (reason: JwtCausalUnarmedReason): string =>
  reason === 'second_jws_in_request'
    ? ': the probe carries another JWS beside the forged one, and the server may have authenticated that one. ' +
      'Send all four arms again without the other JWS, or with the same non-JWS value in its place in every arm'
    : ''

export const variant: ProtocolVariant = {
  shape: (core, state) => {
    const roles = rolesOf(state)
    if (roles.kind === 'refused') return causalRoleReceiptGap(roles)
    const [baseline, control, unauthControl, recorded] = ROLES.map(r => roles.receiptOf(r))
    if (!baseline || !control || !unauthControl || !recorded) return null
    // A probe whose token the broker changed: its persona only lent that token, proven the one credential it carried.
    const derived = derivedJwsArmOf(recorded, armCustodyOf(core, recorded).fact)
    const probe = derived ?? recorded
    // The forged arms must be provably credential-free apart from the token the script presented.
    const roundFacts = state.exchanges.map(ex => ({
      seq: ex.seq,
      fact: armCustodyOf(core, ex).fact,
    }))
    const forgedUnproven = (derived ? [control] : [control, probe]).find(ex => {
      const { principal, creds, fact } = armCustodyOf(core, ex)
      const jar = armJarCustodyOf({ ...ex, fact }, roundFacts)
      return !isCredentialFreeForgedArm(principal, creds, jar)
    })
    if (forgedUnproven)
      return forgedGap({ gap: 'credential_unbound', persona: forgedUnproven.actorPersona })
    const custody = jwtTokenCustodyOf(core, state, baseline, probe)
    // BH109: a probe replaying an in-run issued credential is genuine auth, whether it rides a header, the query or
    // the body. The causal kernel already refuses a target-served probe JWS (`probe_token_target_served`, named
    // precisely); the host gap covers every other carrier.
    const servedJws =
      custody.probeJwsSha256 !== null && custody.servedJwsDigests.includes(custody.probeJwsSha256)
    if (
      !servedJws &&
      replaysRoundIssuedCredential(state.exchanges, probe, armCustodyOf(core, probe).creds)
    )
      return forgedGap({ gap: 'token_custody' })
    const arms = { baseline, invalidControl: control, unauthControl, probe }
    const settled = settleJwtOauthBypassCausal(core, state, arms, custody)
    if (settled.kind === 'unarmed') {
      const gap = `the causal jwt_oauth_bypass request is unarmed (${settled.reason})${remedyOf(settled.reason)}`
      return { gap, reasonCode: 'missing_protocol_state_custody', subGap: null }
    }
    // The round's own record is cited: the view above spells the token.
    const cited = [baseline, control, unauthControl, recorded]
    return { causal: settled.result, cited, probe: recorded, vulnClass: 'jwt' }
  },
  vetoConfirmed: NO_CONFIRMED_VETO,
}

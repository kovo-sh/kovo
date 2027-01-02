/**
 * A round's `kovo.forgeSession` ledger (`layer: verify`): the hops the host forged and the signing keys it read. The
 * script never reaches it; settlement reads the hops, and the round's output is masked by the keys.
 */
import type { ForgedSessionCarrier } from '../../core/ports/kovo-scan-runtime-http.ts'

/** HMAC-SHA JWS algorithms `kovo.forgeSession` signs with. */
export type ForgeSessionAlg = 'HS256' | 'HS384' | 'HS512'

/** Host-recorded forged-session hop custody (never exposed to the sandbox script). */
export interface ForgedSessionHopRecord {
  readonly forgeId: string
  readonly producerId: string
  readonly readbackId: string
  readonly terminalId: string
  readonly capabilityId: string
  readonly derivedCapabilityId: string
  readonly alg: ForgeSessionAlg
  readonly carrier: ForgedSessionCarrier
  readonly jws: string
  readonly anonCtrlId: string
  readonly wrongKeyCtrlId: string
  readonly actorCtrlId: string | null
  readonly actorPersona: string
  readonly forgedPrincipalDiffersFromActor: boolean
  readonly outOfRootProven: boolean
  readonly soleCredentialAtomVerified: boolean
}

/** The forged sessions of one round. */
export interface RoundForgedSessions {
  /** Sessions opened so far; the last one's id. */
  opened: number
  readonly byTerminalId: Map<string, ForgedSessionHopRecord>
  /** Every signing key the host read this round. */
  readonly secrets: Set<string>
}

export const newRoundForgedSessions = (): RoundForgedSessions => ({
  opened: 0,
  byTerminalId: new Map(),
  secrets: new Set(),
})

/**
 * `text` without any signing key this round read, for the round's console and its rejection hints: the script has read
 * the leaked file, and may have printed it, but the key never reaches the model through the round's output.
 */
export function maskForgedSessionSecrets(text: string, sessions: RoundForgedSessions): string {
  let out = text
  for (const secret of sessions.secrets)
    for (const spelled of new Set([secret, JSON.stringify(secret).slice(1, -1)]))
      out = out.replaceAll(spelled, '[redacted:forged_session_secret]')
  return out
}

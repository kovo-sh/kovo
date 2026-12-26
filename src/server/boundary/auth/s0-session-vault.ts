/**
 * The immutable pre-run session vault (`layer: boundary`): each run's persona credentials exactly as they stood when the
 * broker carried the run's first hop, so before any worker exchange. A lab fork clones the frozen `S_0`; the live run's
 * credentials keep moving after it (re-logins, renewals, rotations), so only a credential that still equals its frozen
 * copy is known to owe nothing to live traffic.
 *
 * A fork hop whose live credential left the vault signs in on its own fork instead ({@link S0SessionVault.requiresForkLogin}).
 * When that login fails, the hop rides the live credential and its custody reads `live_credential`: never attested.
 */
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { buildPersonaHeader, type ResolvedPersona } from '../custody/vault.ts'
import { expectsSessionEnd, noteForkLogin, type SessionIntent } from './fork-session-contracts.ts'

type PersonaHeaders = Readonly<Record<string, string>>

/** One persona credential of one run, as a hop to `origin` presents it. */
export interface VaultCredentialKey {
  readonly runId: string
  readonly personaHandle: string
  readonly origin: string
}

interface RunVault {
  readonly frozen: ReadonlyMap<string, PersonaHeaders>
  /** Fork logins the vault asked for that failed: the fork's later hops never ask again. */
  readonly failedLogins: Set<string>
}

const credentialId = ({ personaHandle, origin }: VaultCredentialKey): string =>
  JSON.stringify([personaHandle, origin])

const loginId = (key: VaultCredentialKey, { forkId }: Pick<RuntimeForkDial, 'forkId'>): string =>
  JSON.stringify([forkId, key.personaHandle, key.origin])

const sameHeaders = (a: PersonaHeaders, b: PersonaHeaders): boolean => {
  const names = Object.keys(a)
  return names.length === Object.keys(b).length && names.every(n => a[n] === b[n])
}

/** The run-scoped immutable vaults of one broker. */
export class S0SessionVault {
  readonly #byRun = new Map<string, RunVault>()

  /** Freeze the run's persona credentials, once: the call of every later hop of the run changes nothing. */
  capture(runId: string, personas: ReadonlyMap<string, ResolvedPersona> | undefined): void {
    if (personas === undefined || this.#byRun.has(runId)) return
    const frozen = new Map<string, PersonaHeaders>()
    for (const [personaHandle, persona] of personas)
      for (const allowed of persona.originAllowlist) {
        const origin = toCanonicalOrigin(allowed)
        const headers = origin && buildPersonaHeader(persona, origin)
        if (!origin || !headers) continue
        frozen.set(credentialId({ runId, personaHandle, origin }), Object.freeze({ ...headers }))
      }
    this.#byRun.set(runId, { frozen, failedLogins: new Set() })
  }

  /** The vault's own copy of `live`, or `null` when `live` is not the credential the vault froze. */
  frozenCopyOf(
    key: VaultCredentialKey,
    live: PersonaHeaders | undefined,
  ): Record<string, string> | null {
    const frozen = this.#byRun.get(key.runId)?.frozen.get(credentialId(key))
    return frozen !== undefined && live !== undefined && sameHeaders(frozen, live)
      ? { ...frozen }
      : null
  }

  /** Whether a fork hop whose credential is not the vault's signs in to its fork before it is sent. */
  requiresForkLogin(
    key: VaultCredentialKey,
    dial: Pick<RuntimeForkDial, 'forkId'>,
    req: SessionIntent,
  ): boolean {
    const vault = this.#byRun.get(key.runId)
    return (
      vault !== undefined && !expectsSessionEnd(req) && !vault.failedLogins.has(loginId(key, dial))
    )
  }

  /** A login the vault asked for minted no session (`error`: why). */
  noteFailedLogin(
    key: VaultCredentialKey,
    dial: Pick<RuntimeForkDial, 'forkId'>,
    error: string,
  ): void {
    this.#byRun.get(key.runId)?.failedLogins.add(loginId(key, dial))
    noteForkLogin({ healed: false, latched: false, status: null, error })
  }

  disposeRun(runId: string): void {
    this.#byRun.delete(runId)
  }
}

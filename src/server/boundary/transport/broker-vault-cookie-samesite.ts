/**
 * EXP-B3A issued `SameSite` custody of persona vault cookies (split out of `broker-session-isolation.ts`): the per-hop
 * attestation and the run's re-issue ledger it reads.
 */
import type { PersonaCookieRecord } from '../custody/vault.ts'

type IssuedSameSite = NonNullable<PersonaCookieRecord['issuedSameSite']>

/** A raw-`Set-Cookie`-parsed `SameSite` (`null` / unrecognized = attribute absent) as an issued attribute. */
const issuedSameSiteOf = (raw: string | null | undefined): IssuedSameSite => {
  const lower = raw?.toLowerCase()
  return lower === 'strict'
    ? 'Strict'
    : lower === 'lax'
      ? 'Lax'
      : lower === 'none'
        ? 'None'
        : 'omitted'
}

/**
 * EXP-B3A: custody-attested issued `SameSite` of the vault cookies one hop transmitted (lowercased name -> attribute),
 * or `null` when none is attested. A vault cookie is attested only when every persona bundle record holding its exact
 * transmitted value agrees on one login-observed `issuedSameSite`, the persona's run-wide re-issue record
 * (`VaultCookieReissueLedger`, every round / jar) holds no diverging re-issue of that name, and no session-jar entry
 * of that name was issued with a different attribute (a browser holds the re-issue instead). Case-folded name
 * collisions that disagree drop.
 */
export function attestVaultCookieSameSite(params: {
  vaultCookieNames: readonly string[]
  vaultCookies: ReadonlyMap<string, string>
  records: readonly PersonaCookieRecord[] | undefined
  jarCookies: Iterable<{ readonly name: string; readonly sameSite?: string | null }> | undefined
  reissued: ReadonlySet<string>
}): Readonly<Record<string, IssuedSameSite>> | null {
  const records = params.records ?? []
  if (records.length === 0 || params.vaultCookieNames.length === 0) return null
  const jarIssued = new Map<string, Set<IssuedSameSite>>()
  for (const entry of params.jarCookies ?? []) {
    const key = entry.name.toLowerCase()
    jarIssued.set(key, (jarIssued.get(key) ?? new Set()).add(issuedSameSiteOf(entry.sameSite)))
  }
  const byKey = new Map<string, IssuedSameSite | null>()
  for (const name of params.vaultCookieNames) {
    const value = params.vaultCookies.get(name)
    if (value === undefined) continue
    const issued = new Set(
      records.filter(r => r.name === name && r.value === value).map(r => r.issuedSameSite),
    )
    const [only] = issued
    const key = name.toLowerCase()
    const jar = jarIssued.get(key) ?? new Set<IssuedSameSite>()
    const attested =
      issued.size === 1 &&
      only !== undefined &&
      !params.reissued.has(key) &&
      [...jar].every(v => v === only)
        ? only
        : null
    byKey.set(key, byKey.has(key) && byKey.get(key) !== attested ? null : attested)
  }
  const out: Record<string, IssuedSameSite> = {}
  for (const [key, attested] of byKey) if (attested !== null) out[key] = attested
  return Object.keys(out).length > 0 ? Object.freeze(out) : null
}

/**
 * EXP-B3A: run-scoped record of persona cookie re-issues across every round and jar (round jars are clones and a
 * prove script's fact log is fresh, so neither sees an earlier round's re-issue). A persona hop's `Set-Cookie` for a
 * name the persona's login records attest marks that name re-issued for the rest of the run unless it repeats one
 * attested record exactly (same name, value and issued attribute); deletions always mark. Bounded by the personas'
 * attested bundle cookies; `disposeRun` releases a run.
 */
export class VaultCookieReissueLedger {
  private readonly byRun = new Map<string, Map<string, Set<string>>>()

  note(
    runKey: string,
    handle: string,
    records: readonly PersonaCookieRecord[] | undefined,
    issued: Iterable<{
      readonly name: string
      readonly value: string
      readonly sameSite?: string | null
    }>,
  ): void {
    const attested = (records ?? []).filter(r => r.issuedSameSite !== undefined)
    if (attested.length === 0) return
    for (const cookie of issued) {
      const key = cookie.name.toLowerCase()
      const named = attested.filter(r => r.name.toLowerCase() === key)
      if (named.length === 0) continue
      const attr = issuedSameSiteOf(cookie.sameSite)
      if (
        cookie.value &&
        named.some(
          r => r.name === cookie.name && r.value === cookie.value && r.issuedSameSite === attr,
        )
      )
        continue
      const run = this.byRun.get(runKey) ?? new Map<string, Set<string>>()
      this.byRun.set(runKey, run.set(handle, (run.get(handle) ?? new Set()).add(key)))
    }
  }

  reissued(runKey: string, handle: string): ReadonlySet<string> {
    return this.byRun.get(runKey)?.get(handle) ?? new Set<string>()
  }

  disposeRun(runKey: string): void {
    this.byRun.delete(runKey)
  }
}

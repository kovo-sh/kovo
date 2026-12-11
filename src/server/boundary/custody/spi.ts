/**
 * `CustodyVault` SPI (Wave 1 W1-A, `boundary/custody`).
 *
 * One injectable seam over the persona credential custody (`./vault.ts`) that auth adapters and
 * browser-session flows consume: resolve personas, read login credential files, and check origin
 * scope admission. Hermetic tests inject a fake vault instead of writing credential files to disk.
 *
 * Zero behavioral drift: every member of `defaultCustodyVault` IS the canonical custody function.
 * Signatures are expressed as `typeof <fn>` so this SPI never names storage-layer types itself.
 */
import { assertOriginsWithinProjectScope, readLoginCredentialFile, resolveRunPersonas } from './vault.ts'

export interface CustodyVault {
  /** Resolve approved personas (credential paths, login config, origin allowlist) for a project. */
  readonly resolvePersonas: typeof resolveRunPersonas
  /** Read an email+password login credential file (owner-only, schema-validated). */
  readonly readLoginCredentials: typeof readLoginCredentialFile
  /** Origin scope admission: every origin must sit inside the project's scope anchors (throws otherwise). */
  readonly assertOriginsWithinProjectScope: typeof assertOriginsWithinProjectScope
}

export type CustodyVaultOverrides = Partial<CustodyVault>

/** Build a frozen `CustodyVault`; overrides replace individual members (hermetic tests). */
export function createCustodyVault(overrides: CustodyVaultOverrides = {}): CustodyVault {
  return Object.freeze({
    resolvePersonas: overrides.resolvePersonas ?? resolveRunPersonas,
    readLoginCredentials: overrides.readLoginCredentials ?? readLoginCredentialFile,
    assertOriginsWithinProjectScope: overrides.assertOriginsWithinProjectScope ?? assertOriginsWithinProjectScope,
  })
}

/** Process-wide default vault: every member is the canonical custody function. */
export const defaultCustodyVault: CustodyVault = createCustodyVault()

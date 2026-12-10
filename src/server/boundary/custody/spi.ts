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
import { getRunCustodyBudgetUsage, hasRunCustodyBudget, parseDerivedHandle, scrubDerivedSecrets } from './derived.ts'
import { assertOriginsWithinProjectScope, readLoginCredentialFile, resolveRunPersonas } from './vault.ts'

/** Per-run custody budget read-outs (seal / composite-verify ceilings from `run-safety-budgets.ts`). */
export interface CustodyBudget {
  readonly usage: typeof getRunCustodyBudgetUsage
  readonly has: typeof hasRunCustodyBudget
}

export interface CustodyVault {
  /** Resolve approved personas (credential paths, login config, origin allowlist) for a project. */
  readonly resolvePersonas: typeof resolveRunPersonas
  /** Read an email+password login credential file (owner-only, schema-validated). */
  readonly readLoginCredentials: typeof readLoginCredentialFile
  /** Origin scope admission: every origin must sit inside the project's scope anchors (throws otherwise). */
  readonly assertOriginsWithinProjectScope: typeof assertOriginsWithinProjectScope
  /**
   * Derived-capability members whose only non-test reference is this seam. They retire together with
   * their `./derived.ts` exports in the derived-custody prune (out of this SPI's lease).
   */
  readonly parseHandle: typeof parseDerivedHandle
  readonly scrubDerivedSecrets: typeof scrubDerivedSecrets
  readonly budget: CustodyBudget
}

export type CustodyVaultOverrides = Partial<Omit<CustodyVault, 'budget'>> & { readonly budget?: Partial<CustodyBudget> }

/** Build a frozen `CustodyVault`; overrides replace individual members (hermetic tests). */
export function createCustodyVault(overrides: CustodyVaultOverrides = {}): CustodyVault {
  const budget: CustodyBudget = Object.freeze({
    usage: overrides.budget?.usage ?? getRunCustodyBudgetUsage,
    has: overrides.budget?.has ?? hasRunCustodyBudget,
  })
  return Object.freeze({
    resolvePersonas: overrides.resolvePersonas ?? resolveRunPersonas,
    readLoginCredentials: overrides.readLoginCredentials ?? readLoginCredentialFile,
    assertOriginsWithinProjectScope: overrides.assertOriginsWithinProjectScope ?? assertOriginsWithinProjectScope,
    parseHandle: overrides.parseHandle ?? parseDerivedHandle,
    scrubDerivedSecrets: overrides.scrubDerivedSecrets ?? scrubDerivedSecrets,
    budget,
  })
}

/** Process-wide default vault: every member is the canonical custody function. */
export const defaultCustodyVault: CustodyVault = createCustodyVault()

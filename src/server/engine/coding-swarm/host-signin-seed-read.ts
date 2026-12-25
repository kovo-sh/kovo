/**
 * A persona's host-attested sign-in surface: whether the run vault holds a login provider the broker can mint an
 * isolated session with. Read off the vault record only, never inferred from names.
 */

/** A persona's host-attested sign-in surface (closed): `vault_login` = the vault holds its login provider. */
export type PersonaSignInSurface = { readonly kind: 'vault_login' } | { readonly kind: 'none' }

/** The surface of a vault record (only a login-recipe persona can be signed in afresh; never inferred from names). */
export function personaSignInSurfaceOf(
  record: { readonly authKind: string; readonly loginConfig?: unknown } | undefined,
): PersonaSignInSurface {
  return record?.authKind === 'login' && record.loginConfig != null
    ? { kind: 'vault_login' }
    : { kind: 'none' }
}

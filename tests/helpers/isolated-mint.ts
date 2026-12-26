import type { IsolatedMintResult } from '../../src/server/boundary/auth/isolated-mint-target.ts'
import type { IsolatedPersonaSession } from '../../src/server/broker-session-isolation.ts'

/** The `minted` answer of a fake isolated-login handler (`MintIsolatedSessionHandler`). */
export const mintedLogin = (session: IsolatedPersonaSession): IsolatedMintResult => ({
  kind: 'minted',
  session,
})

/** The answer for a persona whose credential is static: no login to replay. */
export const STATIC_CREDENTIAL: IsolatedMintResult = {
  kind: 'unisolatable',
  why: 'static_credential',
}

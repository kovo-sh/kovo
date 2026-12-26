import type { CustodyOf } from '../../src/server/kernel/support/session-custody.ts'

/** The custody reading of a wholly legacy transcript: the fact log recorded no `sessionCustody` stamp on any exchange. */
export const LEGACY_UNSTAMPED: CustodyOf = () => undefined

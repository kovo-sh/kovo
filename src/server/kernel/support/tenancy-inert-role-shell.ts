/**
 * UNBLOCK-BIG-4 A: the inert run-wide / pre-anchor grant hops `outsideGrantVetoes` clears. Pure, sync, zero-I/O: every
 * body, query and order read goes through the caller's sealed `ScopeCustody`.
 *
 * Post-merge P0 `178fad32d8`: no `POST` grant create is ever inert. A flat plain-name body (`POST .../members
 * {"user":"alice"} -> 201 {"id":7}`) can seat the reader by an account name the bearer-auth wire never spells, so every
 * share-path create keeps the prior-grant veto (fail closed).
 */
import type { OracleExchangeLike as Ex } from '../fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type * as SH from './tenancy-grant-scope-helpers.ts'
import { inertRunHop } from './tenancy-grant-seat-bounce.ts'
import * as TPR from './tenancy-third-party-reach.ts'

/** The one inert-hop exemption `outsideGrantVetoes` reads before the owner / third-tenant reach split. */
export const inertOutsideHop = (g: Ex, f: FactExchange, ctx: SH.ScopeCtx): boolean =>
  inertRunHop(g, f, ctx) ||
  TPR.inertGrantObjectRead(g, f, ctx) ||
  TPR.ambientEmptyListing(g, f, ctx)

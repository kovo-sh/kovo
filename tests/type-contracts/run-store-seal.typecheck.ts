/**
 * The seal of the run store, checked by `tsc` only (type-only; never executed, never a `node --test` file). A
 * hand-made object with the store's methods must not fit where a run store is expected; if it fits again, its
 * `@ts-expect-error` goes unused and `tsc` fails with TS2578. Every refusal sits beside a real store that is accepted.
 */
import type { BoundaryStore } from '../../src/server/core/ports/boundary-storage.ts'
import type { Store, StorePart } from '../../src/server/store.ts'

declare const real: Store
/** Every public member of the store with its exact type, so only the seal can be what is missing. */
declare const handMade: { readonly [K in keyof Store as K extends string ? K : never]: Store[K] }

declare function needsEvent(store: StorePart<'event'>): void
needsEvent(real)
// @ts-expect-error a plain object is not a part of the run store
needsEvent({ event: handMade.event })
// @ts-expect-error nor is one that copies every member
needsEvent(handMade)

declare function needsStore(store: Store): void
needsStore(real)
// @ts-expect-error a copy of every member is not the store
needsStore(handMade)

declare function needsBoundaryStore(store: BoundaryStore): void
needsBoundaryStore(real)
// @ts-expect-error a plain object is not the store that boundary code takes
needsBoundaryStore(handMade)

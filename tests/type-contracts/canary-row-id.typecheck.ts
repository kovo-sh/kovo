/**
 * A marker and the id of its database row never pass for each other, checked by `tsc` only (never executed, never a
 * `node --test` file). If one fits again, its `@ts-expect-error` goes unused and `tsc` fails with TS2578. Every
 * refusal sits beside the right value, which is accepted.
 */
import type { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import type { Store } from '../../src/server/store.ts'

declare const store: Store
declare const broker: CanaryBroker

const { id, token, runId } = broker.mintCanary('run', 'type contract')

store.boundaryRows.markCanaryTriggered(id, {}, 0)
// @ts-expect-error a marker is not the id of its row
store.boundaryRows.markCanaryTriggered(token, {}, 0)

broker.checkCanary(token)
// @ts-expect-error a row id is not a marker
broker.checkCanary(id)

broker.oob.registerCanary({ token, canaryId: id, runId })
// @ts-expect-error plain text is not a row id until it is read as one
broker.oob.registerCanary({ token, canaryId: 'row-1', runId })

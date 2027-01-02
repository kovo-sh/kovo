/**
 * A place on the gateway's axis and a place on a wire-event log's axis never compare, checked by `tsc` only (never
 * executed). If one compares again, its `@ts-expect-error` goes unused and `tsc` fails with TS2578.
 */
import type { HostTick } from '../../src/server/core/http/stream-horizon.ts'
import type { WireLogTick } from '../../src/server/host-wire-event-log.ts'

declare const gateway: HostTick
declare const log: WireLogTick

export const sameAxis: readonly boolean[] = [gateway < gateway, log < log, log === log]
// @ts-expect-error two counters: neither is before the other
export const isBefore = gateway < log
// @ts-expect-error nor are they ever equal
export const isSame = gateway === log
// @ts-expect-error one never stands in for the other
export const stored: HostTick = log

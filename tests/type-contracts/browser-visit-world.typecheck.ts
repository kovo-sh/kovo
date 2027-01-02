/**
 * Compile-time suite (type-only; never executed): a browser visit says which copy of the app it opens, and inside a
 * round only the round says so. It also says where its counts go. Each `@ts-expect-error` sits beside a positive
 * control. Checked by `tsconfig.json` and `tsconfig.strict.json`.
 */
import type {
  ScopedBrowserRuntime,
  ScopedBrowserVisitOptions,
} from '../../src/server/boundary/browser/scoped-browser-grant.ts'
import type { BrowserVisitRequest } from '../../src/server/boundary/browser/scoped-browser-types.ts'
import { HOP_LEASE_ONLY } from '../../src/server/boundary/browser/wire-tap.ts'
import type { BrowserRequestGuard } from '../../src/server/boundary/browser/wire-tap-request-guard.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import type { RuntimeForkDial } from '../../src/server/core/ports/kovo-scan-runtime-http.ts'
import { scopedRenderSweepPort } from '../../src/server/verify/coding-prove/prove-browser-render-sweep-port.ts'
import type { RoundBrowserPort } from '../../src/server/verify/coding-prove/prove-round-browser.ts'

declare const requestGuard: BrowserRequestGuard
declare const dial: RuntimeForkDial
declare const raw: ScopedBrowserRuntime
declare const round: RoundBrowserPort
declare const roundSignal: AbortSignal
const signal = undefined
const count = (): void => undefined
const host = { requestGuard, signal, onCounter: count }

// --- the run's own browser ---
export const live: ScopedBrowserVisitOptions = { universe: CANONICAL_LOGIN, ...host }
export const copy: ScopedBrowserVisitOptions = {
  universe: { kind: 'fork', dial },
  ...host,
}
// @ts-expect-error a visit that names no world
export const unnamed: ScopedBrowserVisitOptions = { ...host }

// @ts-expect-error a visit whose counts go nowhere
export const uncounted: ScopedBrowserVisitOptions = {
  universe: CANONICAL_LOGIN,
  requestGuard,
  signal,
}

// --- the request the grant builds from it ---
const target = { runId: null, origin: 'https://app.example', pathAndQuery: '/' }
export const liveRequest: BrowserVisitRequest = {
  ...target,
  universe: CANONICAL_LOGIN,
  requestGuard,
}
export const copyRequest: BrowserVisitRequest = {
  ...target,
  universe: { kind: 'fork', dial },
  requestGuard,
}
// @ts-expect-error a request that names no world
export const unnamedRequest: BrowserVisitRequest = { ...target, requestGuard }
export const dialRequest: BrowserVisitRequest = {
  ...target,
  universe: CANONICAL_LOGIN,
  requestGuard,
  // @ts-expect-error the world carries the dial, never a field beside it
  forkDial: dial,
}

// --- a round's browser ---
export const inRound = () => round.visitPage('alice', '/', { ...host })
export const ownWorld = () =>
  // @ts-expect-error the round names the world, never its caller
  round.visitPage('alice', '/', { ...host, universe: CANONICAL_LOGIN })
export const ownAdmission = () =>
  // @ts-expect-error the round names the admission, never its caller
  round.visitPage('alice', '/', { ...host, quiesceOf: HOP_LEASE_ONLY })

// --- the render sweep ---
export const swept = () => scopedRenderSweepPort(round, roundSignal, count)
// @ts-expect-error the run's raw browser would be asked for a visit that names no world
export const sweptRaw = () => scopedRenderSweepPort(raw, roundSignal, count)

/**
 * The two production routes that turn one armed render into a host-attested navigation record, driven over a test
 * runtime: a script's own `user.newPage()` + `goto` (`liveNavigation`: the REAL lease attestation and live-witness
 * selection) and the host's isolated visit of a render sweep (`sweptNavigation`: the REAL `scopedRenderSweepPort`).
 */
import assert from 'node:assert/strict'
import type { ScopedBrowserRuntime } from '../../src/server/boundary/browser/scoped-browser-grant.ts'
import { HOP_LEASE_ONLY } from '../../src/server/boundary/browser/wire-tap.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import {
  liveWitnessNavigationsOf,
  withLiveWitnessEntry,
  type LiveWitnessSelection,
} from '../../src/server/verify/coding-prove/prove-browser-exec-live-witness.ts'
import { sweptRecordOf } from '../../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import { scopedRenderSweepPort } from '../../src/server/verify/coding-prove/prove-browser-render-sweep-port.ts'
import { type RenderSweepVisit } from '../../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import type {
  BrowserAttestationRecord,
  RoundState,
} from '../../src/server/verify/coding-prove/prove-round-state.ts'
import { PLAIN_LIVE_PAGE } from './live-page-test-fakes.ts'
import { inArm, newState } from './live-witness-round.ts'
import { openTestWriteSeal } from './prove-browser-custody.ts'
import { roundVisitsOf } from './rendered-live-page.ts'

/** One armed navigation of `persona` to `url`, in the script phase `role`. */
export interface ArmedNavigation {
  readonly persona: string
  readonly url: string
  readonly nonce: string
  readonly role: 'probe' | 'control'
}

/** A round state whose one `browserExecNonce` mint is `nonce`. */
export function armedState(nonce: string): RoundState {
  const state = newState()
  const handle = '__KOVO_MINT_browserExecNonce_1__'
  state.browserExecNonces.push({ handle, runId: 'run-1', nonce, mintedAtMs: 1 })
  return state
}

function recordIn(selection: LiveWitnessSelection, role: ArmedNavigation['role']) {
  if (selection.kind === 'tainted') return undefined
  if (role === 'control')
    return selection.kind === 'reflected' ? undefined : selection.controlPages[0]
  return selection.kind === 'none' ? selection.silent?.probe : selection.probe
}

/** The record the round's live-witness selection keeps of one live page `runtime` opened for the script. */
export async function liveNavigation(
  runtime: Pick<ScopedBrowserRuntime, 'openLivePage'>,
  { persona, url, nonce, role }: ArmedNavigation,
  state = armedState(nonce),
): Promise<BrowserAttestationRecord> {
  const enter = withLiveWitnessEntry(state, (_persona, _custody, op) => op())
  const hop = {} as Parameters<typeof inArm>[1]
  await inArm(role, hop, async () => {
    const page = await runtime.openLivePage(persona, {
      ...PLAIN_LIVE_PAGE,
      dialogNonces: () => [nonce],
      signal: state.signal,
      universe: CANONICAL_LOGIN,
      quiesceOf: HOP_LEASE_ONLY,
      entry: { kind: 'navigate' },
      jar: { jar: 'lease' },
      requestGuard: openTestWriteSeal().requestGuard,
    })
    await enter(persona, page.navCustody, () => page.goto(url))
    await page.close()
  })
  const selection = await liveWitnessNavigationsOf(state, {
    unplantedClassOf: () => 'xss_stored',
    prewrite: null,
    isAttested: () => false,
    credentialOf: p => `fp-${p}`,
    emitCounter: () => undefined,
  })
  const record = recordIn(selection, role)
  assert.ok(record, `the live ${role} page was not recorded: ${selection.kind}`)
  return record
}

/** The host's isolated visit of `url`, as the production sweep port returns it. */
export function sweepVisit(
  runtime: Pick<ScopedBrowserRuntime, 'visitPage'>,
  { persona, url, nonce }: Omit<ArmedNavigation, 'role'>,
  timeoutMs = 30_000,
): Promise<RenderSweepVisit> {
  const port = scopedRenderSweepPort(
    roundVisitsOf(runtime),
    new AbortController().signal,
    () => undefined,
  )
  return port.visit({
    persona,
    url,
    timeoutMs,
    attestationNonce: nonce,
    guard: { kind: 'write_seal', requestGuard: openTestWriteSeal().requestGuard },
  })
}

/** The record a settlement keeps of {@link sweepVisit} in slot `role`. */
export async function sweptNavigation(
  runtime: Pick<ScopedBrowserRuntime, 'visitPage'>,
  nav: ArmedNavigation,
  timeoutMs?: number,
): Promise<BrowserAttestationRecord> {
  const visit = await sweepVisit(runtime, nav, timeoutMs)
  assert.ok(visit.kind === 'loaded', JSON.stringify(visit))
  const { persona, url, nonce, role } = nav
  const { documentLoad, startedAtMs, endedAtMs, attestation, finalUrl, subresources } = visit
  return sweptRecordOf(
    armedState(nonce),
    {
      ...{ persona, url, documentLoad, startedAtMs, endedAtMs, attestation, subresources },
      ...{ attestationNonce: nonce, finalPageUrl: finalUrl, priorExchangeCount: 0 },
    },
    role,
  )
}

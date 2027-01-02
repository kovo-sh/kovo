/**
 * Judges a hand-written anonymous-create round through the entry scans use, `assessMissingAuthenticationDifferential`, with
 * the input `prove-missing-auth-settlement.ts` builds: the fact log's own transcript with the two arms named, the probe's
 * target, and the values the host minted in the round.
 */
import assert from 'node:assert/strict'
import type { HostFactLog } from '../../src/server/host-fact-log.ts'
import { assessMissingAuthenticationDifferential } from '../../src/server/kernel/index.ts'
import type { ScriptProofExchange } from '../../src/server/proof-receipt.ts'
import { factLogFromScriptExchanges } from './agent-script-receipt.ts'

export type AnonymousCreateVerdict = ReturnType<typeof assessMissingAuthenticationDifferential>

const CONTROL = 'ex-ctl'
const PROBE = 'ex-prb'

/** `ex-ctl` is the signed-in create, `ex-prb` the anonymous one. `hostMints`: the round's minted values, none by default. */
export function anonymousCreateVerdict(
  exchanges: readonly ScriptProofExchange[],
  round: { readonly factLog?: HostFactLog; readonly hostMints?: readonly string[] } = {},
): AnonymousCreateVerdict {
  const factLog = round.factLog ?? factLogFromScriptExchanges(exchanges)
  const probe = factLog.getExchange(PROBE)
  assert.ok(probe && factLog.getExchange(CONTROL), 'the round must record both arms')
  const armOverrides = new Map([
    [CONTROL, 'control'],
    [PROBE, 'probe'],
  ] as const)
  return assessMissingAuthenticationDifferential({
    entries: factLog.toReceiptTranscript({ armOverrides }).entries ?? [],
    controlId: CONTROL,
    probeId: PROBE,
    target: { method: probe.method, pathAndQuery: probe.pathAndQuery },
    hostMints: round.hostMints ?? [],
  })
}

/**
 * A REAL host coverage ledger (`createRuntimeCoverageBinding`) holding `n` open tier-0 obligations, each keyed on the
 * exact attempt signature of one host-recorded probe exchange `ex-<i>` (`GET <origin>/api/o<i>` as `actor`), so a
 * verdict tapped through `binding.observeProofScript(outcome, 'ex-<i>')` settles (or not) THAT obligation.
 */
import { after } from 'node:test'
import { paramShapeHash } from '../../src/server/core/coverage/coverage-summary.ts'
import { createRuntimeCoverageBinding } from '../../src/server/engine/runtime-coverage-binding.ts'
import type { HostExchangeFact, HostFactLog } from '../../src/server/host-fact-log.ts'
import { stampOperation } from '../../src/server/protocol/operation-stamp.ts'
import { resolveOracleRoute } from '../../src/server/verify/coding-prove/index.ts'

export function tier0CoverageBinding(o: {
  readonly origin: string
  readonly oracle: string
  readonly actor: string
  readonly n: number
}) {
  const counters: Record<string, number> = {}
  const facts = new Map<string, Partial<HostExchangeFact>>()
  for (let i = 0; i < o.n; i += 1)
    facts.set(`ex-${i}`, {
      url: `${o.origin}/api/o${i}`,
      origin: o.origin,
      method: 'GET',
      requestHeaders: {},
      rawRequestBody: null,
      actor: o.actor,
      operation: stampOperation({
        origin: o.origin,
        method: 'GET',
        pathAndQuery: `/api/o${i}`,
        requestHeaders: {},
        rawRequestBody: null,
      }),
    })
  const factLog = {
    getExchange: (id: string) => facts.get(id),
    orderedExchanges: () => [],
  } as unknown as HostFactLog
  const binding = createRuntimeCoverageBinding({
    origin: o.origin,
    personas: [{ id: o.actor, authenticated: true }],
    whiteBox: true,
    factLog,
    bump: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
  })
  after(() => binding.dispose())
  const oracleFamily = resolveOracleRoute(o.oracle)!.canonical
  for (let i = 0; i < o.n; i += 1)
    binding.port.register(
      {
        origin: o.origin,
        method: 'GET',
        pathTemplate: `/api/o${i}`,
        actorRole: o.actor,
        oracleFamily,
        paramOrBodyShapeHash: paramShapeHash([]),
      },
      0,
    )
  const attempts = (): number[] => binding.port.exportSnapshot().obligations.map(ob => ob.attempts)
  return { binding, counters, attempts }
}

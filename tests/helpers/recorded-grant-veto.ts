/**
 * The surviving share / grant vetoes over one recorded tenancy round, asked by themselves.
 *
 * `evaluateAnonymousPrivateRead` runs this chain in production: a handle the owner issued and the prober presented
 * (`victimIssuedHandle`), a grant inside the anchor -> end window (`windowGrantVetoes`), and a run-wide earlier grant
 * (`priorRunGrantVeto`). Most recorded pins of the chain are authenticated rounds, which the effect core leaves an open
 * policy with or without a grant, so the live verdict alone no longer tells a clean twin from its vulnerable twin. This
 * helper keeps that contrast: `confirmed: true` means only "no grant explains the read", never that Tier 1 confirms.
 * Every vetoed round is also held to the live judge, which must not confirm it.
 */
import assert from 'node:assert/strict'
import type { TenancyCanaryInput, TenancyCanaryVerdict } from '../../src/server/kernel/index.ts'
import { oracleFactId } from '../../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  canaryEntityIds,
  innermostCanaryObjectId,
  responseLeaf,
} from '../../src/server/kernel/support/canary-object-custody.ts'
import { isObjectIdKey } from '../../src/server/kernel/fact-graph/predicates.ts'
import { buildOracleFactGraph } from '../../src/server/kernel/support/shared-authz-bedrock.ts'
import { victimIssuedHandle } from '../../src/server/kernel/support/tenancy-handle-veto.ts'
import { hostMinted } from '../../src/server/kernel/support/tenancy-host-minted.ts'
import {
  priorRunGrantVeto,
  windowGrantVetoes,
} from '../../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import { stripErrorSubtrees } from '../../src/server/kernel/support/tenancy-response-leaf-primitives.ts'
import {
  cited,
  rejectVerdict,
  targetsAnyObject,
  withSlots,
} from '../../src/server/kernel/support/tenancy-verdict.ts'
import { normStr } from '../../src/server/kernel/support/tenant-identity.ts'
import { isAnonymousReadRound, judgeRecordedTenancy } from './recorded-tenancy-round.ts'

const GRANT = 'intervening_share_or_grant'

/** The id-named scalars of a flat owner reply. */
const topLevelIds = (leaf: unknown): string[] =>
  Object.entries(typeof leaf === 'object' && leaf !== null ? leaf : {}).flatMap(([k, v]) =>
    isObjectIdKey(k) && (typeof v === 'string' || typeof v === 'number') ? [String(v)] : [],
  )

function vetoOf(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const { probeExchange: probe, victimCanary: canary, mode } = input
  const anchor = input.victimSetupExchange ?? input.beforeReadExchange
  const verdictMode = mode === 'derived_copy' ? 'unknown' : mode
  assert.ok(anchor, 'a grant pin records an owner read or write before the probe')
  const owner = normStr(anchor.actorTenant)
  const after = input.afterReadExchange
  const pool = [
    ...(input.transcript ?? []),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
  ]
  const arms = [input.attackerBaselineExchange, input.beforeReadExchange, after].flatMap(
    x => x ?? [],
  )
  const pending = [anchor, probe, ...arms, ...pool]
  const graph = buildOracleFactGraph(pending)
  const factOf = (x: (typeof pending)[number]) => graph.exchangesById.get(oracleFactId(x))!
  const anchorFact = factOf(anchor)
  const leaf = stripErrorSubtrees(responseLeaf(anchorFact))
  // The owner's object: the record that holds the canary; an echo-free setup (or a baseline id) names it in the probe.
  const inner = innermostCanaryObjectId(leaf, canary)
  const addressed = (id: string) => targetsAnyObject(probe, [id], factOf(probe))
  const chain = canaryEntityIds(leaf, canary)?.chain ?? []
  const own = [...(inner === null ? [canary, ...topLevelIds(leaf)].filter(addressed) : [inner])]
  const ids = [...new Set([...own, ...chain.filter(addressed)])]
  const reject = (reason: string, slots: Parameters<typeof withSlots>[0]) =>
    withSlots(slots, rejectVerdict(verdictMode, GRANT, reason))

  for (const x of mode === 'derived_copy' && after ? [probe, after] : [probe]) {
    const bound = [...ids, canary, factOf(probe).origin, ...hostMinted(input.hostMintLedger)]
    const prior = input.priorRunGrants ?? []
    const who = normStr(probe.actorPersona)
    const hit = victimIssuedHandle(
      graph,
      pending,
      prior,
      x,
      factOf(x),
      anchorFact,
      owner,
      who,
      bound,
    )
    if (!hit?.issuerExchangeId) continue
    const issuer = hit.issuerExchangeId
    const runWide = !graph.exchangesById.has(issuer)
    const cite = cited(
      { interveningShareFree: false },
      'grant',
      issuer,
      runWide ? 'run_wide' : undefined,
    )
    const suffix = runWide ? `: run-wide grant ${issuer}` : ''
    return reject(`probe carries a victim-issued handle from ${issuer}${suffix}`, {
      ...cite,
      collision: hit,
    })
  }
  const window = { anchor, end: mode === 'read' ? probe : (after ?? probe) }
  const armIds = new Set([anchor, probe, ...arms].map(oracleFactId))
  for (const x of pool.filter(p => !armIds.has(oracleFactId(p)))) {
    const f = factOf(x)
    if (windowGrantVetoes(input, x, f, window, owner, targetsAnyObject(x, ids, f)))
      return reject(
        `share/grant ${x.exchangeId}`,
        cited({ interveningShareFree: false }, 'grant', x.exchangeId, 'in_window'),
      )
  }
  const clear: TenancyCanaryVerdict = {
    ...rejectVerdict(verdictMode, 'clear', 'no grant explains the read', undefined, null, {
      victimTenant: owner,
    }),
    mode,
    confirmed: true,
    rejectedBy: null,
  }
  return priorRunGrantVeto(input, clear, owner, { interveningShareFree: false })
}

/** The grant vetoes alone (see the module doc); an anonymous read is the kernel's whole judge, which runs them itself. */
export function judgeRecordedGrants(input: TenancyCanaryInput): TenancyCanaryVerdict {
  if (isAnonymousReadRound(input)) return judgeRecordedTenancy(input)
  const v = vetoOf(input)
  if (!v.confirmed)
    assert.equal(judgeRecordedTenancy(input).confirmed, false, 'a vetoed round never confirms')
  return v
}

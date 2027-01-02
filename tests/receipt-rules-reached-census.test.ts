/**
 * Which receipt rules a proof script can still reach. The one live builder of a single-step receipt is
 * `settleTerminalOracle` (`prove-terminal-evidence.ts`): it takes the class from `kernelVulnClassOf`, and `verifyReceipt`
 * picks the rule from that class. Every name below goes through the routing functions the proof host calls. A name
 * reaches `verifyReceipt` with the rule `auth_bypass` or `webhook`, or not at all.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { it } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import { receiptRuleFor } from '../src/server/proof-receipt.ts'
import { isOobReceiptClass } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { settlesCrossSite } from '../src/server/verify/coding-prove/prove-cross-site-settlement.ts'
import {
  describeOracles,
  everyModeMints,
  kernelVulnClassOf,
  resolveOracleRoute,
  settlementOracleName,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { VULN_TAXONOMY } from '../src/vuln-taxonomy.ts'

const kernel = createKernel()
const v8Families: readonly string[] = kernel.terminalOracles.listRegisteredV8Families()

/** The arms whose rounds end in the terminal arm: itself, and each one whose preparation may hand its round over. */
const PREPARATIONS = new URL('../src/server/verify/coding-prove/preparations/', import.meta.url)
const terminalArms = new Set([
  'terminal',
  ...readdirSync(PREPARATIONS)
    .filter(f => readFileSync(new URL(f, PREPARATIONS), 'utf8').includes("kind: 'terminal'"))
    .map(f => f.replace(/\.ts$/, '').replaceAll('-', '_')),
])

/** Every name the host knows: routes, their aliases, modes and dialects, kernel labels, and taxonomy names. */
const knownNames = [
  ...describeOracles().flatMap(r => [
    ...[r.canonical, ...r.aliases, ...r.spec.modes.map(m => m.mode)],
    ...r.dialects.flatMap(d => [d.id, d.oracle]),
  ]),
  ...DEFAULT_ORACLE_SPEC_REGISTRY.list().flatMap(s => s.labels),
  ...VULN_TAXONOMY.flatMap(t => [t.id, ...t.aliases]),
  ...v8Families,
]

/** Each name as listed, and with hyphens or spaces for its underscores: only the near-miss rule resolves those. */
const callableNames = new Set(
  knownNames.flatMap(n => [n, n.replaceAll('_', '-'), n.replaceAll('_', ' ')]),
)

/** The receipt rule a script calling `called` settles on, or `null` when its round never becomes a receipt. */
function receiptRuleReachedBy(called: string): string | null {
  const oracle = settlementOracleName(called)
  const settlement = resolveOracleRoute(oracle)?.settlement ?? 'terminal'
  if (!terminalArms.has(settlement)) return null
  // The terminal arm gives these rounds to another judge: a cross-site page, a kernel family, an out-of-band callback.
  if (settlesCrossSite({ oracle }) || v8Families.includes(oracle)) return null
  const vulnClass = kernelVulnClassOf({ kernel }, oracle)
  if (vulnClass === null) return null // refused as `oracle_not_routable`
  if (isOobReceiptClass(vulnClass) && everyModeMints(oracle, 'oobCanary')) return null
  return receiptRuleFor(vulnClass, { oobEventIds: [] }).rule
}

it('a callable name reaches verifyReceipt with the rule auth_bypass or webhook, or not at all', () => {
  const reached = [...callableNames].flatMap(name => {
    const rule = receiptRuleReachedBy(name)
    return rule === null ? [] : [{ name, rule }]
  })
  const shown = reached.map(r => `${r.name}:${r.rule}`).join(' ')
  console.log(`names=${callableNames.size} reached=${shown}`)
  assert.deepEqual(
    reached.filter(r => r.rule !== 'auth_bypass' && r.rule !== 'webhook'),
    [],
  )
  // Both live rules are still reached, so the walk above is not empty.
  assert.deepEqual([...new Set(reached.map(r => r.rule))].sort(), ['auth_bypass', 'webhook'], shown)
})

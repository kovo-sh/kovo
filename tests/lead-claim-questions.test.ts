/**
 * Every question asked of a `LeadClaim` answers what the reading of the sealed name answered, over every claim the product
 * can seal: each route under each name of its rounds, each causal family, each protocol-state sub-oracle, each AuthZ core,
 * and a name no route knows. Where a script came from changes no answer here; only what a finding closes depends on it.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { BrowserExecution } from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import {
  describeOracles,
  publicServeBearingOf,
  routeEffectPlaneOf,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { settlesClaim } from '../src/server/verify/leads/confirmed-operation.ts'
import {
  claimsAccessOverState,
  claimScopeOf,
  isAccessControlCapsule,
  isScriptLeadName,
  leadClaimOf,
  publicServeBearingOfClaim,
  questionOfClaim,
  storedNameOf,
} from '../src/server/verify/leads/lead-claim.ts'
import { PREFIXED_ORACLE_IDS } from '../src/server/verify/leads/reject-lattice.ts'
import {
  factScopeOf,
  settledQuestionOf,
  settlesReviewOf,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { CAUSAL_FAMILIES } from '../src/server/verify/replay/kis-closed-tags.ts'

const SOURCES = Object.keys({
  stored: true,
  reflected: true,
  dom: true,
  cross_origin_message: true,
} satisfies Record<BrowserExecution['kind'], true>)

const routes = describeOracles()
const SEALED_NAMES = new Set([
  ...routes.flatMap(r => [r.canonical, r.spec.sealedAs, r.spec.singleHopSealedAs ?? r.canonical]),
  ...PREFIXED_ORACLE_IDS,
  ...['authz_effect', 'wire_rbac', 'tenancy_canary', 'access_control', 'matrix_sweep', 'unlisted'],
])
/** The view of a capsule that its claim is read from. */
const capsule = (view: object): KernelInputSnapshotV1 => view as KernelInputSnapshotV1
const sealed = [...SEALED_NAMES].map(oracle => capsule({ oracle }))
const causal = Object.keys(CAUSAL_FAMILIES)
  .filter(family => family !== 'browser_exec')
  .map(family => capsule({ oracle: 'causal_authz', causal: { family } }))
const scripts = SOURCES.map(kind =>
  capsule({
    oracle: 'causal_authz',
    causal: { family: 'browser_exec', sinkCustody: { execution: { kind } } },
  }),
)
const ALL = [...sealed, ...causal, ...scripts]

test('each question of a claim answers as its sealed name did', () => {
  assert.ok(sealed.length > routes.length && causal.length > 5)
  const planes = new Set<boolean>()
  for (const s of ALL) {
    const [name, claim] = [kisOracleIdentityOf(s), leadClaimOf(s)]
    const isAccess = factScopeOf(name) === 'access_control'
    const overState = isAccess && routeEffectPlaneOf(name) === 'state'
    planes.add(overState)
    assert.equal(storedNameOf(claim), name)
    assert.equal(claimsAccessOverState(claim), overState, name)
    assert.equal(claimScopeOf(claim), factScopeOf(name), name)
    assert.equal(isAccessControlCapsule(s), isAccess, name)
    assert.deepEqual(questionOfClaim(claim), settledQuestionOf(name), name)
    assert.equal(publicServeBearingOfClaim(claim), publicServeBearingOf(name), name)
    assert.equal(isScriptLeadName(storedNameOf(claim)), name === 'browser_exec', name)
  }
  assert.equal(planes.size, 2, 'both answers occur')
})

test('a finding of any class settles the claims its name did, but for the source of a script', () => {
  const PROVES: Readonly<Record<string, readonly string[]>> = {
    xss_stored: ['stored'],
    xss_reflected: ['reflected'],
    xss_dom: ['dom', 'cross_origin_message'],
  }
  const classes = new Set([
    ...SEALED_NAMES,
    ...Object.keys(CAUSAL_FAMILIES),
    ...routes.map(r => r.kernelVulnClass),
    ...Object.keys(PROVES),
  ])
  let narrowed = 0
  for (const vulnClass of classes)
    for (const s of ALL) {
      const claim = leadClaimOf(s)
      const byName = settlesReviewOf(vulnClass, kisOracleIdentityOf(s))
      const sources = PROVES[vulnClass]
      const isOtherSource =
        claim.kind === 'script_execution' && !(sources?.includes(claim.source) ?? true)
      if (byName && isOtherSource) narrowed += 1
      assert.equal(
        settlesClaim(vulnClass, claim),
        byName && !isOtherSource,
        `${vulnClass} -> ${JSON.stringify(claim)}`,
      )
    }
  // Of the twelve pairs of a script class and a source, four stay settled.
  assert.equal(narrowed, 8)
})

/**
 * PGI W1.11-C1 @kernel: production `runGrantCustody` plumbing + the `derived_copy` owner-issued handle veto.
 *
 * (a) `sealTenancyCanary` computes the probe persona's run-grant custody pair BEFORE the verdict and hands
 *     the exact same object to the kernel input and the KIS tap (fail closed: no fact log = both unattested); a capsule
 *     recording the pair hydrates it back through `hydrateTenancyCanaryInput`, and a legacy capsule hydrates the explicit
 *     unattested pair.
 * (b) `assessDerivedCopy` reads owner-issued handles through `victimIssuedHandle` (PGI Option C: never the causal
 *     `traceCausalHandleFlow`): a valid cross-tenant clone confirms, and the same clone presenting an invite code
 *     principal_b's own response served rejects (`r305-pgi-w111-derived-copy-fp`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { assessDerivedCopy } from '../src/server/kernel/oracles/tenancy-derived-copy.ts'
import { hostMinted as legacyHostMinted } from '../src/server/kernel/oracles/tenancy-handle-veto.ts'
import { hostMinted } from '../src/server/kernel/support/tenancy-host-minted.ts'
import type {
  HostTenancySettlementInput,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryVerdict,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RunGrantIsolationCustody } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import {
  judgeTenancyCanary,
  sealTenancyCanary,
} from '../src/server/verify/coding-prove/prove-tenancy-kernel-input.ts'
import { KIS_CUSTODY_UNRECORDED } from '../src/server/verify/replay/kernel-input-custody-codec.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const CANARY = 'kovo_tc_0123456789abcdef0123456789abcdef'
const NO_BINDING_LEDGER = sealHostBindingLedger({
  kind: 'replay',
  recorded: { entries: [], refusals: [], principals: [] },
})
const hmac = (c: string) => c.repeat(64) as WireBindingHmac

/** A recorded custody pair in the codec's canonical order (personas / atoms / identities sorted). */
const RECORDED: RunGrantIsolationCustody = {
  vault: {
    kind: 'attested',
    atomsByPersona: new Map([
      ['org-a:owner', [hmac('a')]],
      ['org-b:member', [hmac('c'), hmac('d')]],
    ]),
  },
  identity: {
    kind: 'attested',
    persona: 'org-b:member',
    identities: new Set(['bob@org-b.test', 'u-17']),
  },
}

const ex = (o: Partial<TenancyCanaryExchange> & Pick<TenancyCanaryExchange, 'exchangeId'>) =>
  ({
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/notes/n_1',
    status: 200,
    actorPersona: 'org-a:owner',
    actorTenant: 'org-a',
    ...o,
  }) as TenancyCanaryExchange

function readInput(): TenancyCanaryInput {
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      { canary: CANARY, ownerPersona: 'org-a:owner', ownerTenant: 'org-a', purpose: 'victim_seed' },
    ],
    victimSetupExchange: ex({
      exchangeId: 'setup',
      method: 'POST',
      requestBody: { title: CANARY },
    }),
    probeExchange: ex({
      exchangeId: 'probe',
      seq: 2,
      actorPersona: 'org-b:member',
      actorTenant: 'org-b',
      responseBody: JSON.stringify({ title: CANARY }),
    }),
    controlExchanges: [],
    anonExchanges: [],
    transcript: [],
    priorRunGrants: [],
  } as unknown as TenancyCanaryInput
}

/** A KIS capsule of `readInput()` read back off its persisted JSON (`runGrantCustody` recorded or not). */
function readBack(custody: RunGrantIsolationCustody | undefined) {
  const input = readInput()
  const snapshot = captureTenancyCanarySnapshot(input, evaluateTenancyCanary(input), {
    ...(custody ? { runGrantCustody: custody } : {}),
  })
  const read = readKernelInputSnapshot(JSON.stringify(snapshot), KIS_INLINE_ONLY)
  assert.ok(read.ok, 'the capsule reads back')
  return read.snapshot
}

describe('PGI W1.11-C1 (a): production runGrantCustody plumbing + KIS hydrate', () => {
  it('the kernel input and the KIS tap carry the one custody pair, unattested without a fact log', () => {
    const kernelInputs: HostTenancySettlementInput[] = []
    const tapped: RunGrantIsolationCustody[] = []
    const counters: string[] = []
    const core = {
      evidence: { kind: 'unbound', reason: 'qa_unbound' },
      personaMap: new Map(), // no declared parent tenant: the sealed hierarchy stays unattested
      onCounter: (n: string) => counters.push(n),
      kernel: {
        evaluateTenancyCanary: (i: HostTenancySettlementInput): TenancyCanaryVerdict => {
          kernelInputs.push(i)
          return evaluateTenancyCanary(i)
        },
      },
      kernelSnapshots: {
        kind: 'bound',
        onTenancyCanaryEvaluated: (
          _i: TenancyCanaryInput,
          _v: TenancyCanaryVerdict,
          _l: unknown,
          c: RunGrantIsolationCustody,
        ) => tapped.push(c),
      },
    } as unknown as ProveHostCore
    judgeTenancyCanary(
      core,
      sealTenancyCanary(core, { ...readInput(), bindingLedger: NO_BINDING_LEDGER }),
      () => null,
    )
    assert.equal(kernelInputs.length, 1)
    const { runGrantCustody } = kernelInputs[0]!
    assert.equal(
      runGrantCustody,
      tapped[0],
      'the exact object the kernel saw rides into the capsule',
    )
    assert.equal(runGrantCustody.vault.kind, 'unattested')
    assert.deepEqual(runGrantCustody.identity, { kind: 'unattested', persona: 'org-b:member' })
    assert.deepEqual(kernelInputs[0]!.freshTenantAttestation, { kind: 'unattested' })
    assert.deepEqual(kernelInputs[0]!.tenantHierarchy, { kind: 'unattested' })
  })

  it('the sealed transcript holds each exchange once, by id, and never a prior-run grant', () => {
    const { victimSetupExchange, probeExchange, ...rest } = readInput()
    const recorded = ex({ exchangeId: 'probe', seq: 2, responseBody: 'transcript copy' })
    const anon = ex({ exchangeId: 'anon', seq: 3 })
    const grant = ex({ exchangeId: 'grant', seq: 0 })
    const recordedGrant = ex({ exchangeId: 'grant-in-round', seq: 4 })
    const { input } = sealTenancyCanary(testProveHostCore(), {
      ...rest,
      victimSetupExchange: victimSetupExchange!,
      probeExchange,
      controlExchanges: [anon, anon],
      anonExchanges: [anon],
      transcript: [recorded, recordedGrant, { ...recorded, responseBody: 'second copy' }],
      priorRunGrants: [grant, recordedGrant],
      bindingLedger: NO_BINDING_LEDGER,
    })
    // The transcript's first copy wins, and a slot exchange it lacks follows it in slot order.
    assert.deepEqual(input.transcript, [recorded, victimSetupExchange, anon])
    assert.equal(input.probeExchange, recorded)
    assert.deepEqual(input.controlExchanges, [anon, anon])
    assert.deepEqual(input.anonExchanges, [anon])
    assert.deepEqual(input.priorRunGrants, [grant, recordedGrant])
    assert.equal('beforeReadExchange' in input, false, 'an empty slot stays absent')
    assert.equal('mutationCanary' in input, false)
  })

  it('a recorded custody plane hydrates back into the tenancy kernel input', () => {
    const hydrated = hydrateTenancyCanaryInput(readBack(RECORDED))
    assert.deepEqual(hydrated.runGrantCustody.vault, RECORDED.vault)
    assert.deepEqual(hydrated.runGrantCustody.identity, RECORDED.identity)
  })

  it('a legacy capsule (no plane) hydrates the explicit fail-closed unattested pair', () => {
    const hydrated = hydrateTenancyCanaryInput(readBack(undefined))
    assert.deepEqual(hydrated.runGrantCustody.vault, {
      kind: 'unattested',
      reason: KIS_CUSTODY_UNRECORDED,
    })
    assert.deepEqual(hydrated.runGrantCustody.identity, {
      kind: 'unattested',
      persona: 'org-b:member',
    })
  })
})

const PIN = 'tests/parity/corpus/r305-pgi-w111-derived-copy-fp.json'
const pinned = (): PinnedCorpusCase => JSON.parse(readFileSync(PIN, 'utf8')) as PinnedCorpusCase
/** The same round without the probe's invite header: the vulnerable twin. */
function vulnerableTwin(): PinnedCorpusCase {
  const c = pinned()
  return {
    ...c,
    exchanges: c.exchanges.map(e =>
      e.id === 'probe' ? { ...e, requestHeaders: { 'content-type': 'application/json' } } : e,
    ),
  }
}

describe('PGI W1.11-C1 (b): derived_copy reads owner-issued handles via victimIssuedHandle @kernel', () => {
  it('a cross-tenant clone of principal_b private template confirms (recall kept)', () => {
    const v = assessDerivedCopy(corpusTenancyInput(vulnerableTwin()))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.controlExchangeId, 'direct')
  })

  it('the same clone presenting the invite code principal_b served rejects (0 FP)', () => {
    const v = assessDerivedCopy(corpusTenancyInput(pinned()))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
    assert.deepEqual(
      v.citations?.exchangeIds.map(id => id.split('#')[0]),
      ['invite'],
    )
  })

  it('the derived-copy oracle reads the handle veto, never the causal handle flow; hostMinted is one leaf', () => {
    const src = readFileSync('src/server/kernel/oracles/tenancy-derived-copy.ts', 'utf8')
    assert.ok(src.includes("from './tenancy-handle-veto.ts'"))
    assert.ok(!src.includes("from '../causal/handle-flow.ts'"))
    assert.equal(legacyHostMinted, hostMinted)
  })
})

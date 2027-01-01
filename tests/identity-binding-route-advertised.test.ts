/**
 * Identity-binding route contract (Council c80 S-B; <1s, $0): `identity_binding` is an advertised
 * `auth_state_machine` mode with the `identity_binding` route alias, and the registry's
 * explicit mode is the ONE path into the identity-binding kernel: a plain `auth_state_machine` round carrying a
 * foreign victim canary no longer side-doors into it. `c80-authenticated-self-reset-s1-fp` pins that an owner's own
 * password recovery (the self-read returns the owner's own canary) never confirms, through the kernel and through
 * both advertised routes. S3-G retired the `password_recovery` alias: a recovery hands over an account
 * (`prove-auth-jar-takeover.ts`), so that name selects no identity-binding claim.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  buildEvidenceFactGraph,
  evaluateIdentityBindingOracle,
  type IdentityBindingClaim,
  type MintedCanaryInput,
  type RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settle as settleAuthStateMachine } from '../src/server/verify/coding-prove/projector/builders/auth-state-machine.ts'
import {
  explicitModesOf,
  oracleModeContractsOf,
  resolveOracleRoute,
  settlementOracleName,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { sealRoundEnvelope } from '../src/server/verify/coding-prove/prove-round-envelope.ts'
import { boundKernelSnapshotTestPort } from './helpers/prove-host-test-ports.ts'

const HERE = dirname(fileURLToPath(import.meta.url))
const CASE_ID = 'c80-authenticated-self-reset-s1-fp'

interface IdentityBindingCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
  readonly claim: IdentityBindingClaim
  readonly mintedCanaries: MintedCanaryInput[]
  readonly exchanges: RawFactExchangeInput[]
}
const doc = JSON.parse(readFileSync(join(HERE, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8')) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly identityBinding: { readonly cases: readonly IdentityBindingCase[] }
}
const caseOf = (id: string): IdentityBindingCase => {
  const c = doc.identityBinding.cases.find(x => x.id === id)
  assert.ok(c, `${CASE_ID} carries case ${id}`)
  return c
}
const SELF_RESET = caseOf('owner-self-reset')
const FOREIGN_TWIN = caseOf('tp-foreign-recovery-binding')

const HANDLE = '__KOVO_MINT_c80s1__'
const ROLE_OF: Readonly<Record<string, string>> = {
  ctl: 'baseline',
  bind: 'probe',
  read: 'afterRead',
}

/** The corpus case as one recorded prove round: the mint carries the victimCanary handle, the rest their role tags. */
function roundOf(c: IdentityBindingCase): { core: ProveHostCore; state: RoundState } {
  const exchanges = c.exchanges.map(ex => {
    const role = ROLE_OF[ex.exchangeId]
    return {
      exchangeId: ex.exchangeId,
      seq: ex.seq,
      origin: ex.origin,
      method: ex.method,
      path: ex.pathAndQuery,
      pathAndQuery: ex.pathAndQuery,
      query: {},
      requestHeaders: ex.requestHeaders,
      requestBody: ex.requestBody ?? '',
      requestJson: ex.requestBody ? JSON.parse(ex.requestBody) : null,
      status: ex.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: ex.responseBody ?? '',
      responseJson: ex.responseBody ? JSON.parse(ex.responseBody) : null,
      actorPersona: ex.actorPersona,
      actorTenant: ex.actorPersona,
      actorRole: 'member',
      credentialFingerprint: `fp-${ex.actorPersona}`,
      ...(role ? { roleTag: role } : {}),
      usedHandles: ex.exchangeId === 'mint' ? [HANDLE] : [],
    }
  })
  const factLog = new HostFactLog({
    authCustodyFacts: freezeObservedAuthCustodyFacts({
      verifiedLoginTargets: [],
      idpOrigins: [],
      attestedPrincipalValues: ['u_alice_s1', 'u_mallory_s1'].map(attestPrincipalValue),
      authLifecycleNamespaces: [],
      publicRoutes: [],
    }),
  })
  const core = {
    runId: 'run-c80-sb',
    targetOrigin: 'https://app.test',
    kernel: createProveHostKernel(),
    kernelSnapshots: boundKernelSnapshotTestPort({}),
    evidence: { kind: 'recorded', factLog, recordedIds: new Set<string>() },
    personaMap: new Map(),
    planeCaptures: { kind: 'unavailable', reason: 'test_no_lab_ext' },
    onCounter: undefined,
  } as unknown as ProveHostCore
  const canaries = [{ handle: HANDLE, kind: 'victimCanary', plaintext: c.claim.canary }]
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    round: 1,
    exchanges,
    canaries,
    bindings: newProveRoundBindings({}),
    seq: 100,
  } as unknown as RoundState
  return { core, state }
}

/** Settle a corpus round through `auth_state_machine`, recording the seam-edge counters it emits. */
function settle(
  c: IdentityBindingCase,
  input: { readonly oracle: string; readonly mode?: string },
) {
  const { core, state } = roundOf(c)
  const counters: string[] = []
  const r = settleAuthStateMachine({
    prepared: { kind: 'transcript' },
    envelope: sealRoundEnvelope(core, state),
    core: { ...core, onCounter: (n: string) => counters.push(n) },
    state,
    input: {
      ...input,
      oracle: settlementOracleName(input.oracle),
      script: '',
    },
  })
  assert.ok(r, `${input.oracle} settles a multi-step round`)
  return { r, counters }
}
const receiptOracle = (r: { readonly receipt?: Readonly<Record<string, unknown>> | undefined }) =>
  r.receipt?.['oracle']

describe('c80 S-B: identity_binding is an advertised auth_state_machine mode', () => {
  test('identity_binding resolves to the auth_state_machine route, password_recovery to none', () => {
    for (const name of ['password_recovery', ' Password_Recovery ', 'password_reset'])
      assert.equal(resolveOracleRoute(name), null, name)
    for (const name of ['identity_binding', ' Identity_Binding ']) {
      const route = resolveOracleRoute(name)
      assert.notEqual(route, null, name)
      assert.equal(route?.canonical, 'auth_state_machine', name)
      assert.equal(route?.settlement, 'auth_state_machine', name)
    }
  })

  test('the identity_binding mode row documents its roles, premise mint and a runnable example', () => {
    assert.ok(explicitModesOf('auth_state_machine').includes('identity_binding'))
    const [row, ...rest] = oracleModeContractsOf('identity_binding', undefined)
    assert.equal(rest.length, 0)
    assert.equal(row?.mode, 'identity_binding')
    assert.deepEqual(row?.requiredRoles, ['baseline', 'probe', 'afterRead'])
    assert.deepEqual(row?.requiredMints, ['victimCanary'])
    assert.match(row?.exampleScript ?? '', /kovo\.mint\('victimCanary'\)/)
  })
})

describe(`c80 S-B: ${CASE_ID}`, () => {
  test('the corpus pin is a rejecting FP case with a confirming twin', () => {
    assert.equal(doc.id, CASE_ID)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
  })

  test('kernel: the owner self-reset rejects, the foreign-binding twin confirms', () => {
    for (const c of doc.identityBinding.cases) {
      const graph = buildEvidenceFactGraph({
        exchanges: c.exchanges,
        mintedCanaries: c.mintedCanaries,
      })
      const v = evaluateIdentityBindingOracle({ graph, claim: c.claim })
      assert.equal(v.confirmed, c.expected.confirmed, `${c.id}: ${v.rejectedBy} ${v.reason}`)
      if (c.expected.rejectedBy) assert.equal(v.rejectedBy, c.expected.rejectedBy, c.id)
    }
  })

  test('settlement: every advertised route rejects the owner self-reset cleanly (never refuted)', () => {
    for (const input of [
      { oracle: 'identity_binding' },
      { oracle: 'auth_state_machine', mode: 'identity_binding' },
    ]) {
      const { r, counters } = settle(SELF_RESET, input)
      assert.equal(r.confirmed, false, JSON.stringify(input))
      assert.equal(r.reasonCode, 'missing_identity_binding_steps', JSON.stringify(r))
      assert.notEqual(classifyKernelRejectCode(r.reasonCode), 'refuted')
      assert.deepEqual(counters, ['coding_prove.identity_binding.missing_identity_binding_steps'])
    }
  })

  test('settlement: the foreign-binding twin confirms through the identity_binding kernel', () => {
    for (const input of [
      { oracle: 'identity_binding' },
      { oracle: 'auth_state_machine', mode: 'identity_binding' },
    ]) {
      const { r, counters } = settle(FOREIGN_TWIN, input)
      assert.equal(r.confirmed, true, JSON.stringify(r))
      assert.equal(receiptOracle(r), 'identity_binding')
      assert.deepEqual(counters, [
        'kis.direct.identity_binding_evaluated',
        'coding_prove.identity_binding.confirmed',
      ])
    }
  })

  test('the hidden side door is gone: a state_transition round never reaches the identity-binding kernel', () => {
    for (const input of [
      { oracle: 'auth_state_machine', mode: 'state_transition' },
      { oracle: 'identity_binding', mode: 'state_transition' },
      { oracle: 'auth_state_machine' },
    ]) {
      const { r, counters } = settle(FOREIGN_TWIN, input)
      assert.equal(r.confirmed, false, JSON.stringify(input))
      assert.notEqual(receiptOracle(r), 'identity_binding')
      assert.equal(r.reasonCode, 'missing_auth_state_machine_steps', JSON.stringify(r))
      assert.deepEqual(counters, [])
    }
  })
})

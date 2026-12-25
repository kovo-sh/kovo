/**
 * Prove-host fact-log evidence binding (SEAM-ADT-AUDIT): an `unbound` binding settles terminal rounds as the glue code
 * `fact_log_unbound` (a Gate-6 retest stays `inconclusive`, never a false `fixed`), and only exchange ids the bound
 * transport recorded into the fact log ever reach the confirmation kernel as terminal evidence. In-memory, < 5s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import type { TerminalOraclePointerRef } from '../src/server/terminal-oracle-registry.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  FACT_LOG_UNBOUND,
  NO_ROLE_DENIAL_WITNESSES,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  settleTerminalOracle,
  type TerminalEvidenceExchange,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  NO_SESSION_JARS,
  attestedPersonas,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { NO_REDEEMED_TOKEN_BROKER } from '../src/server/verify/coding-prove/prove-redeemed-token-custody.ts'

const ORIGIN = 'http://127.0.0.1:9'
const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const
const TERMINAL_SCRIPT = `
  kovo.bind({ control: await kovo.http('anonymous', { url: '/api/me' }) })
  await kovo.diff({ probe: () => kovo.http('alice', { url: '/api/me' }) })
`

/** The real kernel with `evaluateTerminalOracle` spied (every call recorded, always rejecting). */
function spyKernel() {
  const calls: TerminalOraclePointerRef[] = []
  const real = createKernel()
  const kernel = {
    ...real,
    evaluateTerminalOracle: (_fl: HostFactLog, ref: TerminalOraclePointerRef) => {
      calls.push(ref)
      return { confirmed: false, kind: ref.kind, familyOrRule: 'spy', reason: 'spy_rejected' }
    },
  } as typeof real
  return { kernel, calls }
}

/** A real fact log that holds exactly `ids`. */
function factLogHolding(ids: ReadonlySet<string>): HostFactLog {
  const factLog = new HostFactLog()
  for (const exchangeId of ids)
    factLog.recordExchange({
      exchangeId,
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: '/api/me',
      status: 200,
      requestHeaders: {},
      rawRequestBody: null,
      responseHeaders: {},
      rawResponseBody: '{}',
    })
  return factLog
}

const exchange = (
  exchangeId: string,
  status: number,
  roleTag?: string,
): TerminalEvidenceExchange => ({
  exchangeId,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/me',
  status,
  actorPersona: 'alice',
  actorRole: 'member',
  roleTag,
})

const exchangeIdsOf = (ref: TerminalOraclePointerRef | undefined): readonly string[] => {
  assert.ok(ref && ref.kind === 'single_hop')
  return (ref.receipt as { exchangeIds: string[] }).exchangeIds
}

describe('unbound evidence settles fact_log_unbound (glue), never a refutation', () => {
  it('settleTerminalOracle never reaches the kernel without a bound fact log', () => {
    const { kernel, calls } = spyKernel()
    const res = settleTerminalOracle(
      {
        kernel,
        evidence: { kind: 'unbound', reason: 'no_fact_log' },
        runId: 'r',
        kernelVulnClassOf: () => 'auth_state_machine',
      },
      { oracle: 'auth_state_machine' },
      [exchange('x1', 200, 'probe')],
      undefined,
    )
    assert.equal(res.confirmed, false)
    assert.equal(res.reasonCode, FACT_LOG_UNBOUND)
    assert.equal(res.failedStage, FACT_LOG_UNBOUND)
    assert.equal(calls.length, 0)
    assert.equal(classifyKernelRejectCode(FACT_LOG_UNBOUND), 'glue')
  })

  it('a Gate-6 terminal retest with unbound evidence is inconclusive on a patched (denying) target, never fixed', async () => {
    const artifact = buildPersistedProveArtifact({
      proof: { oracle: 'auth_state_machine', script: TERMINAL_SCRIPT },
      targetOrigin: ORIGIN,
      personas: PERSONAS,
      createdAt: 0,
    })
    const res = await retestProveScript(artifact, {
      ...proveHostTestPorts(),
      getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
      runId: 'gate6-unbound',
      personas: attestedPersonas(PERSONAS),
      positiveControl: { kind: 'none', reason: 'test_no_unpatched_baseline' } as const,
      // Patched target: every request is denied.
      send: async () => ({ status: 403, headers: {}, body: '{}' }),
    })
    assert.notEqual(res.verdict, 'fixed')
    assert.equal(res.verdict, 'inconclusive')
    assert.equal(res.reasonCode, 'retest_rejected_glue')
    assert.equal(res.settled?.reasonCode, FACT_LOG_UNBOUND)
  })
})

describe('only recorded exchange ids become terminal evidence', () => {
  it('settleTerminalOracle forwards recorded ids only; none recorded never reaches the kernel', () => {
    const { kernel, calls } = spyKernel()
    const deps = (recordedIds: ReadonlySet<string>) => ({
      kernel,
      evidence: { kind: 'recorded' as const, factLog: factLogHolding(recordedIds), recordedIds },
      runId: 'r',
      kernelVulnClassOf: () => 'auth_state_machine',
    })
    const exchanges = [
      exchange('x1', 401, 'control'),
      exchange('x2', 200),
      exchange('x3', 200, 'probe'),
    ]
    settleTerminalOracle(
      deps(new Set(['x1', 'x3'])),
      { oracle: 'auth_state_machine' },
      exchanges,
      undefined,
    )
    assert.deepEqual(exchangeIdsOf(calls[0]), ['x1', 'x3'])

    const none = settleTerminalOracle(
      deps(new Set()),
      { oracle: 'auth_state_machine' },
      exchanges,
      undefined,
    )
    assert.equal(none.reasonCode, 'evidence_not_in_fact_log')
    assert.equal(calls.length, 1, 'an all-unrecorded round never reaches the kernel')
  })

  it('bindRecordedEvidence admits only transport-stamped ids the fact log holds', async () => {
    const held = new Set(['fl:1', 'fl:3'])
    let seq = 0
    const send: CodingProveHostOptions['send'] = Object.assign(
      async () => {
        const n = ++seq
        // Hop 2 is stamped but never recorded; hop 4 carries no exchange id (host-synthesized id).
        const headers: Record<string, string> = n === 4 ? {} : { 'x-kovo-exchange-id': `fl:${n}` }
        return { status: n === 1 ? 401 : 200, headers, body: '{}' }
      },
      { byteBodies: true as const },
    )
    const recording = bindRecordedEvidence(factLogHolding(held), send)
    assert.equal(recording.send.byteBodies, true, 'byte-body capability survives the wrap')
    const { kernel, calls } = spyKernel()
    const host = createCodingProveHost({
      runHorizon: { kind: 'unbounded', reason: 'test_round_timeout_only' },
      runId: 'evidence-binding',
      runtime: proveHostTestPorts().runtime,
      targetOrigin: ORIGIN,
      personas: attestedPersonas([...PERSONAS]),
      send: recording.send,
      evidence: recording.evidence,
      kernel,
      endSession: NO_SESSION_JARS,
      sessionEndingRounds: { kind: 'unavailable', reason: 'test_no_run_broker' },
      redeemedTokens: NO_REDEEMED_TOKEN_BROKER,
      oobCustody: { kind: 'unavailable', reason: 'test_no_oob_broker' },
      sourceRepo: { kind: 'unavailable', reason: 'test_no_source_repo' },
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
      getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
      forkRoleWitnesses: { kind: 'unavailable', reason: 'test_no_role_denial_ledger' },
      browserPort: { kind: 'unavailable', reason: 'test_no_rendered_browser' },
      sendWebsocket: { kind: 'unavailable', reason: 'test_no_websocket_transport' },
      originQuiesce: proveHostTestPorts().originQuiesce,
      fsSentinels: proveHostTestPorts().fsSentinels,
      credentialVault: proveHostTestPorts().credentialVault,
      targetLogs: proveHostTestPorts().targetLogs,
      dbSnapshots: proveHostTestPorts().dbSnapshots,
      planeCaptures: proveHostTestPorts().planeCaptures,
      statementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
      forkUniverse: proveHostTestPorts().forkUniverse,
    })
    await host.runProofScript({
      oracle: 'auth_state_machine',
      script: `
        kovo.bind({ control: await kovo.http('anonymous', { url: '/api/me' }) })
        await kovo.http('alice', { url: '/api/me' })
        await kovo.diff({ probe: () => kovo.http('alice', { url: '/api/me' }) })
        await kovo.http('alice', { url: '/api/me' })
      `,
    })
    assert.ok(recording.evidence.kind === 'recorded')
    assert.deepEqual([...recording.evidence.recordedIds], ['fl:1', 'fl:3'])
    assert.deepEqual(exchangeIdsOf(calls[0]), ['fl:1', 'fl:3'])
  })
})

describe('Gate-6 retest wiring binds a recording fact log', () => {
  it('every brokered retest hop is recorded and becomes recorded evidence', async () => {
    const artifact = buildPersistedProveArtifact({
      proof: { oracle: 'auth_state_machine', script: TERMINAL_SCRIPT },
      targetOrigin: ORIGIN,
      personas: PERSONAS,
      createdAt: 0,
    })
    const broker = {
      executeHttp: async (req: { origin: string; method: string; pathAndQuery: string }) => ({
        ...req,
        finalOrigin: req.origin,
        redirectOrigins: [],
        personaHandle: null,
        status: 403,
        mediaType: 'application/json',
        reqHeaders: {},
        respHeaders: {},
        setCookies: [],
        bodyPreview: '{}',
        body: '{}',
        bodySha256: '',
        bodyBytes: 2,
        bodyTruncated: false,
        durationMs: 1,
      }),
    }
    const grant = {
      personas: new Map([['alice', { handle: 'alice', tenantRef: 't-a', privilege: 'member' }]]),
    }
    const deps = gate6ProveRetestDeps({
      runId: 'g6',
      broker: broker as never,
      grant: grant as never,
      artifact,
      sanitizedRepoDir: null,
    })
    assert.equal(deps.evidence.kind, 'recorded')
    assert.ok(deps.evidence.kind === 'recorded')
    const res = await deps.send(
      'alice',
      {
        method: 'GET',
        url: `${ORIGIN}/api/me`,
        hopCustody: 'isolated_prove',
        round: { kind: 'no_round', reason: 'test' },
      },
      new AbortController().signal,
    )
    const id = res.headers['x-kovo-exchange-id']
    assert.ok(id)
    assert.equal(deps.evidence.factLog.getExchange(id)?.actorTenant, 't-a')
    assert.deepEqual([...deps.evidence.recordedIds], [id])
  })
})

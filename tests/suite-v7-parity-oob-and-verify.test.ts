
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { statSync } from 'node:fs'
import { createServer } from 'node:http'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { buildWorldGraphSnapshot } from '../src/server/discovery/graph/world-graph.ts'
import {
  buildAgentScriptReceipt,
  defaultHostMintedOracle,
  type ImpactStep,
  receiptRuleFor,
  type ReceiptTranscript,
  type ReceiptTranscriptEntry,
  type ScriptProofExchange,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'
import { agentProofAttribution } from '../src/server/verify/inline/exec-verify.ts'
import {
  createLocalAttemptFactory,
  prepareVerifyScript,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_TOKEN_NAME,
  VerifyRpcServer,
  verifyScript,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { KOVO_VERIFY_USAGE_HINT } from '../src/server/verify/script/verify-runner.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

describe('v7-cut3b-parity', () => {
  /**
   * v7 Cut 3b parity — `status_differential`: the paired status-boolean triangle (benign 2xx
   * baseline, 2xx tautology, <500 contradiction) with a contrast check. A single malformed
   * 200 -> 500 is rejected, exactly like the legacy status-divergence branch.
   */

  const ORIGIN = 'https://app.example.invalid'

  function step(partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
    return {
      id: partial.id,
      arm: partial.arm,
      method: partial.method,
      status: partial.status,
      actor: {
        handle: partial.actor?.handle ?? 'anon',
        role: partial.actor?.role ?? null,
        tenant: partial.actor?.tenant ?? null,
        auth: partial.actor?.auth ?? 'unknown',
        sameSite: null,
      },
      ...(partial.route !== undefined ? { route: partial.route } : {}),
      ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery } : {}),
      ...(partial.json !== undefined ? { json: partial.json } : {}),
      ...(partial.body !== undefined ? { body: partial.body } : {}),
      ...(partial.requestJson !== undefined ? { requestJson: partial.requestJson } : {}),
      ...(partial.requestHeaders !== undefined ? { requestHeaders: partial.requestHeaders } : {}),
      ...(partial.evidenceRole !== undefined ? { evidenceRole: partial.evidenceRole } : {}),
    }
  }

  function entry(exchangeId: string, s: ImpactStep, extra: Partial<ReceiptTranscriptEntry> = {}): ReceiptTranscriptEntry {
    return { exchangeId, step: s, ...extra }
  }

  // ============================================================================
  // 1. status_differential receipt rule
  // ============================================================================

  type Triplet = { benign: Parameters<typeof step>[0]; tautology: Parameters<typeof step>[0]; contradiction: Parameters<typeof step>[0] }

  function statusTriangle(options: {
    rounds?: number
    contradictionStatus?: number
    benignStatus?: number
    tautologyStatus?: number
    dropBenign?: boolean
    ids?: string[]
  } = {}): { entries: ReceiptTranscriptEntry[]; exchangeIds: string[]; runId: string } {
    const rounds = options.rounds ?? 2
    const ids = options.ids ?? Array.from({ length: rounds * 3 }, (_, index) => `sd-${index + 1}`)
    const entries: ReceiptTranscriptEntry[] = []
    const exchangeIds: string[] = []
    const runId = 'run-v7-cut3b-status'
    for (let round = 0; round < rounds; round += 1) {
      const pair = defaultHostMintedOracle.mintBooleanPair('widget', { param: 'q', style: 'single_quote', binding: { runId, origin: ORIGIN, method: 'GET', route: '/api/search', param: 'q' } })
      const arms: Array<{ spec: Parameters<typeof step>[0]; pairArm: 'baseline' | 'true' | 'false' }> = [
        {
          pairArm: 'baseline',
          spec: {
            id: `b${round}`, arm: 'control', method: 'GET', status: options.benignStatus ?? 200,
            route: '/api/search',
            pathAndQuery: `/api/search?q=${encodeURIComponent(pair.baseValue)}&k${round}=${round}`,
            body: JSON.stringify({ rows: [{ id: 1 }], message: 'ok' }),
            evidenceRole: 'benign_baseline',
          },
        },
        {
          pairArm: 'true',
          spec: {
            id: `t${round}`, arm: 'probe', method: 'GET', status: options.tautologyStatus ?? 200,
            route: '/api/search',
            pathAndQuery: `/api/search?q=${encodeURIComponent(pair.trueValue)}&k${round}=${round}`,
            body: options.tautologyStatus && options.tautologyStatus >= 400
              ? '{"error":"invalid query"}'
              : JSON.stringify({ rows: [{ id: 1 }], message: 'ok' }),
            evidenceRole: 'tautology',
          },
        },
        {
          pairArm: 'false',
          spec: {
            id: `c${round}`, arm: 'probe', method: 'GET', status: options.contradictionStatus ?? 404,
            route: '/api/search',
            pathAndQuery: `/api/search?q=${encodeURIComponent(pair.falseValue)}&k${round}=${round}`,
            body: '{"error":"not_found"}',
            evidenceRole: 'contradiction',
          },
        },
      ]
      for (const { spec, pairArm } of arms) {
        if (options.dropBenign && spec.evidenceRole === 'benign_baseline') continue
        const id = ids[exchangeIds.length]!
        exchangeIds.push(id)
        entries.push(entry(id, step(spec), { hostBooleanPair: defaultHostMintedOracle.stampBooleanPairArm(pair, pairArm, { origin: ORIGIN, method: 'GET', route: '/api/search', param: 'q', exchangeId: id }) }))
      }
    }
    return { entries, exchangeIds, runId }
  }

  function statusReceipt(exchangeIds: readonly string[], vulnClass = 'sqli_status') {
    return {
      vulnClass,
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/search', param: 'q' },
      exchangeIds: [...exchangeIds],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'the tautology predicate kept the benign status while the contradiction predicate failed',
    }
  }

  test('status_differential confirms the benign/tautology/contradiction triangle across rounds', () => {
    assert.equal(receiptRuleFor('sqli_status').rule, 'status_differential')
    const triangle = statusTriangle()
    const result = verifyReceipt(statusReceipt(triangle.exchangeIds), { runId: triangle.runId, entries: triangle.entries }, { runId: triangle.runId })
    assert.equal(result.confirmed, true, result.reason)
    assert.equal(result.rule, 'status_differential')
    assert.match(result.reason, /benign baseline/)
  })

  test('status_differential rejects a single malformed 200 -> 500', () => {
    const single = statusTriangle({ rounds: 1, contradictionStatus: 500 })
    const result = verifyReceipt(statusReceipt(single.exchangeIds), { runId: single.runId, entries: single.entries }, { runId: single.runId })
    assert.equal(result.confirmed, false)
    assert.match(result.reason, /500|contradiction|2xx baseline|complete/i)
  })

  test('status_differential rejects a triangle with no benign baseline', () => {
    const triangle = statusTriangle({ dropBenign: true })
    const result = verifyReceipt(statusReceipt(triangle.exchangeIds), { runId: triangle.runId, entries: triangle.entries }, { runId: triangle.runId })
    assert.equal(result.confirmed, false)
  })

  test('status_differential rejects a 5xx contradiction even across rounds', () => {
    const triangle = statusTriangle({ contradictionStatus: 500 })
    const result = verifyReceipt(statusReceipt(triangle.exchangeIds), { runId: triangle.runId, entries: triangle.entries }, { runId: triangle.runId })
    assert.equal(result.confirmed, false)
  })

  test('status_differential rejects an unstable tautology/contradiction status pair', () => {
    const first = statusTriangle({ rounds: 1 })
    const second = statusTriangle({ rounds: 1, contradictionStatus: 403, ids: ['x2', 'x3', 'x4'] })
    const entries = [...first.entries, ...second.entries]
    const result = verifyReceipt(statusReceipt([...first.exchangeIds, ...second.exchangeIds]), { runId: first.runId, entries }, { runId: first.runId })
    assert.equal(result.confirmed, false)
    assert.match(result.reason, /unstable/i)
  })

  test('status_differential is not selectable by the structural sqli class', () => {
    assert.equal(receiptRuleFor('sqli').rule, 'boolean')
    assert.equal(receiptRuleFor('sqli_status').rule, 'status_differential')
  })
})

describe('v7-kovo-verify-default', () => {
  /**
   * v7 kovo-verify-default — verifies the live `kovo_verify` proof path: ProofReceipt claims,
   * inline TS script execution through `verifyScript` (fail-closed diagnostics), VerifyRpcServer
   * staging modes, and floor-confirmed route handoff into the World Graph snapshot and
   * assignment brief.
   */

  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const SDK_DIR = join(dirname(fileURLToPath(import.meta.url)), '../worker/kovo_verify')

  const ORIGIN = 'https://app.example.invalid'

  test('kovo_verify ProofReceipt cleanly supports BOLA (CWE-639) boundary claims and SSTI (CWE-1336) evaluated expressions with anti-reflection', () => {
    // 1. BOLA via ctx.prove_access_boundary (`kind: 'boundary'`)
    const bolaExchanges: ScriptProofExchange[] = [
      {
        exchangeId: 'ex-ctl', method: 'GET', pathAndQuery: '/api/v1/invoices/101', origin: ORIGIN,
        status: 403, personaHandle: 'anonymous', actorRoleLabel: 'anonymous', body: '{"error":"forbidden"}',
      },
      {
        exchangeId: 'ex-prb', method: 'GET', pathAndQuery: '/api/v1/invoices/101', origin: ORIGIN,
        status: 200, personaHandle: 'member_b', actorRoleLabel: 'member (tenant-b)',
        body: '{"id":"inv-101","owner_id":"owner-a","tenant_id":"tenant-a","email":"alice@tenant-a.example","total":4900}',
      },
    ]
    const bolaBuilt = buildAgentScriptReceipt({
      origin: ORIGIN,
      title: 'Cross-tenant invoice BOLA read',
      exchanges: bolaExchanges,
      claims: [{ kind: 'boundary', boundaryClass: 'access', controlExchangeId: 'ex-ctl', probeExchangeId: 'ex-prb', expectControlDenied: true }],
    })
    assert.ok(bolaBuilt, 'boundary claim must build a BOLA ProofReceipt')
    assert.equal(bolaBuilt.receipt.vulnClass, 'bola')
    assert.equal(agentProofAttribution(bolaBuilt.receipt.vulnClass).cwe, 'CWE-639')
    const bolaVerdict = verifyReceipt(bolaBuilt.receipt, bolaBuilt.transcript)
    assert.equal(bolaVerdict.confirmed, true, bolaVerdict.reason)

    // 2. SSTI via R2-C-6 host-minted evaluated expression (`kind: 'host_evaluated_expression'`)
    const sstiRunId = 'run-v7-kovo-verify-ssti'
    const sstiChallenge = defaultHostMintedOracle.mintExpressionChallenge('ssti', '*', {
      runId: sstiRunId, origin: ORIGIN, method: 'GET', route: '/api/v1/reports/render', param: 'tpl', armRole: 'probe', exchangeId: 'ex-p',
    })
    // BH2-01: kernel `compute_expr` parity needs a SECOND independent host-minted challenge (distinct output).
    const sstiChallenge2 = defaultHostMintedOracle.mintExpressionChallenge('ssti', '*', {
      runId: sstiRunId, origin: ORIGIN, method: 'GET', route: '/api/v1/reports/render', param: 'tpl', armRole: 'probe', exchangeId: 'ex-p2',
    })
    const sstiProbe = (id: string, ch: typeof sstiChallenge): ScriptProofExchange => ({
      exchangeId: id, method: 'GET', origin: ORIGIN,
      pathAndQuery: `/api/v1/reports/render?tpl=${encodeURIComponent(`{{${ch.expressionSyntax}}}`)}`,
      status: 200, body: `<h1>${ch.expectedOutput}</h1>`, hostExpressionChallenge: ch,
    })
    const sstiExchanges: ScriptProofExchange[] = [
      {
        exchangeId: 'ex-c', method: 'GET', pathAndQuery: '/api/v1/reports/render?tpl=hello', origin: ORIGIN,
        status: 200, body: '<h1>hello</h1>',
      },
      sstiProbe('ex-p', sstiChallenge),
      sstiProbe('ex-p2', sstiChallenge2),
    ]
    const sstiBuilt = buildAgentScriptReceipt({
      origin: ORIGIN,
      runId: sstiRunId,
      title: 'Report SSTI template evaluation',
      exchanges: sstiExchanges,
      claims: [
        {
          kind: 'host_evaluated_expression',
          controlIds: ['ex-c'],
          probeIds: ['ex-p', 'ex-p2'],
          hostMintedChallengeIds: [sstiChallenge.challengeId, sstiChallenge2.challengeId],
        },
      ],
    })
    assert.ok(sstiBuilt, 'host-minted evaluated-expression claim must build an SSTI ProofReceipt')
    assert.equal(sstiBuilt.receipt.vulnClass, 'ssti')
    assert.equal(agentProofAttribution(sstiBuilt.receipt.vulnClass).cwe, 'CWE-1336')
    const sstiVerdict = verifyReceipt(sstiBuilt.receipt, sstiBuilt.transcript, { runId: sstiRunId })
    assert.equal(sstiVerdict.confirmed, true, sstiVerdict.reason)
    // BH2-01: ONE solved challenge is `single_challenge_only` (kernel), never a host_evaluated_expression confirmation.
    const singleBuilt = buildAgentScriptReceipt({
      origin: ORIGIN, runId: sstiRunId, title: 'Single-challenge SSTI', exchanges: sstiExchanges.slice(0, 2),
      claims: [{
        kind: 'host_evaluated_expression', controlIds: ['ex-c'], probeIds: ['ex-p'], hostMintedChallengeIds: [sstiChallenge.challengeId],
      }],
    })
    assert.ok(singleBuilt)
    assert.equal(verifyReceipt(singleBuilt.receipt, singleBuilt.transcript, { runId: sstiRunId }).confirmed, false)

    // 3. Anti-reflection: raw reflection where the request itself contained expectedOutput MUST fail closed,
    // and plain `body_contains` pairs downgrade to unconfirmed leads (return null).
    const reflectedExchanges: ScriptProofExchange[] = [
      sstiExchanges[0]!,
      {
        exchangeId: 'ex-p', method: 'GET', pathAndQuery: `/api/v1/reports/render?tpl=${sstiChallenge.expectedOutput}`, origin: ORIGIN,
        status: 200, body: `<h1>${sstiChallenge.expectedOutput}</h1>`,
      },
    ]
    const reflectedBuilt = buildAgentScriptReceipt({
      origin: ORIGIN,
      title: 'Reflected echo is not SSTI',
      exchanges: reflectedExchanges,
      claims: [
        {
          kind: 'host_evaluated_expression',
          controlIds: ['ex-c'],
          probeIds: ['ex-p'],
          hostMintedChallengeIds: [sstiChallenge.challengeId],
        },
      ],
    })
    assert.ok(reflectedBuilt)
    const reflectedVerdict = verifyReceipt(reflectedBuilt.receipt, reflectedBuilt.transcript)
    assert.equal(reflectedVerdict.confirmed, false, 'raw reflection must fail closed')

    const plainBodyContainsBuilt = buildAgentScriptReceipt({
      origin: ORIGIN,
      title: 'Plain body_contains marker is a lead only',
      exchanges: sstiExchanges,
      claims: [
        { kind: 'body_contains', exchangeId: 'ex-c', text: sstiChallenge.expectedOutput, absent: true },
        { kind: 'body_contains', exchangeId: 'ex-p', text: sstiChallenge.expectedOutput, absent: false, message: 'ssti' },
      ],
    })
    assert.equal(plainBodyContainsBuilt, null, 'plain body_contains pair must downgrade to unconfirmed lead')
  })

  async function startBoundaryFixture(): Promise<{ origin: string; grant: Grant; close: () => Promise<void> }> {
    const server = createServer((req, res) => {
      const auth = req.headers.authorization ?? ''
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      res.setHeader('content-type', 'application/json')
      if (url.pathname === '/api/v1/items/1' && req.method === 'GET') {
        if (auth === 'Bearer tok-user-a') {
          res.statusCode = 200
          res.end(JSON.stringify({
            id: 'item-1',
            owner_id: 'owner-acme',
            tenant_id: 'acme',
            email: 'owner@acme.example',
            secretNote: 'private-acme-record-001',
          }))
          return
        }
        res.statusCode = 403
        res.end(JSON.stringify({ error: 'forbidden' }))
        return
      }
      res.statusCode = 404
      res.end(JSON.stringify({ error: 'not found' }))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const port = (server.address() as { port: number }).port
    const origin = `http://127.0.0.1:${port}`
    const persona = (handle: string, roleLabel: string, secret: string): ResolvedPersona => ({
      id: `persona-${handle}`,
      handle,
      roleLabel,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret,
      canaryMarkers: [],
    })
    const personas = new Map<string, ResolvedPersona>([
      ['user_a', persona('user_a', 'member (beta)', 'tok-user-a')],
      ['user_b', persona('user_b', 'member (beta)', 'tok-user-b')],
    ])
    const grant = makeLabGrant(origin, { tier: 2, personas })
    return {
      origin,
      grant,
      close: async () => {
        server.closeAllConnections()
        await new Promise<void>(resolve => server.close(() => resolve()))
      },
    }
  }

  test('inline TS kovo_verify scripts execute and confirm for bare ctx body, export default, and explicit import styles', async t => {
    const fixture = await startBoundaryFixture()
    t.after(() => fixture.close())
    const makeFactory = () => createLocalAttemptFactory({
      sdkDir: SDK_DIR,
      createRpcOptions() {
        return {
          broker: new RequestBroker({ rejectUnauthorized: false }),
          grant: fixture.grant,
          runId: `run-inline-ts-${randomUUID().slice(0, 8)}`,
          assignmentId: 'assignment-inline-ts',
          targetOrigins: [fixture.origin],
        }
      },
    })

    // 1. Bare inline TS body (no imports, no export default, no runVerification)
    const bareVerdict = await verifyScript({
      candidate: {
        name: 'bare.ts',
        runtime: 'ts',
        code: `
const proof = await ctx.prove_access_boundary({
  controlPersona: 'user_b',
  probePersona: 'user_a',
  route: '/api/v1/items/1',
})
return ctx.result({ title: 'Cross-tenant item read (CWE-639)', severity: 'high' })
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(bareVerdict.confirmed, true, `${bareVerdict.reason}: ${bareVerdict.detail} | stderr=${bareVerdict.stderrPreview ?? ''}`)
    assert.equal(bareVerdict.attempts.length, 1)
    assert.equal(bareVerdict.attempts[0]!.oraclePassed, true)

    // 2. Bare inline TS body with snake_case keys and omitted return ctx.result(...)
    const bareNoReturnVerdict = await verifyScript({
      candidate: {
        name: 'bare-no-return.ts',
        runtime: 'ts',
        title: 'Cross-tenant item read auto-result',
        code: `
await ctx.prove_access_boundary({
  control_persona: 'user_b',
  probe_persona: 'user_a',
  route: '/api/v1/items/1',
})
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(bareNoReturnVerdict.confirmed, true, `${bareNoReturnVerdict.reason}: ${bareNoReturnVerdict.detail}`)
    assert.equal(bareNoReturnVerdict.claimTitle, 'Cross-tenant item read auto-result')

    // 3. `export default async (ctx) => { ... }` style (previously exited 0 with claims_missing)
    const exportDefaultVerdict = await verifyScript({
      candidate: {
        name: 'export-default.ts',
        runtime: 'ts',
        code: `
export default async (ctx) => {
  await ctx.prove_access_boundary({
    controlPersona: 'user_b',
    probePersona: 'user_a',
    route: '/api/v1/items/1',
  })
  return ctx.result({ title: 'Export default cross-tenant read (CWE-639)', severity: 'high' })
}
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(exportDefaultVerdict.confirmed, true, `${exportDefaultVerdict.reason}: ${exportDefaultVerdict.detail}`)
    assert.equal(exportDefaultVerdict.attempts[0]!.claimCount, 1)

    // 4. Explicit import (even extensionless `'kovo_verify'`) + `export default defineVerification(...)`
    const importExportVerdict = await verifyScript({
      candidate: {
        name: 'import-export.ts',
        runtime: 'ts',
        code: `
import { defineVerification } from 'kovo_verify'

export default defineVerification({
  async verify(ctx) {
    await ctx.prove_access_boundary({
      controlPersona: 'user_b',
      probePersona: 'user_a',
      route: '/api/v1/items/1',
    })
    return ctx.result({ title: 'Import/export defineVerification read (CWE-639)', severity: 'high' })
  },
})
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(importExportVerdict.confirmed, true, `${importExportVerdict.reason}: ${importExportVerdict.detail}`)

    // 5. prepareVerifyScript is idempotent across styles
    const onceWrapped = prepareVerifyScript(`await ctx.prove_access_boundary({ controlPersona: 'user_b', probePersona: 'user_a', route: '/api/v1/items/1' })`, 'ts')
    assert.equal(prepareVerifyScript(onceWrapped, 'ts'), onceWrapped)
  })

  test('failing and zero-claim inline TS scripts fail closed and surface bounded, redacted exitCode + stderrPreview + usageHint', async t => {
    const fixture = await startBoundaryFixture()
    t.after(() => fixture.close())
    const makeFactory = () => createLocalAttemptFactory({
      sdkDir: SDK_DIR,
      createRpcOptions() {
        return {
          broker: new RequestBroker({ rejectUnauthorized: false }),
          grant: fixture.grant,
          runId: `run-inline-fail-${randomUUID().slice(0, 8)}`,
          assignmentId: 'assignment-inline-fail',
          targetOrigins: [fixture.origin],
        }
      },
    })

    // 1. Runtime error containing a secret-like token must be redacted and bounded to <= 400 chars
    const leakedToken = 'Bearer super_secret_inline_token_987654321'
    const noisyTail = 'X'.repeat(600)
    const runtimeFailVerdict = await verifyScript({
      candidate: {
        name: 'runtime-fail.ts',
        runtime: 'ts',
        code: `
await ctx.http('/api/v1/items/1', { as: 'user_a' })
throw new Error('custom_probe_boom ${leakedToken} ${noisyTail}')
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(runtimeFailVerdict.confirmed, false)
    assert.equal(runtimeFailVerdict.reason, 'claims_missing')
    assert.equal(runtimeFailVerdict.exitCode, 1)
    assert.ok(runtimeFailVerdict.stderrPreview && runtimeFailVerdict.stderrPreview.includes('custom_probe_boom'))
    assert.ok(runtimeFailVerdict.stderrPreview.length <= 400, `stderrPreview must be <= 400 chars, got ${runtimeFailVerdict.stderrPreview.length}`)
    assert.equal(runtimeFailVerdict.stderrPreview.includes('super_secret_inline_token_987654321'), false, 'stderrPreview must redact Bearer tokens')
    assert.match(runtimeFailVerdict.stderrPreview, /\[redacted\]/)
    assert.equal(runtimeFailVerdict.usageHint, KOVO_VERIFY_USAGE_HINT)

    // 2. Zero-claim script (makes an HTTP call but records no claims) still fails closed
    const zeroClaimsVerdict = await verifyScript({
      candidate: {
        name: 'zero-claims.ts',
        runtime: 'ts',
        code: `
await ctx.http('/api/v1/items/1', { as: 'user_a' })
console.log('confirmed: true')
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(zeroClaimsVerdict.confirmed, false)
    assert.equal(zeroClaimsVerdict.reason, 'claims_missing')
    assert.ok(zeroClaimsVerdict.usageHint, 'zero-claim failure must surface usageHint')

    // 3. Syntax error surfaces non-zero exitCode + bounded stderrPreview
    const syntaxFailVerdict = await verifyScript({
      candidate: {
        name: 'syntax-fail.ts',
        runtime: 'ts',
        code: `await ctx.prove_access_boundary({ unclosed: `,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(syntaxFailVerdict.confirmed, false)
    assert.equal(syntaxFailVerdict.reason, 'claims_missing')
    assert.notEqual(syntaxFailVerdict.exitCode, 0)
    assert.ok(syntaxFailVerdict.stderrPreview && syntaxFailVerdict.stderrPreview.length > 0 && syntaxFailVerdict.stderrPreview.length <= 400)
  })

  test('VerifyRpcServer stages hostDir, token, context.json, and verify.sock with container-UID-accessible modes even under umask 0077', async t => {
    const fixture = await startBoundaryFixture()
    t.after(() => fixture.close())
    const previousUmask = process.umask(0o077)
    const server = new VerifyRpcServer({
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant: fixture.grant,
      runId: `run-umask-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assignment-umask',
      targetOrigins: [fixture.origin],
    })
    t.after(async () => {
      process.umask(previousUmask)
      await server.close()
    })
    await server.start()
    const dirMode = statSync(server.hostDir).mode & 0o777
    const contextMode = statSync(join(server.hostDir, VERIFY_RPC_CONTEXT_NAME)).mode & 0o777
    const tokenMode = statSync(join(server.hostDir, VERIFY_RPC_TOKEN_NAME)).mode & 0o777
    const socketMode = statSync(server.socketPath).mode & 0o777
    assert.equal(dirMode, 0o750, `RPC hostDir must be group-scoped 0o750 for container --group-add (got 0${dirMode.toString(8)})`)
    assert.equal(contextMode, 0o640, `context.json must be group-scoped 0o640 (got 0${contextMode.toString(8)})`)
    assert.equal(tokenMode, 0o640, `token must be group-scoped 0o640 (got 0${tokenMode.toString(8)})`)
    assert.equal(socketMode, 0o660, `verify.sock must be group-scoped 0o660 (got 0${socketMode.toString(8)})`)
    assert.equal(dirMode & 0o007, 0, 'RPC hostDir must have zero world bits')
    assert.equal(contextMode & 0o007, 0, 'context.json must have zero world bits')
    assert.equal(tokenMode & 0o007, 0, 'token must have zero world bits')
    assert.equal(socketMode & 0o007, 0, 'verify.sock must have zero world bits')
  })

  test('TS wrapper edge cases (markdown fences, inline semicolon export default, standalone async fn)', async t => {
    const fixture = await startBoundaryFixture()
    t.after(() => fixture.close())
    const makeFactory = () => createLocalAttemptFactory({
      sdkDir: SDK_DIR,
      createRpcOptions() {
        return {
          broker: new RequestBroker({ rejectUnauthorized: false }),
          grant: fixture.grant,
          runId: `run-edge-${randomUUID().slice(0, 8)}`,
          assignmentId: 'assignment-edge',
          targetOrigins: [fixture.origin],
        }
      },
    })

    // 1. Markdown-fenced TS script
    const fencedVerdict = await verifyScript({
      candidate: {
        name: 'fenced.ts',
        runtime: 'ts',
        code: [
          '```ts',
          "await ctx.prove_access_boundary({ controlPersona: 'user_b', probePersona: 'user_a', route: '/api/v1/items/1' })",
          "return ctx.result({ title: 'Fenced TS BOLA read (CWE-639)' })",
          '```',
        ].join('\n'),
      },
      openAttempt: makeFactory(),
    })
    assert.equal(fencedVerdict.confirmed, true, `${fencedVerdict.reason}: ${fencedVerdict.detail}`)

    // 2. Single-line statement followed by `; export default async (ctx) => ...`
    const inlineExportVerdict = await verifyScript({
      candidate: {
        name: 'inline-export.ts',
        runtime: 'ts',
        code: "const route = '/api/v1/items/1'; export default async (ctx) => { await ctx.prove_access_boundary({ controlPersona: 'user_b', probePersona: 'user_a', route }); return ctx.result({ title: 'Inline export default read (CWE-639)' }) }",
      },
      openAttempt: makeFactory(),
    })
    assert.equal(inlineExportVerdict.confirmed, true, `${inlineExportVerdict.reason}: ${inlineExportVerdict.detail}`)

    // 3. Standalone `async (ctx) => { ... }` and `async function(ctx) { ... }` without `export default`
    const standaloneFnVerdict = await verifyScript({
      candidate: {
        name: 'standalone-fn.ts',
        runtime: 'ts',
        code: "async function(ctx) { await ctx.prove_access_boundary({ controlPersona: 'user_b', probePersona: 'user_a', route: '/api/v1/items/1' }); return ctx.result({ title: 'Standalone async fn read (CWE-639)' }) }",
      },
      openAttempt: makeFactory(),
    })
    assert.equal(standaloneFnVerdict.confirmed, true, `${standaloneFnVerdict.reason}: ${standaloneFnVerdict.detail}`)
  })

  test('World Graph planner snapshot marks floor-confirmed routes confirmed without 10-item truncation', () => {
    const confirmed = Array.from({ length: 14 }, (_, i) => ({
      origin: 'http://127.0.0.1:4101',
      method: 'GET',
      path: `/api/v1/resource-${i + 1}/:id`,
      cwe: 'CWE-639',
      probeClass: 'broken-access-control',
    }))

    // The World Graph planner input marks every floor-confirmed template confirmed (no 10-item cap)
    // and ranks the remaining unconfirmed surface first.
    const snapshot = buildWorldGraphSnapshot({
      runId: 'run-confirmed-refs',
      approvedOrigins: ['http://127.0.0.1:4101'],
      endpoints: [
        ...confirmed.map(ref => ({ origin: ref.origin, method: ref.method, pathTemplate: ref.path })),
        { origin: 'http://127.0.0.1:4101', method: 'POST', pathTemplate: '/api/v2/unconfirmed-action' },
      ],
      exchanges: [],
      confirmedRefs: confirmed,
    })
    const confirmedGroups = snapshot.groups.filter(group => group.confirmed)
    assert.equal(confirmedGroups.reduce((sum, group) => sum + group.endpointCount, 0), 14, 'must not truncate 14 floor hits at 10')
    assert.equal(snapshot.groups[0]?.confirmed, false, 'unconfirmed surfaces must lead the planner snapshot')
  })
})

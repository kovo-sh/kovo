/**
 * Generic template syntax / dialect recovery hints for `compute_expr` (`ssti` / `cmdi` / `code_eval`):
 *   1. `nonAuthzScriptUsageHint` / `nonAuthzFamilyScriptHint` stay strictly <= 320 chars while steering
 *      `probe_unhealthy` rejections toward file-header dialect alignment and alternate routes.
 *   2. Hermetic loopback vulnerable vs. clean-twin (0 FP) differential over the real verify RPC seam proves
 *      shell-escaped primary routes, wrong-dialect `probe_unhealthy` errors, and missing dispatch guards reject
 *      with the dialect/alt-route hint (zero leaked operands), while aligned dialect + `fmt=feed` parity on the
 *      alternate route confirms on the vulnerable twin and rejects on the clean twin.
 *
 * Strictly generic (R2/R4 clean: synthetic routes/files only, zero raw template delimiters). Runtime < 2s.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type {
  VerifyScriptResult,
  WorkerBackend,
  WorkerSession,
  WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { adjudicateScriptProofTranscript } from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
import { nonAuthzFamilyScriptHint } from '../src/server/verify/compiler/non-authz-script-hints.ts'
import {
  nonAuthzScriptUsageHint,
  verifyNonAuthzFinding,
} from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import { INJECTION_SCRIPT_EXAMPLE } from '../src/server/verify/inline/differential-arg-shaping.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const VIEW_ROUTE = '/app/view/SpaceA/DocEntry'
const RAW_ROUTE = '/app/get/SpaceA/DocEntry'
const AUTHZ_HELPERS = ['prove_access_boundary', 'ctx.prove.isolation', 'controlPersona'] as const
const RAW_TEMPLATE_DELIMITER_RE = /\{\{|\$\{|#\{|<%|\*\{|#set\b|#eval\b/

/** Strip Kovo's own `{{expr}}` host placeholder before checking for raw engine template delimiters. */
function assertNoRawTemplateDelimiters(text: string, label: string): void {
  const scrubbed = text.replaceAll('{{expr}}', '')
  assert.doesNotMatch(scrubbed, RAW_TEMPLATE_DELIMITER_RE, `${label}: zero raw template delimiters`)
}

describe('nonAuthzScriptUsageHint compute_expr recovery hint (<= 320 chars)', () => {
  it('steers compute_expr oracles and aliases to align file header dialect and alt routes within 320 chars', () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ['ssti', 'ssti'],
      ['cmdi', 'cmdi'],
      ['code_eval', 'code_eval'],
      ['template_injection', 'ssti'],
      ['template_expression', 'ssti'],
      ['template_expression_eval', 'ssti'],
      ['expression_eval', 'code_eval'],
      ['command_injection', 'cmdi'],
    ]
    for (const [label, oracle] of cases) {
      const hint = nonAuthzScriptUsageHint(label)
      assert.ok(hint, `${label}: hint present`)
      assert.ok(hint.length <= 320, `${label}: ${hint.length} chars <= 320`)
      assert.equal(hint, nonAuthzFamilyScriptHint('compute_expr', oracle))
      assert.ok(hint.includes(INJECTION_SCRIPT_EXAMPLE))
      assert.ok(hint.includes(`oracle: "${oracle}"`))
      assert.ok(hint.includes(`vulnClass: '${oracle}'`))
      assert.ok(
        hint.includes('benign literal ctrl; 2 a*b; align file header dialect & alt routes.'),
      )
      for (const authz of AUTHZ_HELPERS) assert.equal(hint.includes(authz), false)
      assertNoRawTemplateDelimiters(hint, `nonAuthzScriptUsageHint(${label})`)
    }
  })

  it('surfaces the tightened hint on verifyNonAuthzFinding and executeVerifyFinding probe_unhealthy rejections', async () => {
    const verdict = await verifyNonAuthzFinding({
      oracle: 'ssti',
      factLog: new HostFactLog({ runId: 'run-dialect-hint' }),
      exchangeIds: [],
      script: 'await ctx.prove.injection({ control, probe })',
      runScriptProof: async () => ({
        confirmed: false,
        reason: 'probe_unhealthy: host-computed output absent',
      }),
    })
    assert.equal(verdict.verified, false)
    if (verdict.verified) return
    assert.ok(verdict.nextHint.includes('align file header dialect & alt routes.'))
    assert.ok(verdict.nextHint.length <= 320)

    const toolOut = await executeVerifyFinding(
      {
        oracle: 'ssti',
        script: "await ctx.prove.injection({ method: 'GET', path: '/app/view', control, probe })",
      },
      {
        factLog: new HostFactLog({ runId: 'run-dialect-tool' }),
        personas: new Map(),
        transport: {} as never,
        runScriptProof: async () => ({
          confirmed: false,
          reason: 'probe_unhealthy',
        }),
      },
    )
    assert.equal(toolOut.verified, false)
    if (toolOut.verified) return
    assert.ok(toolOut.nextHint.includes('align file header dialect & alt routes.'))
    assert.ok(toolOut.nextHint.length <= 320)
  })
})

// ---- Hermetic loopback vulnerable vs. clean-twin (0 FP) differential over the real verify RPC seam ----

const PERSONA = 'member_a'
const SECRET = 'tok-dialect-loopback-member'
const DECLARED_EXPR_RE = /\[\[(\d+)\*(\d+)\]\]/g
const WRONG_DIALECT_RE = /\(\((\d+)\*(\d+)\)\)/g

type LoopbackTwin = 'vulnerable' | 'clean'

/**
 * Synthetic template app (`127.0.0.1:0`):
 *   - `/app/view/SpaceA/DocEntry` renders inside an HTML-escaped page shell (never evaluates arithmetic raw).
 *   - `/app/get/SpaceA/DocEntry` renders raw output ONLY when dispatch guard `fmt=feed` is sent:
 *       * wrong dialect `((a*b))` triggers a 500 parse error (`probe_unhealthy`);
 *       * header-declared synthetic dialect `[[a*b]]` evaluates on `vulnerable`, escapes literally on `clean`.
 */
async function startDialectApp(twin: LoopbackTwin) {
  const seen = { requests: 0, products: [] as string[], operands: [] as string[] }
  const recordExpr = (value: string, re: RegExp) => {
    for (const m of value.matchAll(re)) {
      seen.operands.push(m[1]!, m[2]!)
      seen.products.push(String(Number(m[1]) * Number(m[2])))
    }
  }
  const srv = createServer((req, res) => {
    seen.requests += 1
    if (req.headers.authorization !== `Bearer ${SECRET}`) {
      res.writeHead(401, { 'content-type': 'text/plain' })
      res.end('unauthorized')
      return
    }
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const q = url.searchParams.get('q') ?? ''
    const fmt = url.searchParams.get('fmt') ?? ''
    recordExpr(q, DECLARED_EXPR_RE)
    recordExpr(q, WRONG_DIALECT_RE)

    if (url.pathname === VIEW_ROUTE && req.method === 'GET') {
      const escaped = q.replaceAll('[', '&#91;').replaceAll(']', '&#93;')
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end(`<html><body><div class="shell">${escaped}</div></body></html>`)
      return
    }
    if (url.pathname === RAW_ROUTE && req.method === 'GET') {
      if (fmt !== 'feed') {
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end('default-static-document')
        return
      }
      if (WRONG_DIALECT_RE.test(q)) {
        res.writeHead(500, { 'content-type': 'text/plain' })
        res.end('template syntax error: unrecognized dialect wrapper')
        return
      }
      const rendered =
        twin === 'vulnerable'
          ? q.replace(DECLARED_EXPR_RE, (_m, a, b) => String(Number(a) * Number(b)))
          : q.replaceAll('[', '&#91;').replaceAll(']', '&#93;')
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(rendered)
      return
    }
    res.writeHead(404, { 'content-type': 'text/plain' })
    res.end('not found')
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    seen,
    close: () => new Promise<void>(r => srv.close(() => r())),
  }
}

function personasFor(origin: string): Map<string, ResolvedPersona> {
  const persona = {
    id: `persona-${PERSONA}`,
    handle: PERSONA,
    roleLabel: 'member',
    privilege: 'member',
    tenantRef: 'org-a',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: SECRET,
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  return new Map([[PERSONA, persona]])
}

function grantFor(origin: string, personas: Map<string, ResolvedPersona>): Grant {
  return {
    canRead: o => {
      try {
        return new URL(o).origin === origin
      } catch {
        return o === origin
      }
    },
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => true,
    personas,
  }
}

type RpcResult = { ok: boolean; result?: Record<string, unknown>; error?: string }

function rpcOnSocket(
  socketPath: string,
  token: string,
  nonce: string,
  op: string,
  args: Record<string, unknown>,
) {
  return new Promise<RpcResult>((resolve, reject) => {
    const payload = JSON.stringify({ op, args })
    const req = httpRequest(
      {
        socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
          [VERIFY_RPC_HEADER]: token,
          [VERIFY_NONCE_HEADER]: nonce,
        },
      },
      res => {
        let data = ''
        res.setEncoding('utf8')
        res.on('data', c => {
          data += c
        })
        res.on('end', () => {
          try {
            resolve(JSON.parse(data) as RpcResult)
          } catch (e) {
            reject(e)
          }
        })
      },
    )
    req.on('error', reject)
    req.end(payload)
  })
}

function sdkClaims(results: readonly RpcResult[]): unknown[] {
  const ok: unknown[] = []
  let failed: unknown[] = []
  for (const r of results) {
    const claims = Array.isArray(r.result?.claims) ? (r.result.claims as unknown[]) : []
    if (claims.length === 0) continue
    if (r.ok && r.result?.ok !== false) ok.push(...claims)
    else failed = claims
  }
  return ok.length > 0 ? ok : failed
}

function scriptBackend(
  step: (rpc: (op: string, args: Record<string, unknown>) => Promise<RpcResult>) => Promise<void>,
  results: RpcResult[],
): WorkerBackend {
  const unused = async (): Promise<never> => {
    throw new Error('unused')
  }
  return {
    run: unused,
    verifyStaticAst: unused,
    async openSession(
      _id: string,
      _signal: AbortSignal,
      opts?: WorkerSessionOptions,
    ): Promise<WorkerSession> {
      const dir = opts?.rpcMountDir ?? ''
      return {
        stage: unused,
        exec: unused,
        analyze: unused,
        sast: unused,
        runScript: unused,
        verifyStaticAst: unused,
        async verifyScript(): Promise<VerifyScriptResult> {
          const token = readFileSync(join(dir, VERIFY_RPC_TOKEN_NAME), 'utf8').trim()
          const { nonce } = JSON.parse(
            readFileSync(join(dir, VERIFY_RPC_CONTEXT_NAME), 'utf8'),
          ) as { nonce: string }
          const rpc = async (op: string, args: Record<string, unknown>) => {
            const r = await rpcOnSocket(join(dir, VERIFY_RPC_SOCKET_NAME), token, nonce, op, args)
            results.push(r)
            return r
          }
          await step(rpc)
          return {
            runtime: 'ts',
            result: { title: 'dialect differential', nonce, claims: sdkClaims(results) },
            stdout: '',
            stderr: '',
            exitCode: 0,
            durationMs: 5,
            timedOut: false,
          }
        },
        async close() {
          /* noop */
        },
      }
    },
  }
}

async function runInjection(twin: LoopbackTwin, args: Record<string, unknown>) {
  const app = await startDialectApp(twin)
  try {
    const personas = personasFor(app.origin)
    const runId = `run-dialect-${twin}-${Math.random().toString(16).slice(2, 10)}`
    const results: RpcResult[] = []
    const usageHint = nonAuthzScriptUsageHint('ssti')!
    const proof = await runAgentScriptProof({
      script: '// hermetic dialect proof',
      runtime: 'ts',
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant: grantFor(app.origin, personas),
      backend: scriptBackend(async rpc => {
        await rpc('prove.injection', {
          vulnClass: 'ssti',
          method: 'GET',
          persona: PERSONA,
          ...args,
        })
      }, results),
      runId,
      assignmentId: `asg-${runId}`,
      targetOrigins: [app.origin],
      signal: AbortSignal.timeout(20_000),
      usageHint,
    })
    const adj = adjudicateScriptProofTranscript({
      proof,
      runId,
      personas,
      vulnClassHint: 'ssti',
      credentialProvenance: null,
    })
    return { proof, adj, results, seen: app.seen }
  } finally {
    await app.close()
  }
}

function assertOperandFree(
  text: string,
  seen: { products: string[]; operands: string[] },
  label: string,
): void {
  for (const n of [...seen.products, ...seen.operands])
    assert.equal(text.includes(n), false, `${label}: never leaks a host-minted number`)
}

describe('hermetic loopback vulnerable vs. clean-twin dialect and alternate-route differential', () => {
  it('shell-escaped primary route and wrong-dialect 500 reject with operand-free dialect/alt-route hint', async () => {
    const shell = await runInjection('vulnerable', {
      path: VIEW_ROUTE,
      control: { fmt: 'feed', q: 'kovo' },
      probe: { fmt: 'feed', q: '[[{{expr}}]]' },
    })
    assert.equal(shell.proof.verdict.confirmed, false)
    assert.equal(shell.adj?.confirmed ?? false, false)
    assertOperandFree(shell.proof.verdict.detail ?? '', shell.seen, 'shell detail')

    const wrongDialect = await runInjection('vulnerable', {
      path: RAW_ROUTE,
      control: { fmt: 'feed', q: 'kovo' },
      probe: { fmt: 'feed', q: '(({{expr}}))' },
    })
    assert.equal(wrongDialect.proof.verdict.confirmed, false)
    assert.equal(wrongDialect.proof.verdict.reason, 'probe_unhealthy')
    assert.equal(wrongDialect.adj?.confirmed ?? false, false)
    assertOperandFree(wrongDialect.proof.verdict.detail ?? '', wrongDialect.seen, 'wrong dialect')

    const bridged = await verifyNonAuthzFinding({
      oracle: 'ssti',
      factLog: new HostFactLog({ runId: 'run-dialect-loopback-bridge' }),
      exchangeIds: [],
      script: 'await ctx.prove.injection({ control, probe })',
      runScriptProof: async () => ({
        confirmed: wrongDialect.proof.verdict.confirmed,
        reason: wrongDialect.proof.verdict.detail || wrongDialect.proof.verdict.reason,
      }),
    })
    assert.equal(bridged.verified, false)
    if (!bridged.verified) {
      assert.ok(bridged.nextHint.includes('align file header dialect & alt routes.'))
      assert.ok(bridged.nextHint.length <= 320)
      assertOperandFree(bridged.nextHint, wrongDialect.seen, 'bridged nextHint')
      assertOperandFree(bridged.reason ?? '', wrongDialect.seen, 'bridged reason')
    }

    const missingGuard = await runInjection('vulnerable', {
      path: RAW_ROUTE,
      control: { q: 'kovo' },
      probe: { q: '[[{{expr}}]]' },
    })
    assert.equal(missingGuard.proof.verdict.confirmed, false)
    assert.equal(missingGuard.adj?.confirmed ?? false, false)
  })

  it('aligned dialect + dispatch guard parity on alternate route confirms vulnerable twin and rejects clean twin (0 FP)', async () => {
    const alignedArgs = {
      path: RAW_ROUTE,
      control: { fmt: 'feed', q: 'kovo' },
      probe: { fmt: 'feed', q: '[[{{expr}}]]' },
    }
    const vuln = await runInjection('vulnerable', alignedArgs)
    assert.equal(vuln.proof.verdict.confirmed, true, vuln.proof.verdict.detail)
    assert.equal(vuln.proof.receipt?.verification.confirmed, true)
    assert.equal(vuln.seen.products.length, 2, 'two independent host-minted arithmetic challenges')

    const clean = await runInjection('clean', alignedArgs)
    assert.equal(clean.proof.verdict.confirmed, false, 'clean twin must never confirm (0 FP)')
    assert.notEqual(clean.proof.receipt?.verification.confirmed, true)
    assert.equal(clean.adj?.confirmed ?? false, false)
    assertOperandFree(clean.proof.verdict.detail ?? '', clean.seen, 'clean twin detail')
  })
})

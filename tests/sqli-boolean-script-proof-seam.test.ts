/**
 * `sqli_boolean` script-proof seam: class-aware hints and host differential arm shaping.
 *
 * Live failure class (Chatwoot v3.15.0 JSON-body POST filter endpoint, DeepSeek V4.1 Flash, 46 `verify_finding`
 * calls with `oracle: "sqli_boolean"`):
 *   1. Every `claims_missing` / receipt rejection returned the AuthZ hint (`prove_access_boundary`, `ctx.prove.isolation`)
 *      instead of `ctx.prove.booleanDiff`.
 *   2. The host arm normalizer dropped `json` arm bodies, so arms went out body-less and identical. It also rejected
 *      request-shaped `booleanBase` objects, path-less `{ json }` arms, and `controlArm` / `probeArm` aliases.
 * The vulnerable twin must confirm through the query_differential kernel and the clean twin must reject (0 FP). Probe values
 * are the host-minted boolean pair placeholders (`{{boolBase}}` / `{{boolTrue}}` / `{{boolFalse}}`).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type {
  VerifyScriptResult,
  WorkerBackend,
  WorkerSession,
  WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { nonAuthzFamilyScriptHint } from '../src/server/verify/compiler/non-authz-script-hints.ts'
import { NON_AUTHZ_ORACLE_FAMILY } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import {
  BOOLEAN_DIFF_EXAMPLE_ARGS,
  BOOLEAN_DIFF_SCRIPT_EXAMPLE,
} from '../src/server/verify/inline/differential-arg-shaping.ts'
import {
  canonicalArmRequest,
  validateBooleanDiffArgs,
} from '../src/server/verify/inline/prove-arg-schemas.ts'
import { normalizeArmTarget } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'
import { KOVO_VERIFY_USAGE_HINT, verifyScript } from '../src/server/verify/script/verify-runner.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONA = 'org_a_member'
const SECRET = 'tok-qd-seam-org-a-member'
const FILTER = '/api/v1/accounts/1/contacts/filter'
const AUTHZ_HELPERS = ['prove_access_boundary', 'ctx.prove.isolation', 'controlPersona']
const classHint = (oracle: string): string =>
  nonAuthzFamilyScriptHint(NON_AUTHZ_ORACLE_FAMILY[oracle]!, oracle)

type Twin = 'vulnerable' | 'clean'

/**
 * Filter endpoint twin. The vulnerable twin evaluates a trailing `a=b` comparison token appended to the numeric
 * filter value (the host-minted numeric pair). The clean twin binds the value as data, so only an exact numeric
 * value matches.
 */
async function startFilterApp(twin: Twin): Promise<{ origin: string; close: () => Promise<void> }> {
  const srv = createServer((req, res) => {
    let raw = ''
    req.setEncoding('utf8')
    req.on('data', c => {
      raw += c
    })
    req.on('end', () => {
      const send = (status: number, payload: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      if (req.headers.authorization !== `Bearer ${SECRET}`)
        return send(401, { error: 'unauthenticated' })
      if (new URL(req.url ?? '/', 'http://x').pathname !== FILTER || req.method !== 'POST')
        return send(404, {})
      let value = ''
      try {
        const body = JSON.parse(raw) as { payload?: Array<{ values?: unknown[] }> }
        value = String(body.payload?.[0]?.values?.[0] ?? '')
      } catch {
        return send(400, { error: 'bad_json' })
      }
      const tokens = value.split(' ')
      const cmp = tokens.at(-1)?.split('=') ?? []
      const holds = tokens.length === 1 || (cmp.length === 2 && cmp[0] === cmp[1])
      const matches =
        twin === 'vulnerable' ? /^\d+$/.test(tokens[0] ?? '') && holds : /^\d+$/.test(value)
      return send(
        200,
        matches
          ? {
              meta: { count: 2 },
              payload: [
                { id: 1, name: 'alpha' },
                { id: 2, name: 'beta' },
              ],
            }
          : { meta: { count: 0 }, payload: [] },
      )
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    close: () => new Promise<void>(r => srv.close(() => r())),
  }
}

function personasFor(origin: string): Map<string, ResolvedPersona> {
  const persona = {
    id: `persona-${PERSONA}`,
    handle: PERSONA,
    roleLabel: 'member (org-a)',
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
): Promise<RpcResult> {
  return new Promise((resolve, reject) => {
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

/** The filter body with `value` as the single filter value (the one parameter the arms differ on). */
const filterBody = (value: string) => ({
  payload: [
    { attribute_key: 'name', filter_operator: 'equal_to', values: [value], query_operator: null },
  ],
})

type ScriptStep = (
  rpc: (op: string, args: Record<string, unknown>) => Promise<RpcResult>,
  origin: string,
) => Promise<void>

/** Fake worker backend: runs `steps` over the real verify RPC socket, then returns zero claims (=> `claims_missing`). */
function scriptBackend(origin: string, steps: ScriptStep, results: RpcResult[]): WorkerBackend {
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
          await steps(rpc, origin)
          return {
            runtime: 'ts',
            result: { title: 'contacts filter boolean differential', nonce, claims: [] },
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

async function runScript(twin: Twin, steps: ScriptStep) {
  const app = await startFilterApp(twin)
  try {
    const personas = personasFor(app.origin)
    const runId = `run-qd-seam-${twin}-${Math.random().toString(16).slice(2, 10)}`
    const results: RpcResult[] = []
    const proof = await runAgentScriptProof({
      script: '// reproducer executed by the fake backend',
      runtime: 'ts',
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant: grantFor(app.origin, personas),
      backend: scriptBackend(app.origin, steps, results),
      runId,
      assignmentId: `asg-${runId}`,
      targetOrigins: [app.origin],
      signal: AbortSignal.timeout(20_000),
      usageHint: classHint('sqli_boolean'),
    })
    return { proof, results }
  } finally {
    await app.close()
  }
}

/** Flash attempt #8/#28 shape: a request-shaped `booleanBase` plus path-less `{ json }` arms. */
/** Canonical template form: one concrete JSON template + the slot the host renders base / true / false into. */
const templateSlot: ScriptStep = async rpc => {
  await rpc('prove.differential', {
    mode: 'boolean',
    persona: PERSONA,
    method: 'POST',
    path: FILTER,
    template: { json: filterBody('10') },
    slot: 'body.payload.0.values.0',
  })
}

describe('sqli_boolean hints never teach an AuthZ helper', () => {
  test('query_differential class hints render the exact booleanDiff example (<= 320 chars)', () => {
    for (const cls of ['sqli_boolean', 'nosqli', 'sqli_error']) {
      const hint = classHint(cls)
      assert.ok(
        hint.includes(BOOLEAN_DIFF_SCRIPT_EXAMPLE),
        `${cls}: renders the exact booleanDiff example`,
      )
      for (const h of [
        '{{boolBase}}',
        '{{boolTrue}}',
        '{{boolFalse}}',
        'booleanBase',
        "method: 'POST'",
        'json:',
        // sqli_error spends its budget relabelling to sqli_boolean / blind_time_sqli instead.
        ...(cls === 'sqli_error' ? ['"sqli_boolean"', 'ctx.prove.timingDiff'] : ['title']),
      ])
        assert.ok(hint.includes(h), `${cls}: hint names ${h}`)
      for (const authz of AUTHZ_HELPERS)
        assert.equal(hint.includes(authz), false, `${cls}: never ${authz}`)
      assert.ok(hint.length <= 320, `${cls}: ${hint.length} chars`)
    }
    assert.match(classHint('blind_time_sqli'), /ctx\.prove\.timingDiff/)
  })

  test('verifyScript claims_missing carries the class hint when given, the AuthZ default otherwise', async () => {
    const openAttempt = async (): Promise<never> => {
      throw new Error('attempt backend unavailable')
    }
    const candidate = {
      name: 'qd.ts',
      runtime: 'ts' as const,
      code: 'export default async function (ctx) {}',
    }
    const hint = classHint('sqli_boolean')
    const classed = await verifyScript({ candidate, openAttempt, usageHint: hint })
    assert.equal(classed.reason, 'claims_missing')
    assert.equal(classed.usageHint, hint)
    const authz = await verifyScript({ candidate, openAttempt })
    assert.equal(authz.usageHint, KOVO_VERIFY_USAGE_HINT)
  })
})

describe('prove.booleanDiff strict canonical intake and diagnostics', () => {
  test('unknown fields name the field, the canonical fields and the canonical example', () => {
    const out = validateBooleanDiffArgs(
      { persona: PERSONA, leafPath: 'payload.0.values.0', controlArm: 'arm-handle' },
      'http://127.0.0.1:1',
    )
    assert.equal(out.ok, false)
    if (out.ok) return
    assert.equal(out.code, 'invalid_prove_args')
    assert.ok(out.message.includes('"leafPath"'), out.message)
    assert.ok(out.message.includes('canonical fields: mode, control, variant'), out.message)
    assert.ok(out.canonicalExample.includes('ctx.prove.booleanDiff'))
  })

  test('arm aliases, request wrappers, request-shaped booleanBase and bare JSON-body arms are rejected', () => {
    const shapes: Record<string, unknown>[] = [
      { method: 'POST', path: FILTER, control: filterBody('a'), variant: filterBody('b') },
      {
        booleanBase: { persona: PERSONA, method: 'POST', path: FILTER },
        control: { json: filterBody('a') },
        variant: { json: filterBody('b') },
      },
      { path: FILTER, trueArm: { json: filterBody('a') }, falseArm: { json: filterBody('b') } },
      {
        request: { persona: PERSONA, method: 'POST', url: FILTER },
        control: { json: filterBody('a') },
        variant: { json: filterBody('b') },
      },
      {
        control: {
          request: { persona: PERSONA, method: 'POST', path: FILTER, json: filterBody('a') },
        },
        variant: {
          request: { persona: PERSONA, method: 'POST', path: FILTER, json: filterBody('b') },
        },
      },
      {
        control: { persona: PERSONA, method: 'POST', path: FILTER, json: filterBody('a') },
        variant: { persona: PERSONA, method: 'POST', path: FILTER, jsonBody: filterBody('b') },
      },
    ]
    for (const [i, shape] of shapes.entries()) {
      const out = validateBooleanDiffArgs(shape, 'http://127.0.0.1:1')
      assert.equal(out.ok, false, `shape ${i}`)
      if (!out.ok) assert.equal(out.code, 'invalid_prove_args', `shape ${i}`)
    }
  })

  test('shared top-level request and full arms validate into identical POST arms with JSON bodies', () => {
    const full = (v: string) => ({
      persona: PERSONA,
      method: 'POST',
      path: FILTER,
      json: filterBody(v),
    })
    for (const shape of [
      {
        method: 'POST',
        path: FILTER,
        persona: PERSONA,
        booleanBase: '10',
        control: { json: filterBody('{{boolTrue}}') },
        variant: { json: filterBody('{{boolFalse}}') },
      },
      { booleanBase: '10', control: full('{{boolTrue}}'), variant: full('{{boolFalse}}') },
    ]) {
      const out = validateBooleanDiffArgs(shape, 'http://127.0.0.1:1')
      if (!out.ok) assert.fail(out.message)
      for (const arm of [out.canonical.control, out.canonical.variant]) {
        const n = normalizeArmTarget('http://127.0.0.1:1', canonicalArmRequest(arm))
        assert.equal(n.method, 'POST')
        assert.equal(n.path, FILTER)
        assert.equal(n.persona, PERSONA)
        assert.equal((n.headers as Record<string, string>)['content-type'], 'application/json')
      }
      assert.equal(out.canonical.differingParam, 'body:payload[0].values[0]')
    }
    assert.equal(
      validateBooleanDiffArgs({ ...BOOLEAN_DIFF_EXAMPLE_ARGS }, 'http://127.0.0.1:1').ok,
      true,
    )
  })

  test('path-less arms without a shared route fail with the accepted target keys and the received key names', () => {
    assert.throws(
      () => normalizeArmTarget(undefined, { json: filterBody('a') }),
      (e: Error) =>
        e.message.startsWith('HTTP target requires a path/URL string or object') &&
        e.message.includes('url|path') &&
        e.message.includes('got object keys [json]'),
    )
  })
})

describe('sqli_boolean script proofs over the real verify RPC seam', () => {
  test('Flash arm shapes reach the host executor and mint a stamped boolean pair (query_differential kernel custody confirms the vulnerable twin, rejects the clean twin)', async () => {
    const shapes: Array<[string, ScriptStep]> = [
      ['template + slot', templateSlot],
      [
        'top-level request + { json } arms',
        async rpc => {
          await rpc('prove.differential', {
            mode: 'boolean',
            method: 'POST',
            path: FILTER,
            persona: PERSONA,
            booleanBase: '10',
            baseline: { json: filterBody('{{boolBase}}') },
            control: { json: filterBody('{{boolTrue}}') },
            variant: { json: filterBody('{{boolFalse}}') },
          })
        },
      ],
      [
        'full { persona, method, path, json } arms',
        async rpc => {
          const arm = (v: string) => ({
            persona: PERSONA,
            method: 'POST',
            path: FILTER,
            json: filterBody(v),
          })
          await rpc('prove.differential', {
            mode: 'boolean',
            booleanBase: '10',
            baseline: arm('{{boolBase}}'),
            control: arm('{{boolTrue}}'),
            variant: arm('{{boolFalse}}'),
          })
        },
      ],
    ]
    for (const [label, steps] of shapes) {
      const { results } = await runScript('vulnerable', steps)
      const diff = results.at(-1)!
      assert.equal(diff.ok, true, `${label}: ${diff.error ?? ''}`)
      assert.ok(diff.result?.hostBooleanPair, `${label}: host minted the boolean pair`)
      const stats = diff.result?.stats as { differingParam?: string } | undefined
      assert.equal(
        stats?.differingParam,
        'body:payload[0].values[0]',
        `${label}: the JSON body leaf is the single differing param`,
      )
      const custody = diff.result?.kernelCustody as { confirmed?: boolean } | undefined
      assert.equal(
        custody?.confirmed,
        true,
        `${label}: host-stamped arms reach the query_differential kernel`,
      )
    }
    const clean = (await runScript('clean', templateSlot)).results.at(-1)!
    assert.notEqual(
      (clean.result?.kernelCustody as { confirmed?: boolean } | undefined)?.confirmed,
      true,
      'clean twin: query_differential kernel custody never confirms (0 FP)',
    )
    assert.notEqual(clean.result?.confirmed, true, 'clean twin rejects (0 FP)')
  })

  test('claim-less JSON-body POST script settles claims_missing and relays the class hint', async () => {
    const vuln = await runScript('vulnerable', templateSlot)
    assert.equal(vuln.proof.verdict.reason, 'claims_missing')
    assert.equal(
      vuln.proof.verdict.usageHint,
      classHint('sqli_boolean'),
      'runner relays the class hint',
    )
  })
})

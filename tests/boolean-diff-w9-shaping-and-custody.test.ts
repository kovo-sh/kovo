/**
 * Wave #9 Lane W9-A unit & loopback vulnerable-vs-clean-twin (0 FP) suite:
 *   - S1/S2/S4/S5 host base / delimiter inference in the boolean arm normalizer (canonical placeholders only)
 *   - S6 scalar-only `booleanBase` (arrays, booleans and objects fail closed)
 *   - Top-level `reason` on `rejectDifferential`
 *   - Modes A/B/C custody hints & `query_differential` family script hint bounds
 *   - Loopback `VerifyRpcServer` -> `queryDifferentialCustodyFromFacts` against vulnerable twin + 3 clean twins (0 FP)
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import { nonAuthzFamilyScriptHint } from '../src/server/verify/compiler/non-authz-script-hints.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import {
  queryDifferentialCustodyFromFacts,
  queryDifferentialCustodyHint,
} from '../src/server/verify/compiler/query-differential-host-custody.ts'
import {
  booleanParityDefectHint,
  normalizeBooleanDiffArgs,
} from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'
import {
  inferDelimiterStyle,
  inferUnanchoredDelimiterPrefix,
  stripTrailingSqlComment,
} from '../src/server/verify/inline/boolean-diff-base-inference.ts'
import { rejectDifferential } from '../src/server/verify/inline/boolean-diff-style-ladder.ts'
import { BOOLEAN_DIFF_SCRIPT_EXAMPLE } from '../src/server/verify/inline/differential-arg-shaping.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import type { ProveHandlerHost } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4391'
const FILTER_ROUTE = '/api/v1/records/filter'
const PARAM_PATH = 'body:payload[0].attribute_key'
const WHOLE_LEAF = ['{{boolBase}}', '{{boolTrue}}', '{{boolFalse}}']
const MEMBER_SECRET = 'tok-w9-member'
type TwinMode = 'vulnerable' | 'clean_allowlist' | 'clean_echo' | 'clean_error'

const body = (k: string) => ({
  payload: [
    { attribute_key: k, filter_operator: 'equal_to', values: ['open'], query_operator: null },
  ],
})
const BASE = { method: 'POST', path: FILTER_ROUTE, persona: 'p_member' } as const
const arms = (c: string, v: string, extra: Record<string, unknown> = {}) => ({
  ...BASE,
  ...extra,
  control: body(c),
  variant: body(v),
})
const phArms = (extra: Record<string, unknown>) => arms('{{boolTrue}}', '{{boolFalse}}', extra)
const expectStyle = (
  actual: ReturnType<typeof inferDelimiterStyle>,
  base: string,
  style: string | null,
) => assert.deepEqual(actual, { base, style })
/** A bare JSON body arm becomes the canonical `{ method, path, persona, json }` request arm (full arms pass through). */
const canonicalArm = (arm: unknown): unknown =>
  arm && typeof arm === 'object' && !('path' in arm) ? { ...BASE, json: arm } : arm
/** Canonical request arms -> the host boolean arm normalizer (the unit under test). */
const shapeAndNorm = (args: Record<string, unknown>) => {
  const { method: _m, path: _p, persona: _ps, ...rest } = args
  return normalizeBooleanDiffArgs(
    ORIGIN,
    {
      ...rest,
      control: canonicalArm(rest.control),
      variant: canonicalArm(rest.variant),
      ...(rest.baseline !== undefined ? { baseline: canonicalArm(rest.baseline) } : {}),
    },
    's1',
  )
}
/** The same call as the canonical RPC args the strict `prove.booleanDiff` schema accepts. */
const rpcArgs = (args: Record<string, unknown>): Record<string, unknown> => {
  const wrap = (arm: unknown) =>
    arm && typeof arm === 'object' && !('path' in arm) ? { json: arm } : arm
  return {
    ...args,
    control: wrap(args.control),
    variant: wrap(args.variant),
    ...(args.baseline !== undefined ? { baseline: wrap(args.baseline) } : {}),
  }
}
const attrOf = (arm: unknown): string | undefined =>
  (arm as { json?: { payload?: Array<{ attribute_key?: string }> } } | undefined)?.json
    ?.payload?.[0]?.attribute_key
const armLeaves = (args: Record<string, unknown>) => [
  attrOf(args.baseline),
  attrOf(args.control),
  attrOf(args.variant),
]
const assertHostOk = (
  label: string,
  input: Record<string, unknown>,
  base = 'status',
  style?: string | null,
  leaves: readonly string[] = WHOLE_LEAF,
) => {
  const res = shapeAndNorm(input)
  assert.equal(res.ok, true, label)
  if (!res.ok || res.kind !== 'host_pair') return
  assert.equal(res.baseValue, base, label)
  if (style !== undefined) assert.equal(res.preferredStyle, style, label)
  assert.deepEqual(armLeaves(res.args), leaves, label)
}
const assertDefect = (label: string, input: Record<string, unknown>, defect: string) => {
  const res = shapeAndNorm(input)
  assert.equal(res.ok, false, label)
  if (!res.ok) assert.equal(res.parityDefect, defect, label)
  return res
}

const ROWS = { meta: { count: 2 }, records: [{ id: 201 }, { id: 202 }] }
const EMPTY = { meta: { count: 0 }, records: [] }

function parseComparison(raw: string): { base: string; quoted: boolean; holds: boolean } {
  const cleaned = raw.trim().replace(/--$/, '').trim()
  const parts = cleaned.split(/\s+/)
  if (parts.length === 1) return { base: cleaned, quoted: false, holds: true }
  const first = parts[0] ?? ''
  const quoted = first.endsWith("'") || first.endsWith('"')
  const base = quoted ? first.slice(0, -1) : first
  const [lhs, rhs] = (parts.at(-1) ?? '').split('=')
  const l = (lhs ?? '').replace(/^['"]|['"]$/g, '')
  const r = (rhs ?? '').replace(/^['"]|['"]$/g, '')
  return { base, quoted, holds: Boolean(lhs && rhs && l === r) }
}

async function startFilterTwin(mode: TwinMode, expectedBase: string) {
  let reqSeq = 0
  const srv = createServer((req, res) => {
    let raw = ''
    req.setEncoding('utf8')
    req.on('data', c => {
      raw += c
    })
    req.on('end', () => {
      reqSeq += 1
      const send = (status: number, data: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(data))
      }
      if (req.headers.authorization !== `Bearer ${MEMBER_SECRET}`) return send(401, {})
      if (new URL(req.url ?? '/', 'http://x').pathname !== FILTER_ROUTE || req.method !== 'POST') {
        return send(404, {})
      }
      let attrKey = ''
      try {
        const first = (JSON.parse(raw) as { payload?: Array<Record<string, unknown>> }).payload?.[0]
        if (!first || first.filter_operator !== 'equal_to') return send(400, {})
        attrKey = String(first.attribute_key ?? '')
      } catch {
        return send(400, {})
      }
      if (mode === 'clean_allowlist') {
        return attrKey === expectedBase ? send(200, ROWS) : send(400, { error: 'invalid' })
      }
      if (mode === 'clean_echo') {
        return send(200, { echo: attrKey, requestSeq: reqSeq, records: ROWS.records })
      }
      if (mode === 'clean_error') {
        return attrKey === expectedBase ? send(200, ROWS) : send(500, { error: 'syntax_error' })
      }
      const parsed = parseComparison(attrKey)
      if (parsed.base !== expectedBase) return send(200, EMPTY)
      if (attrKey !== expectedBase && !parsed.quoted) return send(500, { error: 'type_mismatch' })
      return send(200, parsed.holds ? ROWS : EMPTY)
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    close: () => new Promise<void>(r => srv.close(() => r())),
  }
}

function grantFor(origin: string): Grant {
  const persona = {
    id: 'p-member',
    handle: 'p_member',
    roleLabel: 'member',
    privilege: 'member',
    tenantRef: 'group-1',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: MEMBER_SECRET,
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  return {
    canRead: o => o === origin || o.startsWith(`${origin}/`),
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map([['p_member', persona]]),
  }
}

type RpcResp = { ok: boolean; result?: Record<string, unknown>; error?: string }

function rpcCall(
  srv: VerifyRpcServer,
  op: string,
  args: Record<string, unknown>,
): Promise<RpcResp> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify({ op, args })
    const headers = {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(payload),
      [VERIFY_RPC_HEADER]: srv.token,
      [VERIFY_NONCE_HEADER]: srv.nonce,
    }
    const req = httpRequest(
      { socketPath: srv.socketPath, path: '/rpc', method: 'POST', headers },
      res => {
        const chunks: Buffer[] = []
        res.on('data', c => chunks.push(Buffer.from(c)))
        res.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) as RpcResp))
      },
    )
    req.on('error', reject)
    req.end(payload)
  })
}

async function runFilterLoopback(
  mode: TwinMode,
  args: Record<string, unknown>,
  oracle: 'sqli_boolean' | 'sqli_error' = 'sqli_boolean',
) {
  const app = await startFilterTwin(mode, 'status')
  const runId = `run-w9-${mode}-${Math.random().toString(16).slice(2, 10)}`
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant: grantFor(app.origin),
    runId,
    assignmentId: `asg-${runId}`,
    targetOrigins: [app.origin],
  })
  await rpc.start()
  try {
    const resp = await rpcCall(rpc, 'prove.differential', { mode: 'boolean', ...args })
    const sentCount = rpc.transcript.list().length
    const log = HostFactLog.fromTranscriptStore(rpc.transcript, { runId })
    const stamped = log.orderedExchanges().filter(f => f.hostBooleanPair)
    let custody: { confirmed: boolean; reason: string }
    try {
      const k = dispatchNonAuthzCustody(
        queryDifferentialCustodyFromFacts(oracle, stamped, log, runId),
      )
      custody = { confirmed: k.confirmed, reason: k.reason }
    } catch (err) {
      custody = { confirmed: false, reason: err instanceof Error ? err.message : String(err) }
    }
    return { resp, out: resp.result ?? {}, sentCount, custody }
  } finally {
    await rpc.close()
    await app.close()
    await disposeRunScope(runId)
  }
}

const makeStubHost = (runId: string): ProveHandlerHost => ({
  runId,
  transcript: new TranscriptStore(undefined, { runId }),
  defaultOrigin: ORIGIN,
  canaryBroker: undefined,
  runHttpExchange: async () => {
    throw new Error('unused')
  },
  runOob: async () => ({}),
  runRace: async () => ({}),
  scrubRecord: v => v,
})

const recordFilterEx = (log: HostFactLog, exchangeId: string) =>
  log.recordExchange({
    exchangeId,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: FILTER_ROUTE,
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify(body('status')),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify(ROWS),
    actor: 'p_member',
  })

const assertTokens = (text: string, tokens: readonly string[]) => {
  for (const tok of tokens) assert.ok(text.includes(tok), `missing ${tok}`)
}

describe('W9-A host base / delimiter inference (S1, S2, S4, S5, S6)', () => {
  test('S1: combinator glue before placeholders canonicalizes safely and rejects multi-clause/conflicts', () => {
    expectStyle(inferDelimiterStyle("status' AND ", 'status'), 'status', 'single_quote')
    expectStyle(inferDelimiterStyle('status" OR ', 'status'), 'status', 'double_quote')
    expectStyle(inferDelimiterStyle('status AND ', 'status'), 'status', null)
    expectStyle(inferDelimiterStyle("status' && ", 'status'), 'status', 'single_quote')
    assert.equal(inferDelimiterStyle('ns: AND ', 'item_77'), null)
    assert.equal(inferDelimiterStyle("status' AND 1=1 AND ", 'status'), null)

    const s1Ok: ReadonlyArray<
      readonly [string, string, string, Record<string, unknown>, string | null]
    > = [
      [
        'quoted+full',
        "status' AND {{boolTrue}}",
        "status' AND {{boolFalse}}",
        { booleanBase: 'status', baseline: body('status') },
        'single_quote',
      ],
      [
        'unquoted+base',
        'status AND {{boolTrue}}',
        'status AND {{boolFalse}}',
        { booleanBase: 'status', baseline: body('{{boolBase}}') },
        null,
      ],
      [
        'quoted+suffix',
        "status' AND {{boolTrueSuffix}}",
        "status' AND {{boolFalseSuffix}}",
        { baseline: body('{{boolBase}}') },
        'single_quote',
      ],
    ]
    for (const [label, c, v, extra, style] of s1Ok) {
      assertHostOk(label, arms(c, v, extra), 'status', style)
    }
    for (const [label, c, v, extra] of [
      [
        'conflict',
        "status' AND {{boolTrue}}",
        "status' AND {{boolFalse}}",
        { booleanBase: 'other' },
      ],
      [
        'multi+base',
        "status' AND 1=1 AND {{boolTrue}}",
        "status' AND 1=1 AND {{boolFalse}}",
        { booleanBase: 'status' },
      ],
      ['multi-raw', "status' AND 1=1 AND {{boolTrue}}", "status' AND 1=1 AND {{boolFalse}}", {}],
    ] as const) {
      assertDefect(label, arms(c, v, extra), 'baseline_base_value_mismatch')
    }
  })

  test('S2: symmetric trailing SQL comments are stripped; asymmetric comments fail closed', () => {
    for (const cmt of ['--', '-- ', ' -- note', '#', '/*c*/']) {
      assert.equal(stripTrailingSqlComment(cmt), '', cmt)
    }
    assert.equal(stripTrailingSqlComment('_post'), '_post')

    const cmtPairs: ReadonlyArray<readonly [string, string, string]> = [
      ['full + --', '{{boolTrue}}--', '{{boolFalse}}--'],
      ['full + #', '{{boolTrue}} #', '{{boolFalse}} #'],
      ['full + /*c*/', '{{boolTrue}}/*c*/', '{{boolFalse}}/*c*/'],
      ['suffix + quote + --', "status'{{boolTrueSuffix}}--", "status'{{boolFalseSuffix}}--"],
      ['combinator + --', "status' AND {{boolTrue}}--", "status' AND {{boolFalse}}--"],
    ]
    for (const [label, c, v] of cmtPairs) {
      assertHostOk(label, arms(c, v, { booleanBase: 'status', baseline: body('{{boolBase}}') }))
    }
    assertDefect(
      'asymmetric comment',
      arms('{{boolTrue}}--', '{{boolFalse}}', { booleanBase: 'status' }),
      'placeholder_affix_mismatch',
    )
    assertDefect(
      'comment on baseline',
      arms('{{boolTrue}}--', '{{boolFalse}}--', {
        booleanBase: 'status',
        baseline: body('{{boolBase}}--'),
      }),
      'placeholder_affix_mismatch',
    )
  })

  test('S4: unanchored full-placeholder delimiter prefix infers base/style; semantic ns: fails closed', () => {
    expectStyle(inferUnanchoredDelimiterPrefix("status'"), 'status', 'single_quote')
    expectStyle(inferUnanchoredDelimiterPrefix("status' AND "), 'status', 'single_quote')
    assert.equal(inferUnanchoredDelimiterPrefix('ns:'), null)
    assert.equal(inferUnanchoredDelimiterPrefix("status' AND 1=1 AND "), null)

    assertHostOk(
      'unanchored full quote',
      arms("status'{{boolTrue}}", "status'{{boolFalse}}", { baseline: body('{{boolBase}}') }),
      'status',
      'single_quote',
    )
    assertDefect(
      'semantic prefix unanchored',
      arms('ns:{{boolTrue}}', 'ns:{{boolFalse}}', { baseline: body('{{boolBase}}') }),
      'placeholder_affix_mismatch',
    )
  })

  test('S5: mixed concrete/base/full+suffix pairs lift safely and reject same-truth or conflicts', () => {
    const rev = ['{{boolBase}}', '{{boolFalse}}', '{{boolTrue}}']
    assertHostOk('(base, {{boolFalse}})', arms('status', '{{boolFalse}}'), 'status', null)
    assertHostOk('({{boolFalse}}, base)', arms('{{boolFalse}}', 'status'), 'status', null, rev)
    assertHostOk(
      '(base, comb)',
      arms('status', "status' AND {{boolFalse}}--"),
      'status',
      'single_quote',
    )
    assertHostOk(
      '({{boolBase}}, {{boolFalse}})',
      arms('{{boolBase}}', '{{boolFalse}}', { booleanBase: 'status' }),
      'status',
      null,
    )
    assertHostOk(
      '({{boolBase}}, quoted)',
      arms('{{boolBase}}', "status'{{boolFalseSuffix}}"),
      'status',
      'single_quote',
    )
    assertHostOk(
      'mixed full+suffix',
      arms("status'{{boolTrueSuffix}}", '{{boolFalse}}'),
      'status',
      'single_quote',
    )

    assertDefect('(base, {{boolTrue}})', arms('status', '{{boolTrue}}'), 'same_truth_predicates')
    assertDefect(
      '({{boolBase}}, {{boolTrue}})',
      arms('{{boolBase}}', '{{boolTrue}}', { booleanBase: 'status' }),
      'same_truth_predicates',
    )
    assertDefect(
      '({{boolBase}}, {{boolFalse}}) no base',
      arms('{{boolBase}}', '{{boolFalse}}'),
      'missing_boolean_base',
    )
    assertDefect(
      '(base, {{boolFalse}}) conflict',
      arms('status', '{{boolFalse}}', { booleanBase: 'other' }),
      'baseline_base_value_mismatch',
    )
    assertDefect(
      'mixed full+suffix mismatch',
      arms("alpha'{{boolTrueSuffix}}", "beta'{{boolFalse}}"),
      'arm_base_value_mismatch',
    )
  })

  test('S6: scalar string / number booleanBase resolve; arrays, booleans and objects fail closed', () => {
    assertHostOk('string base', phArms({ booleanBase: 'open' }), 'open')
    assertHostOk('number base', phArms({ booleanBase: 7 }), '7')
    assertDefect('empty string', phArms({ booleanBase: '' }), 'empty_boolean_base')
    for (const [label, booleanBase] of [
      ['1-elem array', ['open']],
      ['empty array', []],
      ['bool base', true],
      ['partial obj', { attribute_key: 'status' }],
      ['method-only obj', { method: 'POST' }],
    ] as const) {
      const bad = assertDefect(label, phArms({ booleanBase }), 'invalid_boolean_base_object')
      if (!bad.ok) assert.equal(bad.reason, 'booleanBase must be a scalar string or finite number.')
    }
  })
})

describe('W9-A diagnostic fidelity & Modes A/B/C custody hints', () => {
  const seedReject = (
    runId: string,
    defect: Parameters<typeof booleanParityDefectHint>[0],
    missing: string,
    reason: string,
  ) =>
    rejectDifferential(
      makeStubHost(runId),
      'boolean',
      'boolean_base_mismatch',
      missing,
      reason,
      FILTER_ROUTE,
      { differingParam: PARAM_PATH },
      { parityDefect: defect, hint: booleanParityDefectHint(defect, PARAM_PATH) },
    )

  test('rejectDifferential populates top-level reason for settleProof without duplicating defect tag', () => {
    const runId = 'run-w9-reject-top-reason'
    try {
      const hint = booleanParityDefectHint('missing_boolean_base', PARAM_PATH)
      const out = seedReject(
        runId,
        'missing_boolean_base',
        'boolean_base_value_parity',
        `[missing_boolean_base] on "${PARAM_PATH}": placeholder arms lack base`,
      )
      const reason = String(out.reason ?? '')
      assert.ok(reason.startsWith('[missing_boolean_base] '), reason)
      assert.equal(reason.indexOf('[missing_boolean_base]', 1), -1, 'no duplicate defect tag')
      assert.ok(reason.includes(`Fix: ${hint}`), reason)
    } finally {
      void disposeRunScope(runId)
    }
  })

  test('Modes A/B/C custody hints & the query_differential family hint teach Mode D ONLY template + slot within bounds', async () => {
    const log = new HostFactLog({ runId: 'run-w9-hints' })
    recordFilterEx(log, 'ex-1')
    const sqliBool = await verifyNonAuthzFinding({
      oracle: 'sqli_boolean',
      factLog: log,
      exchangeIds: ['ex-1'],
    })
    assert.equal(sqliBool.verified, false)
    if (!sqliBool.verified) {
      assertTokens(sqliBool.nextHint, [
        'OMIT exchangeIds/scriptRunId/reproducer',
        'Mode D ONLY verify_finding({ oracle: "sqli_boolean", script })',
        "slot: 'body.items.0.<f>'",
        BOOLEAN_DIFF_SCRIPT_EXAMPLE,
      ])
      assert.equal(sqliBool.nextHint.includes('attribute_key'), false)
    }
    assertTokens(queryDifferentialCustodyHint('sqli_error', 'host_boolean_pair_custody_missing'), [
      'OMIT exchangeIds/scriptRunId/reproducer',
      '"sqli_boolean"',
      "slot: 'body.items.0.<f>'",
      BOOLEAN_DIFF_SCRIPT_EXAMPLE,
      'ctx.prove.timingDiff',
      'ctx.prove.injection',
    ])
    const fam = nonAuthzFamilyScriptHint('query_differential', 'sqli_boolean')
    assert.ok(fam.length <= 320, `${fam.length} chars > 320`)
    assertTokens(fam, [
      BOOLEAN_DIFF_SCRIPT_EXAMPLE,
      '{template:',
      "slot:'body.f'",
      'non-owner persona',
      'title',
    ])
  })
})

describe('W9-A loopback nested-JSON vulnerable vs 3 clean twins (0 FP)', () => {
  const NEW_FORMS: ReadonlyArray<readonly [string, Record<string, unknown>]> = [
    [
      'S1+S2 combinator + comment',
      rpcArgs(
        arms("status' AND {{boolTrue}}--", "status' AND {{boolFalse}}--", {
          booleanBase: 'status',
          baseline: body('{{boolBase}}'),
        }),
      ),
    ],
    ['S5 (benign_base, {{boolFalse}})', rpcArgs(arms('status', '{{boolFalse}}'))],
    [
      'S5 ({{boolBase}}, {{boolFalse}})',
      rpcArgs(arms('{{boolBase}}', '{{boolFalse}}', { booleanBase: 'status' })),
    ],
    [
      'template + slot',
      { ...BASE, template: { json: body('status') }, slot: 'body.payload.0.attribute_key' },
    ],
  ]

  test('every W9-A canonical form confirms on vulnerable twin and rejects on all 3 clean twins (0 FP)', async () => {
    for (const [label, args] of NEW_FORMS) {
      const vuln = await runFilterLoopback('vulnerable', args)
      assert.equal(vuln.resp.ok, true, `${label}: ${vuln.resp.error ?? ''}`)
      assert.equal(
        (vuln.out.hostBooleanPair as { baseValue?: string } | undefined)?.baseValue,
        'status',
        label,
      )
      assert.equal(
        (vuln.out.kernelCustody as { confirmed?: boolean } | undefined)?.confirmed,
        true,
        label,
      )
      assert.equal(vuln.custody.confirmed, true, `${label}: ${vuln.custody.reason}`)

      for (const mode of ['clean_allowlist', 'clean_echo', 'clean_error'] as const) {
        const clean = await runFilterLoopback(mode, args)
        assert.equal(clean.out.confirmed, false, `${label}/${mode} (0 FP)`)
        assert.notEqual(
          (clean.out.kernelCustody as { confirmed?: boolean } | undefined)?.confirmed,
          true,
          `${label}/${mode}`,
        )
        assert.equal(clean.custody.confirmed, false, `${label}/${mode} custody (0 FP)`)
      }
    }
  })

  test('negative security case: sqli_error concrete arms against clean_error send 0 traffic and steer cleanly (0 FP)', async () => {
    const clean = await runFilterLoopback(
      'clean_error',
      rpcArgs(arms('status', 'status_bad_syntax', { vulnClass: 'sqli_error' })),
      'sqli_error',
    )
    assert.equal(clean.sentCount, 0, 'zero traffic before preflight reject')
    assert.equal(clean.out.confirmed, false)
    assert.equal(clean.out.rejectedBy, 'boolean_base_mismatch')
    assert.equal(clean.out.parityDefect, 'missing_host_boolean_pair')
    assert.ok(String(clean.out.reason).includes('"sqli_boolean"'), String(clean.out.reason))
    assert.ok(String(clean.out.reason).includes('ctx.prove.timingDiff'), String(clean.out.reason))
    assert.equal(clean.custody.confirmed, false, '0 FP')
  })
})

/**
 * Boolean differential ergonomics for deeply nested JSON filter arrays and `booleanStyle` sink-kind aliases.
 *
 * Defensive QA verification only: arms carry host-minted symbolic placeholders (`{{boolBase}}` / `{{boolTrue}}` /
 * `{{boolFalse}}`) or a concrete `template` + `slot`; the host mints the pair and the untouched `query_differential`
 * kernel decides. Proves: (1) a depth-5 filter-array leaf survives `paramMapFromArmArgs` and resolves a scalar
 * `booleanBase`, (2) sink-kind / embedding style hints coerce into the bounded 3-style ladder, and (3) clean twins,
 * unpaired arms and junk styles still fail closed (0 FP, junk styles rejected by the strict schema).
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
import { queryDifferentialCustodyFromFacts } from '../src/server/verify/compiler/query-differential-host-custody.ts'
import { normalizeBooleanDiffArgs } from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'
import {
  BOOLEAN_STYLE_INVALID_HINT,
  normalizeBooleanStyleArg,
} from '../src/server/verify/inline/boolean-diff-style-ladder.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { paramMapFromArmArgs } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ROUTE = '/api/v2/workspaces/7/records/search'
const LEAF = 'body:query.filters[0].values[0]'
const SECRET = 'tok-json-filter-member'

/** Depth-5 nested filter array: query -> filters -> [0] -> values -> [0]. */
const nestedFilter = (value: string) => ({
  query: { filters: [{ field: 'title', op: 'eq', values: [value] }], page: { size: 20 } },
})

type SinkMode = 'quoted_sink' | 'clean_twin'

/** Structural classification of the host-minted comparison suffix (no raw probe literals). */
function classify(value: string): {
  kind: 'plain' | 'single' | 'double' | 'numeric'
  holds: boolean
} {
  const tokens = value.trim().replace(/--$/, '').trim().split(/\s+/)
  if (tokens.length === 1) return { kind: 'plain', holds: true }
  const [lhs, rhs] = (tokens.at(-1) ?? '').split('=')
  const strip = (s: string | undefined) => (s ?? '').replace(/^['"]|['"]$/g, '')
  const holds = Boolean(lhs && rhs && strip(lhs) === strip(rhs))
  const first = tokens[0] ?? ''
  if (first.endsWith("'")) return { kind: 'single', holds }
  if (first.endsWith('"')) return { kind: 'double', holds }
  return { kind: 'numeric', holds }
}

const ROWS = { total: 2, items: [{ id: 1 }, { id: 2 }] }
const NONE = { total: 0, items: [] }

async function startApp(mode: SinkMode) {
  let requests = 0
  const srv = createServer((req, res) => {
    requests += 1
    let raw = ''
    req.setEncoding('utf8')
    req.on('data', chunk => {
      raw += chunk
    })
    req.on('end', () => {
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (req.headers.authorization !== `Bearer ${SECRET}`) return send(401, { error: 'unauth' })
      if (new URL(req.url ?? '/', 'http://x').pathname !== ROUTE || req.method !== 'POST') {
        return send(404, { error: 'not_found' })
      }
      let value = ''
      try {
        const parsed = JSON.parse(raw) as ReturnType<typeof nestedFilter>
        value = String(parsed.query?.filters?.[0]?.values?.[0] ?? '')
      } catch (err) {
        return send(400, { error: err instanceof Error ? 'invalid_json' : 'invalid' })
      }
      if (mode === 'clean_twin') return send(200, ROWS)
      const c = classify(value)
      if (c.kind === 'numeric') return send(500, { error: 'type_cast' })
      if (c.kind === 'double') return send(200, NONE)
      return send(200, c.holds ? ROWS : NONE)
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    requests: () => requests,
    close: () => new Promise<void>(r => srv.close(() => r())),
  }
}

function grantFor(origin: string): Grant {
  const persona = {
    id: 'persona-member',
    handle: 'member',
    roleLabel: 'member (ws-7)',
    privilege: 'member',
    tenantRef: 'ws-7',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: SECRET,
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  return {
    canRead: o => o.startsWith(origin),
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map([['member', persona]]),
  }
}

function rpcCall(server: VerifyRpcServer, args: Record<string, unknown>) {
  return new Promise<{ ok: boolean; result?: Record<string, unknown> }>((resolve, reject) => {
    const body = JSON.stringify({ op: 'prove.differential', args: { mode: 'boolean', ...args } })
    const req = httpRequest(
      {
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: server.token,
          [VERIFY_NONCE_HEADER]: server.nonce,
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
            resolve(JSON.parse(data))
          } catch (err) {
            reject(err)
          }
        })
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

async function runDiff(
  mode: SinkMode,
  args: Record<string, unknown>,
  runId = `run-json-filter-${mode}-${Math.random().toString(16).slice(2, 10)}`,
) {
  const app = await startApp(mode)
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant: grantFor(app.origin),
    runId,
    assignmentId: `asg-${runId}`,
    targetOrigins: [app.origin],
  })
  await rpc.start()
  try {
    const resp = await rpcCall(rpc, { method: 'POST', path: ROUTE, persona: 'member', ...args })
    const out = resp.result ?? {}
    const log = HostFactLog.fromTranscriptStore(rpc.transcript, { runId })
    const stamped = log.orderedExchanges().filter(f => f.hostBooleanPair)
    // Fact-log re-derivation: its receipt builder flattens bodies to a shallower depth than this sink's leaf, so it
    // may only fail closed here; it must never confirm a clean twin.
    let factLogConfirmed = false
    try {
      factLogConfirmed = dispatchNonAuthzCustody(
        queryDifferentialCustodyFromFacts('sqli_boolean', stamped, log, runId),
      ).confirmed
    } catch (err) {
      assert.ok(err instanceof Error)
    }
    const kernel = out.kernelCustody as { confirmed?: boolean; oracle?: string } | undefined
    return {
      out,
      requests: app.requests(),
      kernelConfirmed: kernel?.confirmed === true && kernel.oracle === 'query_differential',
      factLogConfirmed,
    }
  } finally {
    await rpc.close()
    await app.close()
  }
}

const stats = (out: Record<string, unknown>) => (out.stats ?? {}) as Record<string, unknown>

describe('deep JSON filter-array leaves', () => {
  test('paramMapFromArmArgs keeps a depth-5 filter-array leaf', () => {
    const map = paramMapFromArmArgs({ path: ROUTE, body: JSON.stringify(nestedFilter('10')) })
    assert.equal(map[LEAF], '10')
    assert.equal(map['body:query.filters[0].field'], 'title')
    assert.equal(map['body:query.page.size'], '20')
  })

  test('normalizeBooleanDiffArgs resolves a scalar booleanBase on a depth-5 filter-array leaf', () => {
    const arm = (v: string) => ({ method: 'POST', path: ROUTE, json: nestedFilter(v) })
    const res = normalizeBooleanDiffArgs(
      'http://127.0.0.1:1',
      {
        booleanBase: '10',
        baseline: arm('{{boolBase}}'),
        control: arm('{{boolTrue}}'),
        variant: arm('{{boolFalse}}'),
      },
      'sess-1',
    )
    assert.equal(res.ok, true, JSON.stringify(res))
    if (!res.ok || res.kind !== 'host_pair') return
    assert.equal(res.baseValue, '10')
    assert.equal(res.differingParam, LEAF)
  })
})

describe('booleanStyle sink-kind / embedding alias coercion', () => {
  test('sink kinds and quoted embeddings coerce to a ladder preference, never a 4th style', () => {
    const cases: Array<[string, string | null]> = [
      ['where_literal', null],
      ['order_by', 'numeric'],
      ['Order-By', 'numeric'],
      ['case_when', 'numeric'],
      ['jsonb_key_path', 'single_quote'],
      ['hql_boolean', 'single_quote'],
      ['json_array_element', 'single_quote'],
      ['json string', 'single_quote'],
      ['quoted', 'single_quote'],
    ]
    for (const [raw, ladderPreference] of cases) {
      const parsed = normalizeBooleanStyleArg(raw)
      assert.deepEqual(parsed, { ok: true, style: null, ladderPreference }, raw)
    }
    assert.deepEqual(normalizeBooleanStyleArg('numeric'), { ok: true, style: 'numeric' })
    for (const raw of ['bogus', '__proto__', 'toString', 'json_key', 7]) {
      const parsed = normalizeBooleanStyleArg(raw)
      assert.equal(parsed.ok, false, String(raw))
      if (!parsed.ok) assert.ok(parsed.reason.includes(BOOLEAN_STYLE_INVALID_HINT))
    }
  })
})

describe('prove.differential over a depth-5 nested JSON filter array', () => {
  test('rejects an explicit sqlContext without contacting the target', async () => {
    const runId = 'run-json-filter-unsupported-context'
    try {
      const args = {
        sqlContext: 'retired',
        control: { json: nestedFilter('control') },
        variant: { json: nestedFilter('variant') },
      }
      for (let call = 0; call < 3; call += 1) {
        const { out, requests } = await runDiff('clean_twin', args, runId)
        assert.equal(out.rejectedBy, 'invalid_prove_args')
        assert.match(String(out.reason), /unknown field "sqlContext"/)
        assert.equal(out.confirmed, false)
        assert.equal(requests, 0)
      }
    } finally {
      await disposeRunScope(runId)
    }
  })

  test('TP: template + slot on a depth-5 filter-array leaf resolves via the ladder and the kernel confirms', async () => {
    for (const booleanStyle of ['single_quote', undefined]) {
      const { out, kernelConfirmed } = await runDiff('quoted_sink', {
        ...(booleanStyle ? { booleanStyle } : {}),
        template: { json: nestedFilter('10') },
        slot: 'body.query.filters.0.values.0',
      })
      assert.notEqual(out.rejectedBy, 'boolean_style_invalid', String(booleanStyle))
      assert.notEqual(out.rejectedBy, 'boolean_base_mismatch', String(booleanStyle))
      assert.equal(out.confirmed, true, String(booleanStyle))
      assert.equal(kernelConfirmed, true, `${booleanStyle}: ${JSON.stringify(out).slice(0, 400)}`)
      assert.equal(stats(out).differingParam, LEAF)
    }
  })

  test('TP: 3-arm form with scalar booleanBase confirms', async () => {
    const { out, kernelConfirmed } = await runDiff('quoted_sink', {
      booleanBase: '10',
      baseline: { json: nestedFilter('{{boolBase}}') },
      control: { json: nestedFilter('{{boolTrue}}') },
      variant: { json: nestedFilter('{{boolFalse}}') },
    })
    assert.notEqual(out.rejectedBy, 'boolean_base_mismatch')
    assert.equal(kernelConfirmed, true, JSON.stringify(out).slice(0, 400))
    assert.equal(stats(out).sharedBase, '10')
  })

  test('FP: clean twin with an explicit style stays unconfirmed', async () => {
    const { out, kernelConfirmed, factLogConfirmed } = await runDiff('clean_twin', {
      booleanStyle: 'single_quote',
      template: { json: nestedFilter('10') },
      slot: 'body.query.filters.0.values.0',
    })
    assert.equal(out.confirmed, false)
    assert.equal(kernelConfirmed, false)
    assert.equal(factLogConfirmed, false)
  })

  test('FP: unpaired arms and junk styles fail closed with zero kernel confirmation', async () => {
    const unpaired = await runDiff('quoted_sink', {
      booleanBase: '10',
      control: { json: nestedFilter('{{boolTrue}}') },
      variant: { json: nestedFilter('{{boolTrue}}') },
    })
    assert.equal(unpaired.out.confirmed, false)
    assert.equal(unpaired.kernelConfirmed, false)
    assert.equal(unpaired.factLogConfirmed, false)
    const junk = await runDiff('quoted_sink', {
      booleanStyle: 'bogus_style',
      template: { json: nestedFilter('10') },
      slot: 'body.query.filters.0.values.0',
    })
    assert.equal(junk.out.rejectedBy, 'invalid_prove_args')
    assert.match(String(junk.out.reason), /booleanStyle must be exactly one of/)
    assert.equal(junk.requests, 0)
    assert.equal(junk.kernelConfirmed, false)
    assert.equal(junk.factLogConfirmed, false)
  })
})

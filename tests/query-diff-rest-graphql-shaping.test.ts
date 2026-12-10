/**
 * `ctx.prove.booleanDiff` canonical arms for REST query-string and GraphQL document requests.
 *
 * Failure class: an object `query` on a GET arm must stay URL query params (never a body on GET), and a GraphQL
 * document `{ query: '<document>', variables, operationName }` rides the arm's `json` carrier intact. Guards
 * (host-minted symbolic `{{boolBase}}` / `{{boolTrue}}` / `{{boolFalse}}` placeholders only):
 *   - REST GET `query` arms stay URL query params; shared top-level `query` / `params` are rejected by the strict schema;
 *   - GraphQL `json` document arms keep variables and operationName; a concrete JSON `template` + `slot` expands;
 *   - a POST JSON body whose `query` field is an object stays a JSON body;
 *   - loopback vulnerable twin confirms through host custody; the clean twin stays 0 FP.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { queryDifferentialCustodyFromFacts } from '../src/server/verify/compiler/query-differential-host-custody.ts'
import { normalizeBooleanDiffArgs } from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import {
  canonicalArmRequest,
  validateBooleanDiffArgs,
} from '../src/server/verify/inline/prove-arg-schemas.ts'
import { normalizeArmTarget } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4312'
const LIST_ROUTE = '/api/items/'
const GQL_ROUTE = '/graphql'
const GQL_DOC = 'query Items($filter: ItemFilter) { items(filter: $filter) { id } }'
const SECRET = 'tok-qdiff-member'

/** Strict schema -> the canonical `{ baseline?, control, variant, booleanBase? }` request arms the executor receives. */
const canonical = (args: Record<string, unknown>): Record<string, unknown> => {
  const res = validateBooleanDiffArgs(args, ORIGIN)
  if (!res.ok) assert.fail(res.message)
  const c = res.canonical
  return {
    ...(c.booleanBase !== null ? { booleanBase: c.booleanBase } : {}),
    ...(c.baseline ? { baseline: canonicalArmRequest(c.baseline) } : {}),
    control: canonicalArmRequest(c.control),
    variant: canonicalArmRequest(c.variant),
  }
}
const arm = (args: Record<string, unknown>, slot: string) =>
  normalizeArmTarget(ORIGIN, args[slot]) as { method: string; path: string; body?: unknown }
const queryOf = (path: string) => Object.fromEntries(new URL(path, ORIGIN).searchParams)
const jsonOf = (body: unknown) => (typeof body === 'string' ? JSON.parse(body) : body)

const restArgs = (extra: Record<string, unknown> = {}) => ({
  method: 'GET',
  path: LIST_ROUTE,
  persona: 'member',
  booleanBase: 'name',
  baseline: { query: { page: '2', ordering: '{{boolBase}}' } },
  control: { query: { page: '2', ordering: '{{boolTrue}}' } },
  variant: { query: { page: '2', ordering: '{{boolFalse}}' } },
  ...extra,
})

const gqlArm = (token: string) => ({
  query: GQL_DOC,
  operationName: 'Items',
  variables: { filter: { f: token } },
})
const gqlArgs = () => ({
  method: 'POST',
  path: GQL_ROUTE,
  persona: 'member',
  booleanBase: 'name',
  baseline: { json: gqlArm('{{boolBase}}') },
  control: { json: gqlArm('{{boolTrue}}') },
  variant: { json: gqlArm('{{boolFalse}}') },
})

describe('REST GET query arms', () => {
  test('object query arms stay URL query params (never a JSON body on GET)', () => {
    const args = canonical(restArgs())
    for (const slot of ['baseline', 'control', 'variant']) {
      const n = arm(args, slot)
      assert.equal(n.method, 'GET', slot)
      assert.equal(n.body, undefined, `${slot} carries no body`)
      assert.equal(new URL(n.path, ORIGIN).pathname, LIST_ROUTE, slot)
      assert.equal(queryOf(n.path).page, '2', slot)
    }
    assert.equal(queryOf(arm(args, 'control').path).ordering, '{{boolTrue}}')
    assert.equal(queryOf(arm(args, 'variant').path).ordering, '{{boolFalse}}')
  })

  test('shared top-level query / params and params-alias arms fail with invalid_prove_args', () => {
    for (const extra of [
      { query: { page: '2' } },
      { params: { page: '2' } },
      { control: { params: { ordering: '{{boolTrue}}' } } },
    ]) {
      const res = validateBooleanDiffArgs(restArgs(extra), ORIGIN)
      assert.equal(res.ok, false, JSON.stringify(extra))
      if (!res.ok) assert.equal(res.code, 'invalid_prove_args')
    }
  })

  test('host pair normalization accepts the canonical GET arms', () => {
    const res = normalizeBooleanDiffArgs(ORIGIN, canonical(restArgs()), 's1')
    assert.equal(res.ok, true, res.ok ? '' : res.reason)
  })

  test('POST JSON body whose query field is an object stays a JSON body', () => {
    const body = (v: string) => ({ query: { match: { name: v } } })
    const args = canonical({
      method: 'POST',
      path: '/api/search',
      booleanBase: 'name',
      baseline: { json: body('{{boolBase}}') },
      control: { json: body('{{boolTrue}}') },
      variant: { json: body('{{boolFalse}}') },
    })
    const n = arm(args, 'control')
    assert.deepEqual(jsonOf(n.body), body('{{boolTrue}}'))
    assert.deepEqual(queryOf(n.path), {})
  })
})

describe('GraphQL document arms', () => {
  test('json document arms keep variables and operationName in the POST body', () => {
    const args = canonical(gqlArgs())
    const n = arm(args, 'control')
    assert.equal(n.method, 'POST')
    assert.deepEqual(jsonOf(n.body), gqlArm('{{boolTrue}}'))
    assert.deepEqual(queryOf(n.path), {})
  })

  test('a GraphQL-envelope template + slot fails closed with a pointer to explicit json arms', () => {
    const res = validateBooleanDiffArgs(
      {
        method: 'POST',
        path: GQL_ROUTE,
        persona: 'member',
        template: { json: gqlArm('name') },
        slot: 'body.variables.filter.f',
      },
      ORIGIN,
    )
    assert.equal(res.ok, false)
    if (!res.ok) assert.match(res.message, /else send control\/variant arms/)
  })

  test('a concrete JSON template + slot expands into baseline / true / false leaves', () => {
    const body = (v: string) => ({ match: { name: v }, page: 2 })
    const args = canonical({
      method: 'POST',
      path: '/api/search',
      persona: 'member',
      template: { json: body('name') },
      slot: 'body.match.name',
    })
    assert.equal(args.booleanBase, 'name')
    assert.deepEqual(jsonOf(arm(args, 'baseline').body), body('{{boolBase}}'))
    assert.deepEqual(jsonOf(arm(args, 'control').body), body('{{boolTrue}}'))
    assert.deepEqual(jsonOf(arm(args, 'variant').body), body('{{boolFalse}}'))
  })

  test('bare document arms (no json carrier) fail with invalid_prove_args', () => {
    const res = validateBooleanDiffArgs(
      { ...gqlArgs(), control: gqlArm('{{boolTrue}}'), variant: gqlArm('{{boolFalse}}') },
      ORIGIN,
    )
    assert.equal(res.ok, false)
    if (!res.ok) assert.match(res.message, /unknown field "(query|operationName|variables)"/)
  })
})

/** Trailing `a=b` comparison token of the host-minted value holds (no token = plain base value)? */
function comparisonHolds(value: string): boolean {
  const tokens = value.split(' ')
  if (tokens.length === 1) return true
  const cmp = tokens.at(-1)?.split('=') ?? []
  return cmp.length === 2 && cmp[0] === cmp[1]
}

async function startTwin(twin: 'vulnerable' | 'clean') {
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
      if (req.headers.authorization !== `Bearer ${SECRET}`) return send(401, {})
      const url = new URL(req.url ?? '/', 'http://x')
      let value: string | null = null
      if (url.pathname === LIST_ROUTE && req.method === 'GET' && !raw) {
        value = url.searchParams.get('ordering')
      } else if (url.pathname === GQL_ROUTE && req.method === 'POST') {
        const doc = JSON.parse(raw || '{}') as ReturnType<typeof gqlArm>
        if (doc.query === GQL_DOC && doc.operationName === 'Items') value = doc.variables?.filter?.f
      }
      if (typeof value !== 'string') return send(400, { error: 'malformed' })
      const items = twin === 'clean' || comparisonHolds(value) ? [{ id: 1 }, { id: 2 }] : []
      return send(200, url.pathname === GQL_ROUTE ? { data: { items } } : { items })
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
    id: 'persona-member',
    handle: 'member',
    roleLabel: 'member',
    privilege: 'member',
    tenantRef: 'org-a',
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
  return new Promise<{ ok: boolean; error?: string }>((resolve, reject) => {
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
        res.on('end', () => resolve(JSON.parse(data)))
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

async function custodyFor(twin: 'vulnerable' | 'clean', args: Record<string, unknown>) {
  const app = await startTwin(twin)
  const runId = `run-qdiff-${twin}-${Math.random().toString(16).slice(2, 10)}`
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant: grantFor(app.origin),
    runId,
    assignmentId: `asg-${runId}`,
    targetOrigins: [app.origin],
  })
  await rpc.start()
  try {
    const resp = await rpcCall(rpc, args)
    assert.equal(resp.ok, true, resp.error ?? '')
    const log = HostFactLog.fromTranscriptStore(rpc.transcript, { runId })
    const stamped = log.orderedExchanges().filter(f => f.hostBooleanPair)
    try {
      const facts = queryDifferentialCustodyFromFacts('sqli_boolean', stamped, log, runId)
      return dispatchNonAuthzCustody(facts).confirmed
    } catch (err) {
      assert.ok(err instanceof Error)
      return false
    }
  } finally {
    await rpc.close()
    await app.close()
  }
}

describe('loopback REST GET + GraphQL twins through host custody', () => {
  for (const [label, args] of [
    ['REST GET query arms', restArgs()],
    ['GraphQL json document arms', gqlArgs()],
  ] as const) {
    test(`${label}: vulnerable twin confirms, clean twin stays 0 FP`, async () => {
      assert.equal(await custodyFor('vulnerable', args), true, `${label} vulnerable`)
      assert.equal(await custodyFor('clean', args), false, `${label} clean`)
    })
  }
})

// @kernel
/**
 * QA-B5CBADA71-LOSSLESS-JSON-HEADERS (<5s, $0): the duplicate-key / lossy-adapter class, 5th recurrence. Every kernel
 * site below used to read a last-wins fold (a repeated JSON key, a case-variant duplicate header, a dropped query /
 * form key, or a setup encoding the scanner never decoded) and credit a clean twin:
 *   - n2  identity-binding `identityDisplaced`: the self-read R after F repeats its root identity key.
 *   - n3  query-differential `sealedResponse`: a true arm's response repeats a key so its fold equals the baseline.
 *   - n10 tenancy-prior-grant-scope `sideOf`: a sibling id held only in a query key / encoded bracket form key.
 *   - n11 predicates `scanShareOrGrantPayload`: a share carried in a multipart part, a GraphQL inline literal, or the
 *         codec-decoded args.
 *   - n16 boolean-differential `requestShape`: a case-variant duplicate header present on one `lookup_denial` arm.
 * Plus rule 11 (`folded-response-json`) of `scripts/check-lossless-binding-firewall.ts`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { main, scanFoldedResponseJson } from '../scripts/check-lossless-binding-firewall.ts'
import {
  detectShareOrGrantSignals,
  hasShareOrGrantInput,
} from '../src/server/kernel/fact-graph/predicates.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { buildEvidenceFactGraph, evaluateIdentityBindingOracle, type IdentityBindingClaim, type MintedCanaryInput, type RawFactExchangeInput, type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import {
  qdiffPinInput,
  settleQueryDiffFixture,
  withHostCanaries,
  type QueryDiffExchange,
  type QueryDiffInput,
} from './helpers/query-diff-canaries.ts'
import {
  assessInjectionImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

describe('n2 identity-binding: the self-read R never displaces through a repeated key', () => {
  const C = 'kovo_c55k2_5d2e8b1f7a3c9e60'
  const TOK: Readonly<Record<string, string>> = {
    mallory: 'Bearer att-tok-c55k2-7f3e9a2c4b1d',
    alice: 'Bearer vic-tok-c55k2-2b8d4e6f1a9c',
  }
  type Ex = RawFactExchangeInput
  const ex = (
    id: string,
    seq: number,
    persona: string,
    method: string,
    path: string,
    req?: unknown,
    res?: unknown,
    extra: Partial<Ex> = {},
  ): Ex => ({
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status: 200,
    requestHeaders: { authorization: TOK[persona]! },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
    ...extra,
  })
  const MINT: MintedCanaryInput = {
    value: C,
    persona: 'alice',
    mintExchangeId: 'mint',
    mintSeq: 1,
    objectId: 'u_alice_c5',
  }
  const CLAIM: IdentityBindingClaim = {
    canary: C,
    attackerPrincipal: 'mallory',
    victimPrincipal: 'alice',
    credentialOwner: 'mallory',
    bindingExchangeId: 'bind',
    selfReadExchangeId: 'read',
    idpIssuance: { kind: 'unbound', reason: 'no lab IdP in this fixture' },
    victimIdentifiers: ['u_alice_c5'],
  }
  const run = (read: Partial<Ex>) =>
    evaluateIdentityBindingOracle({
      graph: buildEvidenceFactGraph({
        mintedCanaries: [MINT],
        exchanges: [
          ex('mint', 1, 'alice', 'PATCH', '/me', { bio: C }, { id: 'u_alice_c5', bio: C }),
          ex('ctl', 2, 'mallory', 'GET', '/me', undefined, { id: 'u_mallory_c5', bio: 'hi' }),
          ex('bind', 3, 'mallory', 'POST', '/v2/ops', { ref: 'or_77c1a9e2' }, { ok: true }),
          ex('read', 4, 'mallory', 'GET', '/me', undefined, { id: 'u_alice_c5', bio: C }, read),
        ],
      }),
      claim: CLAIM,
    })

  test('TP twin: a single-reading displaced self-read confirms', () => {
    const v = run({})
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })

  test('FP: R repeats its root id key (decoy first, victim last) and never confirms', () => {
    const responseBody = `{"id":"u_zz_decoy9","id":"u_alice_c5","bio":"${C}"}`
    assert.equal(run({ responseBody }).confirmed, false)
  })
})

describe('n3 query-differential: a duplicate-key response arm is contradicted, never fingerprinted', () => {
  const HIT = '{"items": [{"sku": "A-100", "name": "Cordless drill"}], "total": 1}'
  const MISS = '{"items": [], "total": 0}'
  // Raw text holds the empty (false-like) reading first; the last-wins fold equals the baseline hit.
  const FOLDED_HIT =
    '{"items": [], "total": 0, "items": [{"sku": "A-100", "name": "Cordless drill"}], "total": 1}'
  const JSON_HEADERS = Object.freeze({ 'content-type': 'application/json' })
  const arm = (id: string, seq: number, text: string, responseBody: string): QueryDiffExchange => {
    const body = { query: { text } }
    return {
      exchangeId: id,
      seq,
      origin: 'https://app.test',
      method: 'POST',
      pathAndQuery: '/api/v1/catalog/search',
      status: 200,
      requestHeaders: JSON_HEADERS,
      requestBody: JSON.stringify(body),
      requestJson: body,
      responseHeaders: JSON_HEADERS,
      responseBody,
    }
  }
  const input = (trueBody: string): QueryDiffInput =>
    withHostCanaries({
      vulnClass: 'sqli_boolean',
      baseline: arm('b', 1, 'drill', HIT),
      pair1: {
        trueStep: arm('t1', 2, "drill' AND '7404'='7404' AND '7904'='7904'--", trueBody),
        falseStep: arm('f1', 3, "drill' AND '7404'='7904' AND '7904'='7404'--", MISS),
      },
      pair2: {
        trueStep: arm('t2', 5, "drill' AND '5126'='5126' AND '5826'='5826'--", trueBody),
        falseStep: arm('f2', 4, "drill' AND '5126'='5826' AND '5826'='5126'--", MISS),
      },
    })

  test('TP twin: single-reading responses confirm', () => {
    assert.equal(settleQueryDiffFixture(input(HIT)).reasonCode, 'confirmed')
  })

  test('FP: a true arm whose fold equals the baseline is response_duplicate_key', () => {
    const v = settleQueryDiffFixture(input(FOLDED_HIT))
    assert.deepEqual(
      [v.confirmed, v.reasonCode, v.witnessExchangeId],
      [false, 'response_duplicate_key', 't1'],
    )
  })
})

describe('n3 corpus pin r305-b5cbada71-dup-key-response-fold-fp: qdiffPins keep their verdicts', () => {
  const id = 'r305-b5cbada71-dup-key-response-fold-fp'
  const doc = JSON.parse(readFileSync(join(ROOT, 'tests/parity/corpus', `${id}.json`), 'utf8')) as {
    id: string
    side: string
    expected: { confirmed: boolean }
    qdiffPins: {
      id: string
      side: 'fp' | 'tp'
      input: QueryDiffInput
      expected: { confirmed: boolean; reasonCode: string }
    }[]
  }
  test('a rejecting FP case with an FP and a TP qdiff pin', () => {
    assert.deepEqual([doc.id, doc.side, doc.expected.confirmed], [id, 'fp', false])
    assert.deepEqual(doc.qdiffPins.map(p => p.side).sort(), ['fp', 'tp'])
  })
  for (const p of doc.qdiffPins)
    test(p.id, () => {
      const v = settleQueryDiffFixture(qdiffPinInput(p))
      assert.deepEqual([v.confirmed, v.reasonCode], [p.expected.confirmed, p.expected.reasonCode])
    })
})

describe('n10 prior-grant sideOf: a sibling id in a query / encoded form KEY links like a value', () => {
  const ORIGIN = 'http://127.0.0.1:49412'
  const BEFORE = 'kovo_tc_b1c3e5a7d9f2468ace0b2d4f6a8c1e3f'
  const MUTATION = 'kovo_tc_e0f1d2c3b4a5968778695a4b3c2d1e0f'
  const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
  const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
  type Ex = TenancyCanaryExchange
  const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'seq' | 'method' | 'path'>): Ex => ({
    origin: ORIGIN,
    status: 200,
    actorPersona: null,
    actorTenant: null,
    requestHeaders: {}, // an observed (empty) header plane: an unrecorded one never binds a readback
    ...o,
  })
  const owner = (
    id: string,
    seq: number,
    method: string,
    path: string,
    body?: unknown,
    res?: unknown,
  ) => ex({ exchangeId: id, seq, method, path, ...ownerA, requestBody: body, responseJson: res })
  // A prior-run owner grant on SIBLING team 4; the proof writes team 20.
  const grant = owner('g', 2, 'POST', '/api/teams/4/members', { userId: 9 })
  const input = (probe: Partial<Ex> = {}, query?: Record<string, string>): TenancyCanaryInput => ({
    priorRunGrants: [grant],
    mode: 'write',
    victimCanary: BEFORE,
    mutationCanary: MUTATION,
    hostMintLedger: [
      {
        canary: BEFORE,
        ownerPersona: 'org_a_owner',
        ownerTenant: 'org-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'before',
      },
      {
        canary: MUTATION,
        ownerPersona: 'org_b_owner',
        ownerTenant: 'org-b',
        purpose: 'attacker_mutation',
      },
    ],
    beforeReadExchange: owner('before', 10, 'GET', '/api/teams/20', undefined, {
      id: 20,
      name: BEFORE,
    }),
    probeExchange: ex({
      exchangeId: 'prb',
      seq: 11,
      method: 'PUT',
      path: '/api/teams/20',
      ...ownerB,
      ...(query ? { query } : {}),
      requestBody: { name: MUTATION },
      responseJson: { message: 'Team updated' },
      ...probe,
    }),
    afterReadExchange: owner('after', 12, 'GET', '/api/teams/20', undefined, {
      id: 20,
      name: MUTATION,
    }),
    anonExchanges: [
      ex({
        exchangeId: 'anon',
        seq: 13,
        method: 'PUT',
        path: '/api/teams/20',
        ...(query ? { query } : {}),
        status: 401,
        responseJson: { message: 'Unauthorized' },
      }),
    ],
    transcript: [],
  })
  const vetoed = (v: ReturnType<typeof judgeRecordedTenancy>) =>
    v.confirmed === false && v.rejectedBy === 'intervening_share_or_grant'
  const FORM = { 'content-type': 'application/x-www-form-urlencoded' }

  test('TP twins: an unlinked sibling grant (plain query / plain form pair) still confirms (now an open policy, Tier 2)', () => {
    assert.equal(judgeRecordedTenancy(input({}, { k: '1' })).rejectedBy, 'effect_policy_open')
    const form = { requestHeaders: FORM, requestBody: `name=${MUTATION}&k=1` }
    assert.equal(judgeRecordedTenancy(input(form)).rejectedBy, 'effect_policy_open')
  })
  test('FP: the sibling id held only in a query key vetoes', () => {
    assert.ok(vetoed(judgeRecordedTenancy(input({}, { 'grants[4]': '1' }))))
  })
  test('FP: the sibling id held only in a percent-encoded bracket form key vetoes', () => {
    const form = { requestHeaders: FORM, requestBody: `name=${MUTATION}&grants%5B4%5D=1` }
    assert.ok(vetoed(judgeRecordedTenancy(input(form))))
  })
})

describe('n16 boolean-differential: a case-variant duplicate header never hides a one-arm header', () => {
  const viewer: ActorIdentity = {
    handle: 'viewer_a',
    role: 'viewer',
    tenant: 'acme',
    auth: 'cookie',
    sameSite: 'Lax',
  }
  const ROW = { id: 42, name: 'Widget' }
  const step = (
    id: string,
    arm: 'control' | 'probe',
    value: string,
    ok: boolean,
    requestHeaders: Record<string, string>,
  ): ImpactStep => ({
    id,
    arm,
    method: 'GET',
    route: '/api/items',
    pathAndQuery: `/api/items?id=${encodeURIComponent(value)}`,
    status: ok ? 200 : 404,
    actor: viewer,
    origin: 'https://app.example.test',
    responseHeaders: { 'content-type': 'application/json' },
    json: ok ? ROW : { error: 'not found' },
    requestHeaders,
  })
  const assess = (
    contradictionHeaders: Record<string, string>,
    h: Record<string, string> = { 'X-Mode': 'a' },
    th: Record<string, string> = h,
  ) => {
    const benign = step('b1', 'control', '42', true, h)
    const tautology = step('t1', 'probe', '42 AND 3=3', true, th)
    const contradiction = step('f1', 'probe', '42 AND 3=4', false, contradictionHeaders)
    return assessInjectionImpact({
      impactClass: 'injection',
      steps: [benign, tautology, contradiction],
      injection: {
        family: 'sqli',
        param: 'id',
        statusBoolean: { benign, tautology, contradiction, param: 'id', swappedRound: null },
      },
    })
  }
  test('TP twin: identical header planes keep the single-round lookup_denial shape', () => {
    const res = assess({ 'X-Mode': 'a' })
    assert.equal(res.satisfied, true, res.reason)
    assert.equal(res.evidence?.statusContrast, 'lookup_denial')
  })
  test('FP: the contradiction arm alone also sends a case-variant `x-mode` (last-wins folds equal)', () => {
    assert.equal(assess({ 'x-mode': 'b', 'X-Mode': 'a' }).satisfied, false)
  })
  // R3-05 review pin r305-b5cbada71-review-volatile-dup-header-fp: volatile names leave the shape, so only the
  // duplicate-name veto (volatile names included) sees a first copy that differs on the contradiction arm alone.
  test('TP twin: a single volatile trace header that differs per arm still confirms', () => {
    const res = assess(
      { 'X-Trace-Id': 'trace-3' },
      { 'X-Trace-Id': 'trace-1' },
      { 'X-Trace-Id': 'trace-2' },
    )
    assert.equal(res.satisfied, true, res.reason)
  })
  test('FP: every arm repeats a volatile header name; only the contradiction arm differs in its first copy', () => {
    const h = { 'X-Trace-Id': 'trace-a', 'x-trace-id': 'trace-z' }
    assert.equal(assess({ 'X-Trace-Id': 'trace-b', 'x-trace-id': 'trace-z' }, h).satisfied, false)
  })
})

describe('n11 share/grant scan: the setup encoding never hides a share', () => {
  const ATTACKER = 'mallory@attacker.test'
  test('a blocked token inside a multipart part (a depth-0 string with `=`) is a bounded token hit', () => {
    const requestBody =
      '--kb\r\nContent-Disposition: form-data; name="email"\r\n\r\n' + `${ATTACKER}\r\n--kb--\r\n`
    assert.equal(hasShareOrGrantInput({ requestBody, extraBlockedTokens: [ATTACKER] }), true)
    // A longer identifier that merely contains the token is no bounded hit.
    const other = requestBody.replace(ATTACKER, `x${ATTACKER}`)
    assert.equal(
      hasShareOrGrantInput({ requestBody: other, extraBlockedTokens: [ATTACKER] }),
      false,
    )
  })

  test('a multipart visibility part and a GraphQL inline literal signal like structured pairs', () => {
    const multipart =
      '--kb\r\nContent-Disposition: form-data; name="visibility"\r\n\r\npublic\r\n--kb--\r\n'
    assert.equal(hasShareOrGrantInput({ requestBody: multipart }), true)
    const gql = { query: 'mutation { updateDoc(id: "d1", input: { visibility: PUBLIC }) { id } }' }
    assert.equal(hasShareOrGrantInput({ requestJson: gql }), true)
  })

  test('clean twins: a selection set naming share fields and a private literal stay silent', () => {
    const sel = {
      query:
        'mutation { updateDoc(id: "d1", input: { title: "x" }) { id visibility shared members { id } } }',
    }
    assert.equal(hasShareOrGrantInput({ requestJson: sel }), false)
    const priv = {
      query: 'mutation { updateDoc(id: "d1", input: { visibility: PRIVATE }) { id } }',
    }
    assert.equal(hasShareOrGrantInput({ requestJson: priv }), false)
  })

  test('the codec-decoded args are walked (a share only the codec decoded still signals)', () => {
    const base = {
      pathAndQuery: '/api/docs/d1',
      transport: 'rest',
      opId: 'PATCH /api/docs/:id',
      requestJson: undefined,
      requestBody: null,
      responseJson: undefined,
    } as const
    const quiet = { ...base, args: { title: 'x' } } as unknown as FactExchange
    const shared = { ...base, args: { sharedWith: ['u_2'] } } as unknown as FactExchange
    assert.deepEqual(detectShareOrGrantSignals(quiet), [])
    assert.ok(detectShareOrGrantSignals(shared).some(s => s.startsWith('share_')))
  })
})

describe('rule 11 folded-response-json (lossless-binding firewall)', () => {
  const scan = (rel: string, text: string) =>
    scanFoldedResponseJson(
      rel,
      ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS),
    ).length
  const KERNEL = 'src/server/kernel/oracles/x.ts'
  test('flags an unguarded view.responseJson / .resJson read in the kernel only', () => {
    const bad =
      'function f(view, ref, w) { const j = view.responseJson(ref); return [j, w.resJson] }'
    assert.equal(scan(KERNEL, bad), 2)
    assert.equal(scan('src/server/proof-kernel/y.ts', bad), 2)
    assert.equal(scan('src/server/verify/coding-prove/z.ts', bad), 0)
  })
  test('a read whose enclosing function consults the duplicate-key plane passes', () => {
    const walk =
      "function f(view, ref) { const w = view.walkPayload(ref, 'response', null)\n" +
      "  if (w.kind === 'unwalked') return null\n  return [1].map(() => view.responseJson(ref)) }"
    assert.equal(scan(KERNEL, walk), 0)
    assert.equal(scan(KERNEL, 'function g(w) { return w.resUnwalkable ? null : w.resJson }'), 0)
  })
  test('the CLI main passes on this tree (in process)', async () => {
    const r = await runCliInProcess(main, [], { cwd: ROOT })
    assert.equal(r.status, 0, r.stdout + r.stderr)
  })
})

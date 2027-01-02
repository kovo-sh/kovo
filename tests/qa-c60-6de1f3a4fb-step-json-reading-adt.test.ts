// @kernel @fixes c60-6de1f3a4fb c60-10e74620fa c60-e869c5d418 c60-c194efc9eb c60-62375a63a5 c60-967d3f645a c60-9115017b76
/**
 * QA c60-6de1f3a4fb / c60-10e74620fa / c60-e869c5d418: one typed three-state response JSON reading (`readStepJson`:
 * `parsed | absent | unread`, never `undefined`) and an explicit fail-closed polarity at every kernel caller. An `unread`
 * body is JSON-shaped (including an XSSI / JSONP guard prefix) but carries no host reading: the sealed decoder refused
 * it (a repeated key, malformed or cut). Re-parsing it last-wins, matching its raw text, or treating it as text resurrects
 * a reading the wire never committed to. Every rejecting case sits beside its readable (noisy TP) twin.
 * R3 part A (c60-c194efc9eb / c60-62375a63a5 / c60-967d3f645a / c60-9115017b76): JSONP / callback wrappers and spaced
 * guards are JSON-shaped (`unread`), a broker cut mark is always `unread`, `unread` reaches the missing-auth credential
 * vetoes and the prior-list scan, and every credit-earning reader (effect typing, burst debit, the third-party pass) fails
 * closed on it.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant as bareJsonParse } from '../scripts/static-invariants/no-kernel-bare-json-parse.mts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  ROLE_MUTATION_PROTECTED_EFFECT_HINT,
  evaluateRoleMutationProtectedEffectGuard,
  type RoleMutationProtectedEffectContext,
} from '../src/server/composite-terminal.ts'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/causal/anon-create-entitlement.ts'
import {
  decodedPlaneSpellings,
  prgPersistenceWitness,
  type PrgTarget,
} from '../src/server/kernel/causal/anon-read-entitlement.ts'
import {
  canAllowCredentiallessRootWithoutAuthHop,
  KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL,
} from '../src/server/kernel/invariants/credential-provenance.ts'
import { isReadOnlyDirectoryOrMetadataImpact } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import { batchRecordSliceFp } from '../src/server/kernel/invariants/crypto-forgery.ts'
import {
  classifyTerminalEffect,
  isCapabilityMintReadback,
  isCapabilityOrGrantMintResponse,
} from '../src/server/kernel/oracles/effect-typing.ts'
import { webhookReadbackBound } from '../src/server/kernel/receipts/proof-receipt-2.ts'
import { asJson, readBodyJson, readStepJson } from '../src/server/kernel/support/json-leaves.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  isUnverifiedTargetProbeStub,
  verifyReceipt,
  type ProofReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { withHostCarrier } from './helpers/host-carrier.ts'
import { verifyWithOwnerEvidence } from './helpers/auth-bypass-owner-evidence.ts'
import { citedSteps } from './helpers/webhook-delivery-readback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const T0 = 1_700_000_000_000
const ORIGIN = 'http://127.0.0.1:4410'
const MEMBER = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
} as const
const ANON = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null } as const

/** A JSON-shaped body the sealed decoder refuses: `step.json` stays unset (no host reading). */
const unread = <S extends { json?: unknown; body?: string }>(step: S, body: string): S => {
  const { json: _drop, ...rest } = step
  return { ...rest, body } as S
}

describe('readStepJson: parsed | absent | unread, never undefined', () => {
  test('a host reading is parsed, whatever its value or body', () => {
    assert.deepEqual(readStepJson({ json: { a: 1 }, body: '{"a":1}' }), {
      kind: 'parsed',
      value: { a: 1 },
    })
    assert.deepEqual(readStepJson({ json: null, body: 'null' }), { kind: 'parsed', value: null })
    assert.deepEqual(readStepJson({ json: 0 }), { kind: 'parsed', value: 0 })
    assert.deepEqual(readStepJson({ json: [], body: '[]' }), { kind: 'parsed', value: [] })
  })

  test('a repeated key in the raw body is unread even beside a host json (that value is one last-wins fold)', () => {
    assert.deepEqual(readStepJson({ json: { a: 2 }, body: '{"a":1,"a":2}' }), { kind: 'unread' })
    assert.deepEqual(readStepJson({ json: { ok: true }, body: '{"ok":true,"ok":true}' }), {
      kind: 'unread',
    })
  })

  test('a JSON-shaped body without a host reading is unread (documents, BOM / zero-width leads, XSSI / JSONP guards)', () => {
    for (const body of [
      '{"ok":true,"ok":true}',
      '[1,2',
      '  \n\t{"a":1}',
      '\ufeff{"a":1}',
      '\u200b[1]',
      '\u200b \ufeff {"a":1}',
      ')]}\'\n{"user":null}',
      'while(1);{"a":1}',
      'for(;;);[1]',
      ' \u200bfor(;;);{"a":1}',
      // c60-c194efc9eb: spaced guards, the quote-less `)]}`, `/**/` comments and JSONP callback wrappers.
      'while(true);{}',
      'while (1);{"a":1}',
      'for ( ; ; );[1]',
      ')]}\n{"a":1}',
      'cb({"user":null,"error":"invalid_token"})',
      '/**/ typeof cb === \'function\' && cb({"a":1});',
      '/**/cb({"a":1});',
      'jQuery_1.cb ( [1] )',
      'cb("quoted notice")',
      '\u00a0cb(null)',
    ])
      assert.deepEqual(readStepJson({ body }), { kind: 'unread' }, JSON.stringify(body))
  })

  test('no body, a non-string body or a non-JSON-shaped text is absent', () => {
    for (const step of [
      {},
      { body: '' },
      { body: '   ' },
      { body: 'ok' },
      { body: '<!doctype html><html></html>' },
      { body: 'null' },
      { body: '"quoted"' },
      { body: 'Hello (world): plain text' },
      { body: 'note: cb({"a":1})' },
      { body: new Uint8Array([0x7b]) },
      { json: undefined, body: 42 },
    ])
      assert.deepEqual(readStepJson(step), { kind: 'absent' }, JSON.stringify(step))
  })

  test('a standalone JSONP call is unread; a chained UJS script call or a following statement is not JSONP', () => {
    // Standalone JSONP denials fail closed (never data, never plain text), with trailing `;`, comments or a cut body.
    for (const body of [
      'cb({"ok":false,"error":"forbidden"});',
      'cb({"ok":false,"error":"forbidden"}) ; /* done */ // eof\n;',
      'cb({"note":"a ) inside \\" a string","n":[1,{"x":")"}]})',
      'cb({"ok":false,"error":"forb',
    ])
      assert.deepEqual(readStepJson({ body }), { kind: 'unread' }, JSON.stringify(body))
    // `text/javascript` UJS responses chain a method call after `$("#r")`: script, not a callback wrapper.
    for (const body of [
      '$("#r").html("{\\"ok\\":true}")',
      '$("#r").html("{\\"ok\\":true}");',
      'cb({"a":1}); document.title = "x"',
      'cb({"a":1})(2)',
    ])
      assert.deepEqual(readStepJson({ body }), { kind: 'absent' }, JSON.stringify(body))
  })
})

describe('proof-receipt-2 webhookReadbackBound: an unread pre-probe baseline vetoes the bind (c60-6de1f3a4fb)', () => {
  const CASE = 'r305-qa-c60-6de1f3a4fb-webhook-unread-baseline-fp'
  interface Ex {
    id: string
    arm: ImpactStep['arm']
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    body: string
    requestJson?: unknown
    startedAtOffsetMs: number
  }
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  ) as { exchanges: Ex[] }
  const [b1, b2, ctl, probe, rb] = corpus.exchanges as [Ex, Ex, Ex, Ex, Ex]
  /** The host projection: a body that repeats a key carries no `json`. */
  const stepOf = (ex: Ex, body = ex.body, readable = true): ImpactStep => ({
    id: ex.id,
    arm: ex.arm,
    method: ex.method,
    route: ex.pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery: ex.pathAndQuery,
    status: ex.status,
    actor: ex.persona ? MEMBER : ANON,
    ...(readable ? { json: JSON.parse(body) as unknown } : {}),
    body,
    ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    origin: ORIGIN,
    startedAt: T0 + ex.startedAtOffsetMs,
    endedAt: T0 + ex.startedAtOffsetMs + 20,
  })
  const bound = (second: ImpactStep): boolean => {
    const at = (s: ImpactStep, ms: number) => ({ ...s, startedAt: T0 + ms, endedAt: T0 + ms + 20 })
    const steps = [stepOf(ctl), at(stepOf(b1), 130), at(second, 160), stepOf(probe), stepOf(rb)]
    return webhookReadbackBound(citedSteps(steps), 0, 3, steps[3]!.requestJson)
  }

  test('clean twin: both readable baselines lack the id, so the delivered record binds', () => {
    assert.equal(bound(stepOf(b2, '{"data":[]}')), true)
  })

  test('the pinned unread baseline holding the JSON-escaped id never reads as pre-delivery absence', () => {
    assert.ok(b2.body.includes('evt\\/2024\\/abcdef'), 'fixture carries the escaped id')
    assert.equal(bound(stepOf(b2, b2.body, false)), false)
    // Its readable twin (a single key) shows the record pre-existed: vetoed too.
    assert.equal(
      bound(stepOf(b2, '{"data":[{"id":"evt\\/2024\\/abcdef","reference":"x"}]}')),
      false,
    )
  })

  test('any unread baseline vetoes, even one that holds no id at all', () => {
    assert.equal(bound(stepOf(b2, '{"data":[],"data":[]}', false)), false)
    assert.equal(bound(stepOf(b2, ')]}\'\n{"data":[]}', false)), false)
  })
})

describe('proof-receipt-5 conserved_balance: an unread serial 2xx response never falls back to a unit debit (c60-10e74620fa)', () => {
  const CASE = 'tests/parity/corpus/r305-qa-c60-10e74620fa-serial-debit-unread-fp.json'
  interface Ex {
    id: string
    arm: 'control' | 'probe'
    op?: string
    evidenceRole: string
    raceBatchId?: string
    method: string
    pathAndQuery: string
    requestJson?: unknown
    startedAtOffsetMs: number
    endedAtOffsetMs: number
    status: number
    body: string
  }
  const exchanges = (JSON.parse(readFileSync(CASE, 'utf8')) as { exchanges: Ex[] }).exchanges
  /** Host projection: a body that repeats a JSON key carries no `json` reading. */
  const verdict = (over: Record<string, Partial<Pick<Ex, 'body' | 'requestJson'>>> = {}) => {
    const entries: ReceiptTranscriptEntry[] = exchanges.map((ex, idx) => {
      const { body, requestJson } = { body: ex.body, requestJson: ex.requestJson, ...over[ex.id] }
      const json = body === '{"ok":true,"ok":true}' ? undefined : (JSON.parse(body) as unknown)
      return {
        exchangeId: ex.id,
        seq: idx + 1,
        op: ex.op ?? 'http',
        origin: ORIGIN,
        startedAt: 1_000 + ex.startedAtOffsetMs,
        endedAt: 1_000 + ex.endedAtOffsetMs,
        evidenceRole: ex.evidenceRole,
        ...(ex.raceBatchId ? { raceBatchId: ex.raceBatchId } : {}),
        step: {
          id: ex.id,
          arm: ex.arm,
          method: ex.method,
          route: ex.pathAndQuery.split('?')[0]!,
          pathAndQuery: ex.pathAndQuery,
          status: ex.status,
          actor: MEMBER,
          ...(json !== undefined ? { json } : {}),
          body,
          ...(requestJson !== undefined ? { requestJson } : {}),
        },
      }
    })
    const receipt = buildProofReceipt({
      vulnClass: 'race_double_spend',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/account/debit' },
      exchangeIds: entries.map(e => e.exchangeId),
      claimedDelta:
        'Three acknowledged concurrent debits of 5 moved the conserved wallet balance by only 5.',
    })
    return verifyReceipt(receipt, { entries: entries.map(withHostCarrier) })
  }

  test('the pinned unread serial response rejects on its unread debit', () => {
    const v = verdict()
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /Serial control response JSON has no single host reading/)
  })

  test('its readable twin reads the serial host debit (5) and rejects the serial under-debit (1)', () => {
    const v = verdict({ serial_1: { body: '{"ok":true}' } })
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /Serial control under-debited \(1 vs expected 5\)/)
  })

  test('noisy TP twin: a readable serial debit of 5 still confirms the under_debit race', () => {
    const v = verdict({
      serial_1: { body: '{"ok":true}' },
      serial_post: { body: '{"hold":null,"wallet":{"balance":92}}' },
    })
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.rule, 'conserved_balance')
  })

  test('an unread serial response rejects even when the serial balance moved by the full debit', () => {
    const v = verdict({ serial_post: { body: '{"hold":null,"wallet":{"balance":92}}' } })
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /no single host reading/)
  })

  test('c60-9115017b76: an unread acknowledged burst response rejects symmetrically, never a serial-derived debit', () => {
    const tp = {
      serial_1: { body: '{"ok":true}' },
      serial_post: { body: '{"hold":null,"wallet":{"balance":92}}' },
    }
    assert.equal(verdict(tp).confirmed, true)
    for (const id of ['burst_1', 'burst_2', 'burst_3']) {
      const v = verdict({ ...tp, [id]: { body: '{"ok":true,"ok":true}' } })
      assert.equal(v.confirmed, false, id)
      assert.match(v.reason, /Concurrent burst response JSON has no single host reading/, id)
    }
  })
})

describe('proof-receipt-3 auth_bypass: an XSSI / JSONP-guarded body is unread, never text_body', () => {
  const ROUTE = '/api/admin/settings'
  const verdict = (probeBody: string, probeJson?: unknown) => {
    const mk = (
      id: string,
      arm: 'control' | 'probe',
      status: number,
      body: string,
      json: unknown,
      idx: number,
    ) => ({
      exchangeId: id,
      seq: idx + 1,
      origin: ORIGIN,
      timestampMs: T0 + idx * 100,
      step: {
        id,
        arm,
        method: 'GET',
        route: ROUTE,
        pathAndQuery: ROUTE,
        status,
        actor: ANON,
        ...(json !== undefined ? { json } : {}),
        body,
        requestHeaders: (arm === 'probe'
          ? { 'x-forwarded-user': 'synthetic-admin' }
          : {}) as Record<string, string>,
        responseHeaders: { 'content-type': 'application/json' },
      },
    })
    const entries: ReceiptTranscriptEntry[] = [
      mk('ctl', 'control', 401, '{"error":"unauthorized"}', { error: 'unauthorized' }, 0),
      mk('prb', 'probe', 200, probeBody, probeJson, 1),
    ]
    const receipt: ProofReceipt = {
      vulnClass: 'auth_bypass',
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: ROUTE },
      exchangeIds: ['ctl', 'prb'],
      browserTraceIds: [],
      oobEventIds: [],
      claimedDelta:
        'A forged proxy identity header bypassed the denied control and returned admin settings.',
    }
    return verifyWithOwnerEvidence(receipt, { entries })
  }

  test('noisy TP twins: substantive plain text and a parsed JSON record still confirm', () => {
    const text = verdict('retentionDays=30 ownerEmail=ops@tenant-a.example ssoEnforced=on')
    assert.equal(text.confirmed, true, text.reason)
    const settings = { settings: { retentionDays: 30, ownerEmail: 'ops@tenant-a.example' } }
    const json = verdict(JSON.stringify(settings), settings)
    assert.equal(json.confirmed, true, json.reason)
    // The receipt now reads a guarded body as the causal kernel does: unread, even beside a recorded reading.
    const guarded = verdict(`)]}'\n${JSON.stringify(settings)}`, settings)
    assert.equal(guarded.confirmed, false, guarded.reason)
    assert.match(guarded.reason, /no single host reading/)
  })

  test('a 200 XSSI-guarded denial envelope with no host reading rejects as unread', () => {
    for (const body of [
      ')]}\'\n{"user":null,"error":"invalid_token"}',
      'while(1);{"user":null,"error":"invalid_token"}',
      'for(;;);{"user":null,"error":"invalid_token"}',
    ]) {
      assert.ok(body.length >= 24)
      const v = verdict(body)
      assert.equal(v.confirmed, false, body)
      assert.match(v.reason, /no single host reading/, body)
    }
  })

  test('c60-c194efc9eb: a 200 JSONP / callback denial (and spaced or quote-less guards) rejects as unread, never text_body', () => {
    const pin = JSON.parse(
      readFileSync(
        new URL('./parity/corpus/r305-qa-c60-c194efc9eb-jsonp-denial-fp.json', import.meta.url),
        'utf8',
      ),
    ) as { exchanges: { arm: string; body: string }[] }
    const pinned = pin.exchanges.find(e => e.arm === 'probe')!.body
    assert.equal(pinned, 'cb({"user":null,"error":"invalid_token"})')
    for (const body of [
      pinned,
      `/**/ typeof cb === 'function' && cb({"user":null,"error":"invalid_token"});`,
      'while (1);{"user":null,"error":"invalid_token"}',
      ')]}\n{"user":null,"error":"invalid_token"}',
      'jQuery_3.cb ( {"user":null,"error":"invalid_token"} )',
    ]) {
      const v = verdict(body)
      assert.equal(v.confirmed, false, body)
      assert.match(v.reason, /no single host reading/, body)
      assert.doesNotMatch(v.reason, /text_body/, body)
    }
    // Noisy TP twin: substantive text that merely holds a parenthesis is still plain text.
    const text = verdict('Retention (days): 30; owner ops@tenant-a.example; SSO enforced')
    assert.equal(text.confirmed, true, text.reason)
  })
})

describe('proof-receipt-7 isUnverifiedTargetProbeStub: an unread target, readback or baseline fails closed', () => {
  const PATH = '/api/v1/exports'
  let clock = 1_000
  const entry = (
    id: string,
    arm: ImpactStep['arm'],
    method: string,
    status: number,
    path: string,
    json: unknown,
  ) => {
    clock += 100
    return {
      exchangeId: id,
      seq: clock,
      origin: ORIGIN,
      timestampMs: clock,
      cleanSession: true,
      actorPersona: MEMBER.handle,
      step: {
        id,
        arm,
        method,
        status,
        route: path.split('?')[0] ?? '/',
        pathAndQuery: path,
        actor: MEMBER,
        json,
        body: JSON.stringify(json),
        requestHeaders: { authorization: 'Bearer tok-member_a' },
        responseHeaders: { 'content-type': 'application/json' },
      },
    } as ReceiptTranscriptEntry
  }
  const receipt: ProofReceipt = {
    vulnClass: 'bfla',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: PATH },
    exchangeIds: [],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'Export job disclosed protected data',
  }
  const transcript = () => {
    clock = 1_000
    const ctl = entry('ctl', 'control', 'POST', 401, PATH, { error: 'unauthorized' })
    const pre = entry('pre', 'control', 'GET', 200, `${PATH}/job_1`, {
      id: 'job_1',
      title: 'Quarterly plan',
    })
    const probe = entry('probe', 'probe', 'POST', 202, PATH, { jobId: 'job_1', status: 'queued' })
    const rb = entry('rb', 'control', 'GET', 200, `${PATH}/job_1`, {
      id: 'job_1',
      rows: [{ title: 'Quarterly plan', owner: 'member_a' }],
    })
    return { ctl, pre, probe, rb }
  }
  const stub = (cited: ReceiptTranscriptEntry[]): boolean =>
    isUnverifiedTargetProbeStub(receipt, cited)
  const withStep = (e: ReceiptTranscriptEntry, body: string): ReceiptTranscriptEntry => ({
    ...e,
    step: unread(e.step, body),
  })

  test('noisy TP twin: a readable post-mutation readback clears the job stub', () => {
    const t = transcript()
    assert.equal(stub([t.ctl, t.probe, t.rb]), false)
    assert.equal(stub([t.ctl, t.pre, t.probe, t.rb]), false)
  })

  test('an unread readback never verifies the stub', () => {
    const t = transcript()
    assert.equal(
      stub([t.ctl, t.probe, withStep(t.rb, '{"id":"job_1","id":"job_1","rows":[]}')]),
      true,
    )
  })

  test('a readback against an unread pre-probe baseline never verifies the stub', () => {
    const t = transcript()
    assert.equal(stub([t.ctl, withStep(t.pre, '{"id":"job_1","id":"job_2"}'), t.probe, t.rb]), true)
  })

  test('an unread (repeated-key or XSSI-guarded) target is a stub until a readback verifies it', () => {
    const t = transcript()
    const doc = entry('probe', 'probe', 'POST', 201, PATH, { id: 'doc_1', title: 'Quarterly plan' })
    assert.equal(stub([t.ctl, doc]), false, 'readable non-stub target')
    for (const body of [
      '{"id":"doc_1","id":"doc_1","title":"x"}',
      ')]}\'\n{"id":"doc_1","title":"x"}',
    ])
      assert.equal(stub([t.ctl, withStep(doc, body)]), true, body)
  })
})

describe('anon-create-entitlement: an unread probe body is soft-denied (c60-e869c5d418)', () => {
  const UPLOAD = '/api/files/upload-pdf'
  const SIBLING = '/api/files/presigned-post-url'
  const TOKEN = 'Bearer tok-alice-0123456789'
  const actor = (handle: string | null, auth: string) => ({
    handle,
    role: handle ? 'owner' : null,
    tenant: null,
    auth,
  })
  const step = (
    id: string,
    arm: string,
    status: number,
    body: string,
    extra: Record<string, unknown> = {},
  ) => ({
    exchangeId: id,
    origin: ORIGIN,
    step: {
      id,
      arm,
      method: 'POST',
      pathAndQuery: UPLOAD,
      status,
      body,
      actor: actor(null, 'unknown'),
      requestHeaders: { 'content-type': 'application/json' },
      ...extra,
    },
  })
  const WIRE = {
    authenticated: true,
    source: 'persona_vault',
    sources: ['persona_vault'],
    personaHandle: 'alice',
    session: null,
    headerNames: ['authorization'],
    cookieNames: [],
    vaultCookieNames: [],
    jarCookieNames: [],
    vaultHeaderNames: ['authorization'],
    callerAuthHeaderNames: [],
    authMutated: false,
  }
  const REPEATED = '{"errors":["auth required"],"data":{"id":"d-91"},"errors":[]}'
  const run = (probe: Record<string, unknown>) =>
    assessMissingAuthenticationDifferential({
      entries: [
        step('g', 'setup', 401, '{"error":"no"}', { pathAndQuery: SIBLING }),
        {
          ...step('gw', 'setup', 200, '{"url":"https://s.example.invalid/u"}', {
            pathAndQuery: SIBLING,
            actor: actor('alice', 'bearer'),
            requestHeaders: { 'content-type': 'application/json', authorization: TOKEN },
            json: { url: 'https://s.example.invalid/u' },
          }),
          wireCredentialProvenance: WIRE,
        },
        step('c', 'control', 200, '{"data":{"id":"d-90"},"errors":[]}', {
          actor: actor('alice', 'bearer'),
          requestHeaders: { authorization: TOKEN },
          json: { data: { id: 'd-90' }, errors: [] },
        }),
        step('p', 'probe', 200, REPEATED, { requestBody: '{"user":{"name":"a"}}', ...probe }),
      ] as never,
      controlId: 'c',
      probeId: 'p',
      hostMints: [],
    })

  test('noisy TP twin: a probe with a host reading (errors: []) still confirms', () => {
    const r = run({
      json: { data: { id: 'd-91' }, errors: [] },
      body: '{"data":{"id":"d-91"},"errors":[]}',
    })
    assert.equal(r.confirmed, true, r.reason)
  })

  test('a host json beside the repeated-key body is still soft-denied (one last-wins fold)', () => {
    const r = run({ json: { data: { id: 'd-91' }, errors: [] } })
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'probe_denied')
  })

  test('the repeated `errors` key (first reading "auth required") never clears the soft-denial veto', () => {
    const r = run({})
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'probe_denied')
    assert.equal(
      (r.evidence as { probeDeniedBy?: string } | undefined)?.probeDeniedBy,
      'soft_denied_legacy',
    )
  })

  /** The readable TP probe plus `extra` entries recorded before it (c60-62375a63a5). */
  const KEY = 'sk-c60-62375a63a5-owner-a-9f41d2'
  const READABLE = {
    json: { data: { id: 'd-91' }, errors: [] },
    body: '{"data":{"id":"d-91"},"errors":[]}',
  }
  const runWith = (extra: readonly Record<string, unknown>[], probe: Record<string, unknown>) =>
    assessMissingAuthenticationDifferential({
      entries: [
        step('g', 'setup', 401, '{"error":"no"}', { pathAndQuery: SIBLING }),
        {
          ...step('gw', 'setup', 200, '{"url":"https://s.example.invalid/u"}', {
            pathAndQuery: SIBLING,
            actor: actor('alice', 'bearer'),
            requestHeaders: { 'content-type': 'application/json', authorization: TOKEN },
            json: { url: 'https://s.example.invalid/u' },
          }),
          wireCredentialProvenance: WIRE,
        },
        ...extra,
        step('c', 'control', 200, '{"data":{"id":"d-90"},"errors":[]}', {
          actor: actor('alice', 'bearer'),
          requestHeaders: { authorization: TOKEN },
          json: { data: { id: 'd-90' }, errors: [] },
        }),
        step('p', 'probe', 200, READABLE.body, {
          requestBody: '{"user":{"name":"a"}}',
          ...READABLE,
          ...probe,
        }),
      ] as never,
      controlId: 'c',
      probeId: 'p',
      hostMints: [],
    })
  const keys = (body: string, json?: unknown) => ({
    ...step('k', 'setup', 200, body, {
      method: 'GET',
      pathAndQuery: '/api/account/api-keys',
      actor: actor('alice', 'bearer'),
      requestHeaders: { authorization: TOKEN },
      ...(json !== undefined ? { json } : {}),
    }),
    wireCredentialProvenance: WIRE,
  })
  const sendsKey = { requestBody: `{"user":{"name":"a"},"note":"${KEY}"}` }

  test('c60-62375a63a5: an unread setup response minting a key the probe sends vetoes as unseen credential material', () => {
    // Noisy TP twin: the same readable probe with an unrelated readable setup still confirms.
    assert.equal(runWith([keys('{"label":"ci"}', { label: 'ci' })], sendsKey).confirmed, true)
    // A readable setup minting the key: the credential scan sees the sent key.
    const seen = runWith(
      [keys(`{"label":"ci","api_key":"${KEY}"}`, { label: 'ci', api_key: KEY })],
      sendsKey,
    )
    assert.equal(seen.confirmed, false)
    assert.match(seen.reason, /a principal credential value/)
    // The pinned repeated-key setup (no host reading) and a broker-cut setup veto as unseen, never as credential-free.
    for (const setup of [
      keys(`{"label":"ci","api_key":"${KEY}","api_key":"${KEY}"}`),
      {
        ...keys(`{"label":"ci","api_key":"${KEY}"}`, { label: 'ci', api_key: KEY }),
        step: {
          ...keys('{}').step,
          body: `{"label":"ci","api_key":"${KEY}"}`,
          json: { label: 'ci', api_key: KEY },
          responseHeaders: { 'x-kovo-truncated': 'budget' },
        },
      },
    ]) {
      const r = runWith([setup], sendsKey)
      assert.equal(r.confirmed, false, setup.step.body)
      assert.equal(r.rejectedBy, 'probe_not_anonymous', setup.step.body)
      assert.match(r.reason, /a transcript response is unread or past the JSON walk ceiling/)
    }
  })

  test('c60-62375a63a5: a prior list serving the minted id JSON-escaped, or with no single reading, never reads as fresh', () => {
    const mint = (id: string) => ({
      json: { data: { id }, errors: [] },
      body: JSON.stringify({ data: { id }, errors: [] }),
    })
    const MINTED = 'projects/p1/docs/9'
    const listing = (body: string) =>
      step('l', 'setup', 200, body, {
        method: 'GET',
        pathAndQuery: '/api/files',
        actor: actor('alice', 'bearer'),
        requestHeaders: { authorization: TOKEN },
      })
    // Noisy TP twin: a prior listing holding only other ids keeps the probe's id fresh.
    const fresh = runWith([listing('{"items":[{"id":"projects\\/p1\\/docs\\/4"}]}')], mint(MINTED))
    assert.equal(fresh.confirmed, true, fresh.reason)
    // `\/`-escaped: the decoded reading lists the minted id, so it is pre-existing, never freshly minted.
    const escaped = runWith(
      [listing('{"items":[{"id":"projects\\/p1\\/docs\\/9"}]}')],
      mint(MINTED),
    )
    assert.equal(escaped.confirmed, false)
    assert.equal(escaped.rejectedBy, 'no_persisted_resource')
    // No single reading (a repeated key, a cut): it may list any id, and may mint any credential (fail closed either way).
    for (const body of [
      '{"items":[{"id":"projects\\/p1\\/docs\\/4"}],"items":[]}',
      '{"items":[{"id":"projects\\/p1\\/do',
    ]) {
      const r = runWith([listing(body)], mint(MINTED))
      assert.equal(r.confirmed, false, body)
      assert.ok(
        ['no_persisted_resource', 'probe_not_anonymous'].includes(String(r.rejectedBy)),
        body,
      )
    }
  })
})

describe('credential-provenance: an unread probe or control vetoes the credential-less root (c60-e869c5d418)', () => {
  const RECORDS = { records: [{ id: 'rec-1', email: 'ops@acme.test' }] }
  type Over = Partial<HostTranscriptEntry['step']>
  const entry = (id: 'ctl' | 'prb', over: Over, sentinel: boolean): HostTranscriptEntry => {
    const probe = id === 'prb'
    const json = probe ? RECORDS : { error: 'unauthorized' }
    const auth = sentinel
      ? { authorization: `Bearer ${KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL}` }
      : { 'x-forwarded-for': '127.0.0.1' }
    return {
      exchangeId: id,
      origin: 'https://portal.acme.test',
      timestampMs: probe ? T0 + 500 : T0,
      actorPersona: null,
      cleanSession: true,
      step: {
        id,
        arm: probe ? 'probe' : 'control',
        method: 'GET',
        route: '/api/admin/records',
        pathAndQuery: '/api/admin/records',
        status: probe ? 200 : 401,
        actor: ANON,
        json,
        body: JSON.stringify(json),
        responseHeaders: { 'content-type': 'application/json' },
        requestHeaders: { 'content-type': 'application/json', ...(probe ? auth : {}) },
        ...over,
      },
    } as HostTranscriptEntry
  }
  const allows = (ctl: Over, prb: Over, sentinel = true): boolean => {
    const c = entry('ctl', ctl, sentinel)
    const p = entry('prb', prb, sentinel)
    const receipt = {
      hops: [{ hopId: 'hop_1' }],
      terminalImpact: { preChainControlExchangeIds: ['ctl'] },
    } as unknown as CompositeProofReceipt
    return canAllowCredentiallessRootWithoutAuthHop({
      receipt,
      execEntries: [p],
      termHopExchangeIds: ['prb'],
      termEx: p,
      termContract: 'access_control',
      isCrossTenantCls: false,
      entriesById: new Map([
        ['ctl', c],
        ['prb', p],
      ]),
      options: {},
    })
  }
  const drop = (body: string): Over => ({ json: undefined, body })
  const CTL_REPEATED = '{"error":"forbidden","error":"ok"}'
  const PRB_REPEATED =
    '{"records":[{"id":"rec-1"}],"records":[{"id":"rec-1","email":"ops@acme.test"}]}'
  const SENTINEL_REPEATED = '{"status":403,"data":{"email":"a@b.c"},"status":200}'

  test('noisy TP twins: readable sentinel and header-differential roots stay allowed', () => {
    assert.equal(allows({}, {}), true)
    assert.equal(allows({ json: { error: 'ok' }, body: '{"error":"ok"}' }, {}), true)
    const sentinel = { status: 200, data: { email: 'a@b.c' } }
    assert.equal(allows({}, { json: sentinel, body: JSON.stringify(sentinel) }), true)
    assert.equal(allows({}, {}, false), true)
  })

  test('a host json beside a repeated-key body is unread too (the last-wins fold never clears a veto)', () => {
    assert.equal(allows({ json: { error: 'ok' }, body: CTL_REPEATED }, {}), false)
    assert.equal(
      allows({}, { json: { status: 200, data: { email: 'a@b.c' } }, body: SENTINEL_REPEATED }),
      false,
    )
    assert.equal(allows({}, { json: RECORDS, body: PRB_REPEATED }, false), false)
  })

  test('an unread control triggers the echo veto', () => {
    assert.equal(allows(drop(CTL_REPEATED), {}), false)
    assert.equal(allows(drop(CTL_REPEATED), {}, false), false)
  })

  test('an unread probe triggers the echo veto (repeated key or XSSI guard)', () => {
    assert.equal(allows({}, drop(PRB_REPEATED), false), false)
    assert.equal(allows({}, drop(`)]}'\n${JSON.stringify(RECORDS)}`), false), false)
  })

  test('an unread sentinel probe is never a wire disclosure', () => {
    assert.equal(allows({}, drop(SENTINEL_REPEATED)), false)
  })
})

describe('composite-terminal bodyTriviality: unread is neither substantive data nor a bare denial (c60-e869c5d418)', () => {
  type P = { handle: string; role: string; tenant: string }
  const MEM: P = { handle: 'member_a', role: 'member', tenant: 'org_a' }
  const VICTIM: P = { handle: 'user_b', role: 'member', tenant: 'org_a' }
  const entry = (x: {
    id: string
    arm?: 'control' | 'probe'
    method?: string
    path: string
    status?: number
    json?: unknown
    body?: string
    requestJson?: unknown
    persona?: P
    ts: number
  }): HostTranscriptEntry => {
    const persona = x.persona ?? MEM
    const step: ImpactStep = {
      id: x.id,
      arm: x.arm ?? 'probe',
      method: x.method ?? 'GET',
      status: x.status ?? 200,
      actor: { ...persona, auth: 'bearer', sameSite: null } as ImpactStep['actor'],
      route: x.path.split('?')[0]!,
      pathAndQuery: x.path,
      ...(x.json !== undefined ? { json: x.json } : {}),
      body: x.body ?? (x.json !== undefined ? JSON.stringify(x.json) : ''),
      ...(x.requestJson === undefined ? {} : { requestJson: x.requestJson }),
      requestHeaders: {
        authorization: `Bearer ct-${persona.handle}-token`,
        'content-type': 'application/json',
      },
      responseHeaders: { 'content-type': 'application/json' },
    }
    return {
      exchangeId: x.id,
      origin: ORIGIN,
      step,
      seq: x.ts,
      timestampMs: T0 + x.ts,
      actorPersona: persona.handle,
      cleanSession: true,
    }
  }
  const guard = (
    term: HostTranscriptEntry,
    entries: HostTranscriptEntry[],
    o: Pick<
      RoleMutationProtectedEffectContext,
      'postRbIds' | 'preChainControlIds' | 'chainExchangeIds' | 'hasEntryBody'
    >,
  ): string | null =>
    evaluateRoleMutationProtectedEffectGuard({
      termEx: term,
      normCls: 'privilege_escalation',
      contract: 'access_control',
      entriesById: new Map([term, ...entries].map(e => [e.exchangeId, e])),
      isStubEntry: () => false,
      sameActor: (a, b) => a.actorPersona === b.actorPersona,
      ...o,
    })

  test('isSubstRoleRb: an unread protected-effect readback is not substantive', () => {
    const USER = '/v1/scim/users/usr_m7k2q9'
    const VAULT = '/v1/audit/vault'
    const elevated = {
      id: 'usr_m7k2q9',
      tenantId: 'org_a',
      email: 'member.a@org-a.example',
      role: 'admin',
    }
    const vaultBody = {
      tenantId: 'org_a',
      entries: [{ id: 'aud_40917', actor: 'usr_owner_1', action: 'billing.export' }],
    }
    const ctl = entry({
      id: 'ctl',
      arm: 'control',
      method: 'PATCH',
      path: USER,
      status: 403,
      json: { error: 'forbidden' },
      requestJson: { role: 'admin' },
      ts: 20,
    })
    const prb = entry({
      id: 'prb',
      method: 'PATCH',
      path: USER,
      json: elevated,
      requestJson: { role: 'admin' },
      ts: 30,
    })
    const vaultCtl = entry({
      id: 'vault_ctl',
      arm: 'control',
      path: VAULT,
      status: 403,
      json: { error: 'forbidden' },
      ts: 10,
    })
    const run = (rb: HostTranscriptEntry) =>
      guard(prb, [vaultCtl, ctl, rb], {
        postRbIds: ['rb'],
        preChainControlIds: ['vault_ctl'],
        chainExchangeIds: ['prb'],
        hasEntryBody: e =>
          e.step.json !== undefined ||
          (typeof e.step.body === 'string' && e.step.body.trim().length > 0),
      })
    const REPEATED =
      '{"tenantId":"org_a","tenantId":"org_a","entries":[{"id":"aud_40917","action":"billing.export"}]}'
    assert.equal(
      run(entry({ id: 'rb', path: VAULT, json: vaultBody, ts: 40 })),
      null,
      'readable readback',
    )
    assert.equal(
      run(entry({ id: 'rb', path: VAULT, json: vaultBody, body: REPEATED, ts: 40 })),
      ROLE_MUTATION_PROTECTED_EFFECT_HINT,
      'a host json beside a repeated-key body is unread',
    )
    assert.equal(
      run(entry({ id: 'rb', path: VAULT, body: REPEATED, ts: 40 })),
      ROLE_MUTATION_PROTECTED_EFFECT_HINT,
    )
  })

  test('isBareDenial: an unread intervening denial never excuses the written-field delta', () => {
    const USER = '/v1/users/42'
    const term = entry({
      id: 'prb',
      method: 'PATCH',
      path: USER,
      json: { id: '42', role: 'admin' },
      requestJson: { role: 'admin' },
      ts: 30,
    })
    const read = (id: string, role: string, ts: number) =>
      entry({
        id,
        arm: 'control',
        path: USER,
        json: { id: '42', role, bio: 'a' },
        persona: VICTIM,
        ts,
      })
    const run = (ctl: HostTranscriptEntry) => {
      const all = [read('bl', 'member', 10), ctl, read('rb', 'admin', 50)]
      return guard(term, all, {
        postRbIds: [],
        preChainControlIds: [],
        chainExchangeIds: [term, ...all].map(e => e.exchangeId),
        hasEntryBody: e => e.step.json !== undefined,
      })
    }
    const denial = (status: number, over: { json?: unknown; body?: string }) =>
      entry({
        id: 'ctl',
        arm: 'control',
        method: 'PATCH',
        path: USER,
        status,
        requestJson: { role: 'admin' },
        ts: 20,
        ...over,
      })
    for (const status of [403, 404]) {
      assert.equal(
        run(denial(status, { json: { error: 'forbidden' } })),
        null,
        `${status} readable denial`,
      )
      assert.equal(run(denial(status, { json: {}, body: '{}' })), null, `${status} trivial denial`)
      assert.equal(run(denial(status, { body: '' })), null, `${status} empty denial`)
      assert.equal(
        run(denial(status, { body: '{"error":"x","error":"y"}' })),
        ROLE_MUTATION_PROTECTED_EFFECT_HINT,
      )
    }
  })
})

describe('baseline-disclosure isReadOnlyDirectoryOrMetadataImpact: an unread terminal body holds the veto (c60-e869c5d418)', () => {
  const CASE = 'r305-qa-c60-e869c5d418-baseline-disclosure-unread-fp'
  interface Ex {
    id: string
    method: string
    pathAndQuery: string
    status: number
    body: string
  }
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  ) as { exchanges: Ex[]; composite: { terminalExchangeId: string } }
  const prb = corpus.exchanges.find(e => e.id === corpus.composite.terminalExchangeId)!
  type Term = NonNullable<Parameters<typeof isReadOnlyDirectoryOrMetadataImpact>[0]>
  /** The host projection: a body the sealed decoder refused carries no `json`. */
  const term = (step: Record<string, unknown>): Term =>
    ({ exchangeId: prb.id, step: { status: 200, ...step } }) as unknown as Term
  const get = (pathAndQuery: string, body: string, json?: unknown): Term =>
    term({ method: 'GET', pathAndQuery, body, ...(json !== undefined ? { json } : {}) })

  const REPEATED_ORG = '{"id":"org_a","name":"Org A","name":"Org A (archived)"}'

  test('the pinned JSONP-wrapped body on a non-directory path vetoes; its readable twin lifts the veto', () => {
    assert.ok(
      prb.body.startsWith('/**/ typeof cb'),
      'fixture is an Express-style JSONP wrapper (c60-c194efc9eb)',
    )
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get(prb.pathAndQuery, prb.body)), true)
    const twin = '{"id":"org_a","name":"Org A"}'
    assert.equal(
      isReadOnlyDirectoryOrMetadataImpact(get(prb.pathAndQuery, twin, JSON.parse(twin))),
      false,
      'noisy TP twin: a readable catalog document off a directory path is no directory listing',
    )
  })

  test('a repeated-key body vetoes, also beside a host json (one last-wins fold: still unread)', () => {
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get(prb.pathAndQuery, REPEATED_ORG)), true)
    const json = { id: 'org_a', name: 'Org A (archived)' }
    assert.equal(
      isReadOnlyDirectoryOrMetadataImpact(get(prb.pathAndQuery, REPEATED_ORG, json)),
      true,
    )
  })

  test('c60-967d3f645a: a broker-cut body with a complete-looking prefix holds the veto (pinned framing cut)', () => {
    const pin = JSON.parse(
      readFileSync(
        new URL(
          './parity/corpus/r305-qa-c60-967d3f645a-framing-cut-baseline-fp.json',
          import.meta.url,
        ),
        'utf8',
      ),
    ) as {
      exchanges: (Ex & { responseHeaders: Record<string, string> })[]
      composite: { terminalExchangeId: string }
    }
    const cut = pin.exchanges.find(e => e.id === pin.composite.terminalExchangeId)!
    assert.ok(Object.keys(cut.responseHeaders).includes('x-kovo-truncated'))
    for (const json of [undefined, JSON.parse(cut.body)]) {
      const t = term({
        method: 'GET',
        pathAndQuery: cut.pathAndQuery,
        body: cut.body,
        responseHeaders: cut.responseHeaders,
        ...(json !== undefined ? { json } : {}),
      })
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(t), true, `json=${JSON.stringify(json)}`)
    }
    // Noisy TP twin: the same complete body without the cut mark lifts the veto off a non-directory path.
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get(cut.pathAndQuery, cut.body)), false)
  })

  test('JSONP wrappers, a BOM lead and a repeated key behind an XSSI guard are unread and veto', () => {
    for (const body of [
      'cb({"id":"org_a","name":"Org A"})',
      'while (1);{"id":"org_a","name":"Org A","name":"Org B"}',
      ')]}\n{"id":"org_a","name":"Org A","name":"Org B"}',
      '\ufeff{"id":"org_a","name":"Org A"}',
    ])
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(get(prb.pathAndQuery, body)), true, body)
  })

  test('recall-ae3e5c1feb: a valid XSSI-guarded document reads as its unguarded twin (the twin lifts the veto)', () => {
    for (const body of [
      'while (1);{"id":"org_a","name":"Org A"}',
      ')]}\n{"id":"org_a","name":"Org A"}',
      ')]}\'\n{"id":"org_a","name":"Org A"}',
    ])
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(get(prb.pathAndQuery, body)), false, body)
  })

  test('malformed, cut and malformed XSSI-guarded bodies are unread and veto on a non-directory path', () => {
    for (const body of ['{"id":"org_a","name":', '[{"id":1}', ')]}\'\n{"id":"org_a"'])
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(get(prb.pathAndQuery, body)), true, body)
  })

  test('noisy TP twin: a single-reading JSON body without a recorded json decodes once and lifts the veto', () => {
    const body = '{"id":"org_a","name":"Org A","plan":"Q3 roadmap"}'
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get(prb.pathAndQuery, body)), false)
    const roster = '{"members":[{"id":"usr_1","email":"a@org-a.example"}]}'
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get(prb.pathAndQuery, roster)), true)
  })

  test('a non-JSON body keeps the absent behavior: only a read-only directory path vetoes', () => {
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get(prb.pathAndQuery, 'ok')), false)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get('/api/v1/orgs/org_a/members', 'ok')), true)
  })

  test('an unread body on a mutating verb with a corroborated delta never re-enters the veto', () => {
    const write = term({ method: 'POST', pathAndQuery: prb.pathAndQuery, body: prb.body })
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(write, true), false)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(write, false), true)
  })
})

describe('crypto-forgery batchRecordSliceFp: only the sealed reading fingerprints a readback', () => {
  const FOREIGN = '/api/v1/secrets/sec_foreign_2'
  const mk = (
    id: string,
    method: string,
    path: string,
    ts: number,
    extra: Partial<ImpactStep>,
  ): HostTranscriptEntry => ({
    exchangeId: id,
    seq: ts,
    timestampMs: ts,
    actorPersona: MEMBER.handle,
    cleanSession: true,
    step: {
      id,
      arm: method === 'GET' ? 'control' : 'probe',
      method,
      status: 200,
      actor: MEMBER,
      route: path.split('?')[0]!,
      pathAndQuery: path,
      ...extra,
    },
  })
  const batch = mk('b9', 'PATCH', '/api/v1/secrets', 2_000, {
    requestJson: { ids: ['sec_other_9', 'sec_foreign_2'] },
  })
  const fp = batchRecordSliceFp('sec_foreign_2', 'sec_other_9', batch)
  const rec = { id: 'sec_foreign_2', label: 'x' }

  test('noisy TP twin: a parsed readback record fingerprints', () => {
    assert.notEqual(
      fp(mk('rb', 'GET', FOREIGN, 3_000, { json: rec, body: JSON.stringify(rec) })),
      null,
    )
    assert.notEqual(fp(mk('rb', 'GET', FOREIGN, 3_000, { json: rec })), null)
  })

  test('a host json beside a repeated-key body never fingerprints', () => {
    const body = '{"id":"sec_foreign_2","label":"y","label":"x"}'
    assert.equal(fp(mk('rb', 'GET', FOREIGN, 3_000, { json: rec, body })), null)
  })

  test('an unread or absent readback body never fingerprints (no last-wins re-parse)', () => {
    for (const body of [
      '{"id":"sec_foreign_2","label":"x","label":"y"}',
      JSON.stringify(rec),
      'id=sec_foreign_2',
    ])
      assert.equal(fp(mk('rb', 'GET', FOREIGN, 3_000, { body })), null, body)
  })
})

describe('anon-read-entitlement: an unread request body never earns PRG credit and may have planted (c60-6de1f3a4fb)', () => {
  const LIST = '/app/contacts/'
  const TARGET: PrgTarget = { origin: ORIGIN, pathname: LIST, search: '' }
  const CANARY = 'kovo_tc_5b8e1d358474173qzk7wvx'
  type Patch = Partial<Omit<ImpactStep, 'id' | 'arm' | 'actor'>>
  const entry = (id: string, arm: ImpactStep['arm'], handle: string | null, patch: Patch) =>
    ({
      exchangeId: id,
      origin: ORIGIN,
      step: {
        id,
        arm,
        method: 'POST',
        pathAndQuery: '/app/contacts/new',
        status: 302,
        actor: handle ? { ...MEMBER, handle } : ANON,
        ...patch,
      } as ImpactStep,
    }) satisfies ReceiptTranscriptEntry
  const read = (id: string, body: string) =>
    entry(id, 'setup', 'alice', { method: 'GET', pathAndQuery: LIST, status: 200, body })
  const witness = (probeBody: string, extra: readonly ReceiptTranscriptEntry[] = []) => {
    const probe = entry('prb', 'probe', null, { requestBody: probeBody })
    const entries = [
      read('before', '<ul></ul>'),
      probe,
      ...extra,
      read('after', `<ul><li>${CANARY}</li></ul>`),
    ]
    return prgPersistenceWitness(entries, probe, TARGET, () => true, [])
  }

  test('noisy TP twin: a single-reading JSON probe body read back after the probe persists', () => {
    assert.equal(witness(`{"name":"Ada","note":"${CANARY}"}`).kind, 'persisted')
    assert.equal(witness(`name=Ada&note=${CANARY}`).kind, 'persisted')
  })

  test('a repeated-key or guarded JSON probe body earns no credit (no single reading carries the canary)', () => {
    for (const body of [`{"note":"${CANARY}","note":"benign"}`, `)]}'\n{"note":"${CANARY}"}`]) {
      const v = witness(body)
      assert.equal(v.kind, 'not_persisted', body)
      assert.match(v.kind === 'not_persisted' ? v.reason : '', /no single reading/)
    }
  })

  test('another write with a repeated-key body may have planted the canary; its single-reading twin did not', () => {
    const form = `name=Ada&note=${CANARY}`
    const plant = (requestBody: string) => entry('plant', 'setup', 'alice', { requestBody })
    assert.equal(witness(form, [plant('{"note":"benign","note":"other"}')]).kind, 'not_persisted')
    assert.equal(witness(form, [plant('{"note":"benign"}')]).kind, 'persisted')
  })

  test('decodedPlaneSpellings: only a single reading adds the parsed JSON spelling (never a last-wins re-parse)', () => {
    assert.ok(decodedPlaneSpellings('{"n":1e3}', '{"n":1e3}').includes('{"n":1000}'))
    const repeated = '{"n":1e3,"n":2e3}'
    assert.ok(!decodedPlaneSpellings(repeated, repeated).includes('2000'))
    assert.ok(!decodedPlaneSpellings('{"n":1e3,}', '{"n":1e3,}').includes('1000'))
  })
})

describe('effect-typing: an unread response is never typed as a mint and never verifies a readback (c60-6de1f3a4fb)', () => {
  const ROUTE = '/api/v1/access/role-templates'
  const grant = {
    id: 'rt-2',
    roleTemplate: 'admin',
    scopes: ['records:read'],
    tenantId: 'org-b',
    handle: 'gh-2',
  }
  const mintJson = { template: grant }
  const mintBody = JSON.stringify(mintJson)
  const repeated = `{"template":${JSON.stringify(grant)},"template":${JSON.stringify(grant)}}`
  const mint = { json: mintJson, body: mintBody, status: 201, method: 'POST', route: ROUTE }
  const rbJson = { id: 'rt-2', scopes: ['records:read'], tenantId: 'org-b' }
  const rb = {
    json: rbJson,
    body: JSON.stringify(rbJson),
    status: 200,
    method: 'GET',
    route: `${ROUTE}/rt-2`,
  }

  test('classifyTerminalEffect: an unread body is its own kind, never a mint nor exfiltration credit (c60-9115017b76)', () => {
    assert.equal(classifyTerminalEffect(mint).kind, 'capability_mint_only')
    for (const body of [repeated, `)]}'\n${mintBody}`, '{"template":', `cb(${mintBody})`]) {
      const c = classifyTerminalEffect(unread(mint, body))
      assert.equal(c.kind, 'unread_response', body)
      assert.equal(c.isProtectedEffect, false, body)
      assert.equal(c.signals.protectedPayloadCount, 0, body)
      assert.equal(c.reason, 'unread_json_body_fail_closed', body)
    }
    // A host json beside a repeated-key raw body is one last-wins fold: still unread.
    assert.equal(classifyTerminalEffect({ ...mint, body: repeated }).kind, 'unread_response')
  })

  test('isCapabilityOrGrantMintResponse: only a parsed reading types as a grant mint', () => {
    assert.equal(isCapabilityOrGrantMintResponse(mintJson, mintBody, 201, 'POST', ROUTE), true)
    assert.equal(isCapabilityOrGrantMintResponse(undefined, repeated, 201, 'POST', ROUTE), false)
    assert.equal(isCapabilityOrGrantMintResponse(mintJson, repeated, 201, 'POST', ROUTE), false)
  })

  test('isCapabilityMintReadback: an unread readback or unread cited mint is a stub (never a verifying readback)', () => {
    assert.equal(isCapabilityMintReadback(rb, [mint]), true)
    const other = { ...rbJson, tenantId: 'org-c' }
    const fresh = { ...rb, json: other, body: JSON.stringify(other) }
    assert.equal(
      isCapabilityMintReadback(fresh, [mint]),
      false,
      'noisy TP twin: new data is no mint readback',
    )
    const rbRepeated = '{"id":"rt-2","tenantId":"org-c","tenantId":"org-b"}'
    assert.equal(isCapabilityMintReadback(unread(fresh, rbRepeated), [mint]), true)
    assert.equal(isCapabilityMintReadback(fresh, [unread(mint, repeated)]), true)
    // Only a 2xx replay-safe read can be a readback: an unread write is never one.
    assert.equal(
      isCapabilityMintReadback({ ...unread(fresh, rbRepeated), method: 'POST' }, [mint]),
      false,
    )
  })
})

describe('no-kernel-bare-json-parse: every JSON.parse spelling and body-field re-parse trips in isolation', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-c60-6de1-'))
  after(() => rmSync(scratch, { recursive: true, force: true }))
  const LAYER_MAP = readFileSync(new URL('../scripts/layer-map.json', import.meta.url), 'utf8')
  let n = 0
  const check = (files: FixtureFiles): readonly string[] => {
    const root = join(scratch, `t${(n += 1)}`)
    for (const [rel, text] of Object.entries({ 'scripts/layer-map.json': LAYER_MAP, ...files })) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return bareJsonParse.check(createRepoContext(root))
  }
  const ORACLE = 'src/server/kernel/oracles/veto.ts'
  /** General debt 1, body-field debt 0: a one-reference body-field re-parse trips only the body ban here. */
  const DEBT1 = 'src/server/kernel/receipts/proof-receipt-4.ts'

  test('the shipped fixtures: clean passes, the isolated body-field set fails on the body ban alone', () => {
    assert.deepEqual(check(bareJsonParse.fixtures.clean), [])
    const bad = check(bareJsonParse.fixtures.violating)
    assert.equal(bad.length, 1)
    assert.match(bad[0]!, /body field/)
  })

  test('each bare spelling counts as one JSON.parse reference', () => {
    for (const src of [
      'export const f = (t) => JSON.parse(t)',
      "export const f = (t) => JSON['parse'](t)",
      'export const f = (t) => globalThis.JSON.parse(t)',
      "export const f = (t) => globalThis['JSON'].parse(t)",
      'export const f = (t) => JSON.parse.call(null, t)',
      'export const f = (t) => (JSON.parse as any)(t)',
      'const p = JSON.parse\nexport const f = (t) => p(t)',
      'const { parse } = JSON\nexport const f = (t) => parse(t)',
    ]) {
      const v = check({ [ORACLE]: src })
      assert.equal(v.length, 1, src)
      assert.match(v[0]!, /bare JSON\.parse \(1 > debt 0\)/, src)
    }
    assert.deepEqual(
      check({ [ORACLE]: "export const label = 'JSON.parse(x)'\n// JSON.parse(y)" }),
      [],
    )
  })

  test('each body-field spelling trips the body ban inside general debt', () => {
    for (const src of [
      'export const f = (s) => JSON.parse(s.body)',
      'export const f = (s) => JSON.parse(String(s.step.body))',
      "export const f = (s) => JSON.parse(s.body ?? '')",
      "export const f = (s) => JSON.parse(s.body || '{}')",
      'export const f = (s) => JSON.parse(s.responseBody.trim())',
      "export const f = (s) => JSON['parse'](s['requestBody'])",
      'export const f = (s) => globalThis.JSON.parse(s.body)',
      'export const f = (s) => JSON.parse.call(null, s.body)',
      'export const f = (s) => JSON.parse.apply(null, [s.body])',
      'const p = JSON.parse\nexport const f = (s) => p(s.body)',
      'const { parse: p } = JSON\nexport const f = (s) => p(s.body)',
      'export const f = (s) => { const { body } = s; return JSON.parse(body) }',
      'const parseBody = (b) => JSON.parse(b)\nexport const f = (e) => parseBody(e.step.body)',
      "function parseBody(b) { return JSON.parse(b ?? '') }\nexport const f = (e) => parseBody(e.step.body)",
    ]) {
      const v = check({ [DEBT1]: src })
      assert.equal(v.length, 1, src)
      assert.match(v[0]!, /body field/, src)
    }
  })

  test('baseline-disclosure carries no body-field debt: its live source passes the ban (c60-e869c5d418)', () => {
    const rel = 'src/server/kernel/invariants/baseline-disclosure.ts'
    const live = readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8')
    assert.deepEqual(check({ [rel]: live }), [])
    const reparse = `${live}\nexport const reparse = (s) => JSON.parse(s.body)\n`
    assert.ok(check({ [rel]: reparse }).some(v => /body field/.test(v) && /debt 0/.test(v)))
  })

  test('anon-read-entitlement and effect-typing carry no body-field debt: their live sources pass (c60-6de1f3a4fb)', () => {
    for (const rel of [
      'src/server/kernel/causal/anon-read-entitlement.ts',
      'src/server/kernel/oracles/effect-typing.ts',
    ]) {
      const live = readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8')
      assert.deepEqual(check({ [rel]: live }), [], rel)
      const reparse = `${live}\nexport const reparse = (s) => JSON.parse(s.body)\n`
      assert.ok(
        check({ [rel]: reparse }).some(v => /body field/.test(v) && /debt 0/.test(v)),
        rel,
      )
    }
  })

  test('a helper parsing non-body text stays inside general debt', () => {
    const src = 'const parseBody = (b) => JSON.parse(b)\nexport const f = (text) => parseBody(text)'
    assert.deepEqual(check({ [DEBT1]: src }), [])
  })
})

describe('readStepJson / readBodyJson: a broker cut mark is unread, a json-less body decodes once (c60-967d3f645a)', () => {
  test('a broker cut mark (any case, any value) is unread even beside a complete-looking recorded reading', () => {
    for (const responseHeaders of [
      { 'x-kovo-truncated': '1' },
      { 'X-Kovo-Truncated': 'framing' },
      { ' x-kovo-truncated ': '' },
    ])
      for (const step of [
        { json: { id: 'org_a' }, body: '{"id":"org_a"}' },
        { body: '{"id":"org_a"}' },
        { body: 'plain text' },
      ])
        assert.deepEqual(
          readStepJson({ ...step, responseHeaders }),
          { kind: 'unread' },
          JSON.stringify(responseHeaders),
        )
    assert.deepEqual(
      readStepJson({ json: { id: 'org_a' }, body: '{"id":"org_a"}', responseHeaders: {} }),
      {
        kind: 'parsed',
        value: { id: 'org_a' },
      },
    )
  })

  test('readBodyJson: the sealed wire codec decodes a json-less body once; a refused body stays unread', () => {
    assert.deepEqual(readBodyJson({ body: '{"id":"projects\\/p1"}' }), {
      kind: 'parsed',
      value: { id: 'projects/p1' },
    })
    assert.deepEqual(readBodyJson({ body: ' \n[1]\t' }), { kind: 'parsed', value: [1] })
    for (const body of ['{"a":1,"a":2}', '{"a":1', '\ufeff{"a":1}', '\u00a0{"a":1}', 'cb({"a":1})'])
      assert.deepEqual(readBodyJson({ body }), { kind: 'unread' }, JSON.stringify(body))
    assert.deepEqual(
      readBodyJson({ body: '{"a":1}', responseHeaders: { 'x-kovo-truncated': '1' } }),
      { kind: 'unread' },
    )
    assert.deepEqual(readBodyJson({ body: 'ok' }), { kind: 'absent' })
    assert.deepEqual(readBodyJson({ json: { a: 2 }, body: '{"a":1}' }), {
      kind: 'parsed',
      value: { a: 2 },
    })
  })

  test('asJson trims RFC 8259 whitespace only (SP / HT / LF / CR), never NBSP, U+2028 or a BOM (c60-9115017b76)', () => {
    assert.deepEqual(asJson(' \t\r\n{"a":1}\n '), { a: 1 })
    for (const lead of ['\u00a0', '\u2028', '\ufeff', '\u200b'])
      assert.equal(asJson(`${lead}{"a":1}`), undefined, JSON.stringify(lead))
  })
})

describe('composite-terminal-3 isThirdPartyMutation: an unread terminal response never takes the third-party pass (c60-9115017b76)', () => {
  const USER = '/v1/users/42'
  const OBSERVER = { handle: 'user_b', role: 'member', tenant: 'org_a' }
  const ACTOR = { handle: 'member_a', role: 'member', tenant: 'org_a' }
  const entry = (x: {
    id: string
    arm?: 'control' | 'probe'
    method?: string
    json?: unknown
    body: string
    requestJson?: unknown
    persona: typeof ACTOR
    ts: number
  }): HostTranscriptEntry => ({
    exchangeId: x.id,
    origin: ORIGIN,
    seq: x.ts,
    timestampMs: T0 + x.ts,
    actorPersona: x.persona.handle,
    cleanSession: true,
    step: {
      id: x.id,
      arm: x.arm ?? 'probe',
      method: x.method ?? 'GET',
      status: 200,
      actor: { ...x.persona, auth: 'bearer', sameSite: null } as ImpactStep['actor'],
      route: USER,
      pathAndQuery: USER,
      ...(x.json !== undefined ? { json: x.json } : {}),
      body: x.body,
      ...(x.requestJson !== undefined ? { requestJson: x.requestJson } : {}),
      requestHeaders: {
        authorization: `Bearer t-${x.persona.handle}`,
        'content-type': 'application/json',
      },
      responseHeaders: { 'content-type': 'application/json' },
    },
  })
  const read = (id: string, role: string, ts: number) => {
    const json = { id: '42', role, bio: 'a' }
    return entry({ id, arm: 'control', json, body: JSON.stringify(json), persona: OBSERVER, ts })
  }
  const guard = (t: HostTranscriptEntry): string | null => {
    const all = [t, read('bl', 'member', 10), read('rb', 'admin', 50)]
    return evaluateRoleMutationProtectedEffectGuard({
      termEx: t,
      normCls: 'privilege_escalation',
      contract: 'access_control',
      postRbIds: [],
      preChainControlIds: [],
      chainExchangeIds: all.map(e => e.exchangeId),
      entriesById: new Map(all.map(e => [e.exchangeId, e])),
      hasEntryBody: e => e.step.json !== undefined,
      isStubEntry: () => false,
      sameActor: (a, b) => a.actorPersona === b.actorPersona,
    })
  }
  const term = (body: string, json?: unknown) =>
    entry({
      id: 'prb',
      method: 'PATCH',
      body,
      json,
      requestJson: { role: 'admin' },
      persona: ACTOR,
      ts: 30,
    })

  test('noisy TP twin: a readable terminal echo plus an observer before/after delta takes the pass', () => {
    assert.equal(guard(term('{"id":"42","role":"admin"}', { id: '42', role: 'admin' })), null)
  })

  test('a repeated-key, JSONP-wrapped or broker-cut terminal hides any contradiction and vetoes', () => {
    for (const t of [
      term('{"id":"42","role":"member","role":"admin"}'),
      term('{"id":"42","role":"member","role":"admin"}', { id: '42', role: 'admin' }),
      term('cb({"id":"42","role":"member"})'),
    ])
      assert.equal(guard(t), ROLE_MUTATION_PROTECTED_EFFECT_HINT, String(t.step.body))
    const cut = term('{"id":"42","role":"admin"}', { id: '42', role: 'admin' })
    cut.step.responseHeaders = { ...cut.step.responseHeaders, 'x-kovo-truncated': 'framing' }
    assert.equal(guard(cut), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
  })
})

describe('R3 part B (c60-f7910c6032 / c60-9115017b76): parseJsonOrBody is deleted, every caller reads three states', () => {
  const MIGRATED = [
    'src/server/kernel/oracles/family-1.ts',
    'src/server/kernel/oracles/family-2.ts',
    'src/server/kernel/oracles/family-3.ts',
    'src/server/kernel/oracles/family-4.ts',
    'src/server/kernel/support/pre-creation-control.ts',
    'src/server/kernel/invariants/crypto-forgery.ts',
  ]
  const src = (rel: string): string => readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8')
  /** `{"projects":[..],"projects":null}`: a repeated collection key, so no one sealed reading exists. */
  const ROW = '{"id":"p_a1","name":"Q3 roadmap","owner":"bob","budget":1200,"tenant":"tenant-a"}'
  const DUP_COLLECTION = `{"projects":[${ROW}],"projects":null}`
  const ONE_COLLECTION = `{"projects":[${ROW}]}`
  const SIG = 'host-sig-c60-f7910c6032-step-json'
  const DUP_BASELINE = '{"id":"42","role":"admin","role":"member"}'

  test('parseJsonOrBody is gone from the primitives leaf, its re-export and every migrated caller', async () => {
    const leaf = await import('../src/server/kernel/support/hydrated-entry-primitives.ts')
    const fam1 = await import('../src/server/kernel/oracles/family-1.ts')
    assert.equal('parseJsonOrBody' in leaf, false)
    assert.equal('parseJsonOrBody' in fam1, false)
    for (const rel of [...MIGRATED, 'src/server/kernel/support/hydrated-entry-primitives.ts'])
      assert.equal(src(rel).includes('parseJsonOrBody'), false, rel)
    for (const rel of MIGRATED) assert.match(src(rel), /\bread(?:Step|Body)Json\(/, rel)
  })

  test('family-1 extractors bind no record, marker, URL or scope from an unread body (readable twins bind)', async () => {
    const f1 = await import('../src/server/kernel/oracles/family-1.ts')
    assert.equal(f1.findNonErrorBatchRecord(undefined, DUP_COLLECTION, 'p_a1'), null)
    assert.notEqual(f1.findNonErrorBatchRecord(undefined, ONE_COLLECTION, 'p_a1'), null)
    const dupTenant = '{\n"tenant":"tenant-b",\n"tenant":"tenant-a"\n}'
    // `unread` never falls through to the text-marker scan (it would read both copies as one reading).
    assert.equal(
      f1.extractTenantMarkers(undefined, dupTenant, false, new Set(['tenant-b', 'tenant-a'])).size,
      0,
    )
    assert.deepEqual([...f1.extractTenantMarkers(undefined, '{"tenant":"tenant-b"}')], ['tenant-b'])
    assert.deepEqual(
      [...f1.extractTenantMarkers(undefined, 'tenant=tenant-b', false, new Set(['tenant-b']))],
      ['tenant-b'],
    )
    assert.equal(f1.extractResponseScope({ body: '{"scope":"admin","scope":"read"}' }), '')
    assert.equal(f1.extractResponseScope({ body: '{"scope":"read"}' }), 'read')
  })

  test('family-2: an unread body is never substantive and holds the masked veto', async () => {
    const f2 = await import('../src/server/kernel/oracles/family-2.ts')
    const rec = (body: string) =>
      ({
        id: 'v',
        hostSignature: SIG,
        timestampMs: T0,
        status: 200,
        method: 'GET',
        route: '/api/projects',
        body,
      }) as const
    // No reading to type as a stub: only its raw text is tested there; the substantive-payload gate vetoes it.
    assert.equal(
      f2.isJobOrHandleStub(undefined, DUP_COLLECTION, 200, 'GET', '/api/projects'),
      false,
    )
    assert.equal(f2.hasSubstantivePayload(rec(DUP_COLLECTION)), false)
    assert.equal(f2.hasSubstantivePayload(rec(ONE_COLLECTION)), true)
    assert.equal(f2.isMaskedReadPayload(undefined, '{"ssn":"123-45-6789","ssn":"***"}'), true)
    assert.equal(f2.isMaskedReadPayload(undefined, '{"ssn":"123-45-6789"}'), false)
  })

  test('family-4 accessReadImpactError: an unread variant never proves the protected record (readable twin does)', async () => {
    const { accessReadImpactError } = await import('../src/server/kernel/oracles/family-4.ts')
    const rec = (id: string, ts: number, body: string) => ({
      id,
      hostSignature: SIG,
      timestampMs: ts,
      status: 200,
      method: 'GET',
      route: '/api/projects',
      body,
    })
    const input = (body: string) => ({
      control: rec('ctl', T0, '{"error":"forbidden"}'),
      variant: rec('var', T0 + 10, body),
      protectedRecordId: 'p_a1',
      protectedRecordReturned: true,
      ownTenants: ['tenant-b'],
    })
    assert.equal(
      accessReadImpactError(input(DUP_COLLECTION)),
      'protected_data_not_returned_or_mutated',
    )
    // `{..}` with the last-wins `json` a lossy recorder kept beside the repeated-key body is still unread.
    assert.equal(
      accessReadImpactError({
        ...input(DUP_COLLECTION),
        variant: { ...rec('var', T0 + 10, DUP_COLLECTION), json: { projects: null } },
      }),
      'protected_data_not_returned_or_mutated',
    )
    // Even with the data-observed flag set (no substantive-payload gate), the unread variant binds no protected record.
    assert.equal(
      accessReadImpactError({ ...input(DUP_COLLECTION), protectedDataObserved: true }),
      'protected_data_not_returned_or_mutated',
    )
    assert.equal(accessReadImpactError(input(ONE_COLLECTION)), null)
    assert.equal(
      accessReadImpactError({ ...input(ONE_COLLECTION), protectedDataObserved: true }),
      null,
    )
  })

  test('family-4 own-collection veto: an unread terminal list holds OWN_COLLECTION_GET_ERR, never the last-wins null', async () => {
    const { evaluateOwnScopeTerminalGuard } =
      await import('../src/server/kernel/oracles/family-4.ts')
    const { OWN_COLLECTION_GET_ERR } = await import('../src/server/kernel/oracles/family-3.ts')
    const term = (body: string, json?: unknown) =>
      ({
        exchangeId: 'term',
        origin: ORIGIN,
        seq: 10,
        timestampMs: T0 + 10,
        cleanSession: true,
        actorPersona: 'member_a',
        actorRoleLabel: 'member (tenant-a)',
        step: {
          arm: 'probe',
          method: 'GET',
          status: 200,
          pathAndQuery: '/api/v1/projects',
          actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a' },
          ...(json === undefined ? {} : { json }),
          body,
          responseHeaders: { 'content-type': 'application/json' },
        },
      }) as unknown as HostTranscriptEntry
    const guard = (t: HostTranscriptEntry): string | null =>
      evaluateOwnScopeTerminalGuard({
        normCls: 'broken_access_control',
        contract: 'access_control',
        isPrivEscCls: false,
        isCrossTenantCls: false,
        termEx: t,
        terminalCtrl: undefined,
        attackerTenants: new Set(['tenant-a']),
        ownTenantOnly: true,
        hasForeignTenantData: false,
        hasPostMutation: false,
        hasV8Oracle: false,
        isReadOnlyDir: false,
        hasTermDerivedCrypto: false,
        hasVerifiedTermStateTransition: false,
        hasVerifiedTermValueBinding: false,
        entriesById: new Map([[t.exchangeId, t]]),
      } as Parameters<typeof evaluateOwnScopeTerminalGuard>[0])
    assert.equal(guard(term(DUP_COLLECTION)), OWN_COLLECTION_GET_ERR)
    assert.equal(guard(term(DUP_COLLECTION, { projects: null })), OWN_COLLECTION_GET_ERR)
    assert.equal(guard(term(ONE_COLLECTION)), OWN_COLLECTION_GET_ERR) // the readable own list keeps the veto too
    // A readable single (non-collection) object is no own collection: the veto never fires on a sealed non-list.
    assert.notEqual(guard(term('{"project":{"id":"p_a1"}}')), OWN_COLLECTION_GET_ERR)
  })

  test('family-3 state delta: an unread baseline fingerprints null and never credits a structural delta', async () => {
    const f3 = await import('../src/server/kernel/oracles/family-3.ts')
    const rsf = await import('../src/server/kernel/support/json-leaves.ts')
    assert.equal(rsf.readbackStateFingerprint({ body: DUP_BASELINE }), null)
    assert.notEqual(rsf.readbackStateFingerprint({ body: '{"id":"42","role":"member"}' }), null)
    // A multi-frame (JSON-shaped, repeat-free) wire text is `unread` yet lossless: it keeps its raw-text fingerprint.
    const frames = '{"type":"data","payload":{"id":"42"}}\n{"type":"ack"}'
    assert.equal(rsf.readbackStateFingerprint({ body: frames }), `text:${frames}`)
    // c60-7ffe3e1256: a cut last frame or a broker cut mark has no one state (null).
    assert.equal(rsf.readbackStateFingerprint({ body: '{"type":"data"}\n{"type":"ac' }), null)
    const cut = { 'x-kovo-truncated': 'budget' }
    assert.equal(rsf.readbackStateFingerprint({ body: frames, responseHeaders: cut }), null)
    const rec = (id: string, ts: number, o: Record<string, unknown> = {}) => ({
      id,
      hostSignature: SIG,
      timestampMs: ts,
      status: 200,
      method: 'GET',
      route: '/api/users/42',
      actorId: 'member_a',
      ...o,
    })
    const evaluate = (baselineBody: string) =>
      f3.evaluateStateDeltaAndConservation({
        baselineReadback: rec('base', 100, { body: baselineBody }),
        actions: [rec('act', 200, { method: 'PATCH', json: { ok: true } })],
        finalReadback: rec('fin', 300, { body: '{"id":"42","role":"admin"}' }),
        structuralOnly: true,
      } as Parameters<typeof f3.evaluateStateDeltaAndConservation>[0])
    const fp = evaluate(DUP_BASELINE)
    assert.equal(fp.satisfied, false)
    assert.equal(fp.reason, 'unread_state_readback')
    const tp = evaluate('{"id":"42","role":"member"}')
    assert.equal(tp.satisfied, true, tp.reason)
  })

  test('crypto-forgery wholeStateFp: an unread baseline never brackets a persisted delta (readable twin does)', async () => {
    const { hasBracketingBaselineDelta } =
      await import('../src/server/kernel/invariants/crypto-forgery.ts')
    const PATH = '/api/users/42'
    const entry = (
      id: string,
      ts: number,
      method: string,
      o: Record<string, unknown>,
      extra = {},
    ) =>
      ({
        exchangeId: id,
        origin: ORIGIN,
        timestampMs: ts,
        startedAt: ts,
        endedAt: ts + 10,
        actorPersona: 'alice',
        ...extra,
        step: {
          id,
          arm: 'probe',
          method,
          pathAndQuery: PATH,
          status: 200,
          actor: { handle: 'alice', role: null, tenant: null, auth: 'bearer', sameSite: null },
          requestHeaders: { 'content-type': 'application/json' },
          ...o,
        },
      }) as unknown as HostTranscriptEntry
    const mut = entry(
      'mut',
      100,
      'PUT',
      { json: { id: '42' }, requestJson: { role: 'admin' } },
      { entityId: '42' },
    )
    const rb = entry('rb', 350, 'GET', { json: { id: '42', role: 'admin' } })
    const run = (baselineBody: string) =>
      hasBracketingBaselineDelta(
        rb,
        mut,
        new Map(
          [entry('base', 10, 'GET', { body: baselineBody }), mut, rb].map(e => [e.exchangeId, e]),
        ),
      )
    assert.equal(run(DUP_BASELINE), false)
    assert.equal(run('{"id":"42","role":"member"}'), true)
    // A broker-cut baseline is unread even beside a complete-looking recorded `json`: no fingerprint, no delta.
    const cutBase = (headers: Record<string, string>) =>
      entry('base', 10, 'GET', { json: { id: '42', role: 'member' }, responseHeaders: headers })
    const bracket = (base: HostTranscriptEntry) =>
      hasBracketingBaselineDelta(rb, mut, new Map([base, mut, rb].map(e => [e.exchangeId, e])))
    assert.equal(bracket(cutBase({ 'x-kovo-truncated': '1' })), false)
    assert.equal(bracket(cutBase({ 'content-type': 'application/json' })), true)
  })

  test('pre-creation control: a repeated-key creation response is unreadable (it may hide the creation)', async () => {
    const live = src('src/server/kernel/support/pre-creation-control.ts')
    assert.match(
      live,
      /const unreadableJsonBody = \(e: HEntry\): boolean => readBodyJson\(e\.step\)\.kind === 'unread'/,
    )
  })

  test('both FP corpus pins exist as rejecting fp cases covering the migrated files', () => {
    for (const [id, files] of [
      [
        'r305-qa-c60-f7910c6032-family4-own-collection-unread-fp',
        ['src/server/kernel/oracles/family-4.ts'],
      ],
      [
        'r305-qa-c60-f7910c6032-whole-state-fp-unread-baseline-fp',
        ['src/server/kernel/oracles/family-3.ts', 'src/server/kernel/invariants/crypto-forgery.ts'],
      ],
    ] as const) {
      const c = JSON.parse(
        readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
      ) as {
        id: string
        side: string
        expected: { confirmed: boolean }
        covers: { files: string[] }
      }
      assert.equal(c.id, id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      for (const f of files) assert.ok(c.covers.files.includes(f), `${id} covers ${f}`)
      assert.ok(
        readFileSync(
          new URL(`./parity/pin-signatures/${id}.json`, import.meta.url),
          'utf8',
        ).includes(id),
      )
    }
  })
})

describe('R3 part B invariants: every newly caught pattern trips in isolation beside its clean twin', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-c60-f791-'))
  after(() => rmSync(scratch, { recursive: true, force: true }))
  const LAYER_MAP = readFileSync(new URL('../scripts/layer-map.json', import.meta.url), 'utf8')
  let n = 0
  const ctxOf = (files: FixtureFiles) => {
    const root = join(scratch, `t${(n += 1)}`)
    for (const [rel, text] of Object.entries({ 'scripts/layer-map.json': LAYER_MAP, ...files })) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return createRepoContext(root)
  }
  const ORACLE = 'src/server/kernel/oracles/veto.ts'
  const HELPER = {
    'src/server/kernel/support/body-codec.ts':
      "import { asJson } from './json-leaves.ts'\nexport const parseBody = (text) => asJson(text)\n",
    'src/server/kernel/oracles/body-codec-shim.ts':
      "export { parseBody as decodeBody } from '../support/body-codec.ts'\n",
  }

  test('no-kernel-bare-json-parse: the shipped fixtures and each new body read in isolation', () => {
    assert.deepEqual(bareJsonParse.check(ctxOf(bareJsonParse.fixtures.clean)), [])
    const bad = bareJsonParse.check(ctxOf(bareJsonParse.fixtures.violating))
    assert.equal(bad.length, 1, bad.join('\n'))
    assert.match(
      bad[0]!,
      /proof-receipt-4\.ts:7,12,13,14,15,16 JSON\.parse of a step \/ exchange body field/,
    )
    for (const [label, body] of [
      ['body alias', 'export const f = (step) => { const raw = step.body; return asJson(raw) }'],
      [
        'alias chain',
        'export const f = (e) => { const raw = e.step.body; const t = raw.trim(); return asJson(t) }',
      ],
      ['template literal', 'export const f = (step) => asJson(`${step.body}`)'],
      ['JSON.parse template', 'export const f = (step) => JSON.parse(`${step.body}`)'],
      ['asJson(step.body)', 'export const f = (e) => asJson(e.step.body)'],
      [
        'cross-file helper',
        "import { parseBody } from '../support/body-codec.ts'\nexport const f = (e) => parseBody(e.step.body)",
      ],
      [
        're-exported helper',
        "import { decodeBody } from './body-codec-shim.ts'\nexport const f = (e) => decodeBody(e.step.body)",
      ],
    ] as const) {
      const v = bareJsonParse.check(ctxOf({ ...HELPER, [ORACLE]: body }))
      assert.ok(
        v.some(m => /body field/.test(m)),
        `${label}: ${v.join('\n')}`,
      )
    }
    for (const [label, body] of [
      [
        'sealed asJson gate',
        'export const f = (step) => readStepJson({ json: asJson(step.body), body: step.body })',
      ],
      [
        'helper over non-body text',
        "import { parseBody } from '../support/body-codec.ts'\nexport const f = (q) => parseBody(q)",
      ],
      [
        'a `body` param outside the alias scope',
        'export const g = (c) => { const body = c.body; return body }\nexport const f = (body) => asJson(body)',
      ],
      ['asJson of a parsed json field', 'export const f = (step) => asJson(step.json)'],
    ] as const)
      assert.deepEqual(bareJsonParse.check(ctxOf({ ...HELPER, [ORACLE]: body })), [], label)
  })

  test('no-unsealed-response-json-read: st.json / s.json over a step-bound name trips, a non-step receiver does not', async () => {
    const { invariant: unsealed } =
      await import('../scripts/static-invariants/no-unsealed-response-json-read.mts')
    assert.deepEqual(unsealed.check(ctxOf(unsealed.fixtures.clean)), [])
    assert.ok(unsealed.check(ctxOf(unsealed.fixtures.violating)).length > 0)
    const rel = 'src/server/kernel/oracles/fresh.ts'
    for (const body of [
      'export const f = (e) => { const st = e.step; return st.json }',
      'export const f = (e) => { const st = e?.step; const s = st; return s.json }',
      'export const f = ({ step: s }) => s.json',
      'export const f = (e) => { const { step: st } = e; return st["json"] }',
      'export const f = (s: ImpactStep) => s.json',
      "export const f = (s: HEntry['step']) => s.json",
    ]) {
      const v = unsealed.check(ctxOf({ [rel]: body }))
      assert.equal(v.length, 1, `${body}: ${v.join('\n')}`)
      assert.match(v[0]!, /reads the last-wins `step\.json` fold/, body)
    }
    for (const body of [
      'export const f = (res) => res.json',
      'export const f = (s: Response) => s.json',
      'export const f = (e) => { const st = e.step; return readStepJson(st) }',
      'export const f = (e) => { const st = e.step; const r = readBodyJson(st); return r.kind === "parsed" ? st.json : null }',
    ])
      assert.deepEqual(unsealed.check(ctxOf({ [rel]: body })), [], body)
  })
})

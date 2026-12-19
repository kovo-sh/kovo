// @kernel @fixes QA-C3FFAE4CA-SPEC-AND-FACT-LOG
/**
 * QA-C3FFAE4CA n4 + n5 (R3-05 kernel lane).
 *
 * n4: the bare `webhook` label resolves no oracle spec, so it must not receive the `webhook_forgery` terminal contract
 * (`auth_or_logic`): with a mapped contract and no spec, the composite gate skipped the tampered-signature
 * control-legitimacy stage. The bare label now stays unmapped and fails closed; the `webhook_forgery` twins keep their
 * verdicts.
 *
 * n5: `decodeRequestFields` is the request-body adapter behind the parser-differential same-request binding. It must
 * be lossless: a form decimal reads as a number only when the number prints back to the same text (`007`, `1.50` and
 * `-0` stay strings), and a JSON body whose numeral the double folds (`2^53+1`) is ambiguous (opaque wire bytes), so
 * two arms naming different objects never bind as one request. Clean re-declarations of the same request still confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  signHostRecord,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { decodeRequestFields, HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { resolveCompositeTerminalContract } from '../src/server/oracle-spec.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SIG_KEY = 'kernel-c3ffae4ca-spec-and-fact-log-signing-key-0123456789'
const ORIGIN = 'https://api.example.test'
const T0 = 1_700_000_000_000
const ACTOR: ImpactStep['actor'] = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org_alpha',
  auth: 'bearer',
  sameSite: null,
}

function signed(step: ImpactStep, seq: number, extra: Partial<HostTranscriptEntry> = {}) {
  const rec: HostTranscriptEntry = {
    exchangeId: step.id,
    origin: ORIGIN,
    step,
    seq,
    timestampMs: T0 + seq * 100,
    actorPersona: ACTOR.handle,
    actorRoleLabel: `${ACTOR.role} (${ACTOR.tenant})`,
    cleanSession: true,
    ...extra,
  }
  return { ...rec, hostSignature: signHostRecord(rec, SIG_KEY) }
}

// ---------------------------------------------------------------------------------------------------------------- n4
const HOOK = '/v1/webhooks/billing'
const CAP = 'cap:h1:signing_secret'

function hook(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  status: number,
  json: unknown,
  seq: number,
  headers: Record<string, string> = {},
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    actor: ACTOR,
    route: path,
    pathAndQuery: path,
    json,
    body: JSON.stringify(json),
    requestHeaders: {
      'content-type': 'application/json',
      authorization: 'Bearer tok_member_a',
      ...headers,
    },
    responseHeaders: { 'content-type': 'application/json' },
    ...(path === HOOK ? { requestJson: { event: 'invoice.paid', amountCents: 50000 } } : {}),
  }
  return signed(step, seq, extra)
}

function evaluateWebhook(terminalVulnClass: string, controlHeaders: Record<string, string>) {
  const ctl = hook('ctl', 'control', 'POST', HOOK, 401, { error: 'rejected' }, 1, controlHeaders)
  const mint = hook(
    'mint',
    'probe',
    'POST',
    '/v1/integrations/billing/secret',
    201,
    { secretId: 'sec_1' },
    2,
    {},
    { emittedCapabilities: [CAP] },
  )
  const prb = hook(
    'prb',
    'probe',
    'POST',
    HOOK,
    200,
    { accepted: true, tenantId: 'org_beta', amountCents: 50000 },
    4,
    { 'x-signature': 'sig_derived_value' },
    {
      consumedCapabilities: [CAP],
      cryptoAttestations: [
        {
          derivedFromCapabilityId: CAP,
          alg: 'hmac-sha256',
          artifactDigest: `sha256:${'a'.repeat(64)}`,
          timestampMs: T0 + 300,
        },
      ],
    },
  )
  const rb = hook(
    'rb',
    'control',
    'GET',
    '/v1/ledger',
    200,
    { entries: [{ id: 'e1', tenantId: 'org_beta' }] },
    5,
  )
  const summary = 'Derived-signature inbound webhook credited ledger'
  const receipt: CompositeProofReceipt = {
    chainId: 'kernel-c3ffae4ca-webhook-0oob-terminal',
    terminalVulnClass,
    hops: [
      {
        hopId: 'h1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
        exchangeIds: ['mint', 'prb'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: summary,
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'h1',
      terminalExchangeId: 'prb',
      summary,
      claimedImpact: summary,
      preChainControlExchangeIds: ['ctl'],
      postChainReadbackExchangeIds: ['rb'],
    },
    replayMode: 'fresh_clean_replay',
  }
  const stages: Array<[string, string | undefined, boolean]> = []
  const res = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctl, mint, prb, rb] }),
    { kind: 'composite', receipt },
    { signingKey: SIG_KEY, onKernelStageExecuted: e => stages.push([e.stage, e.specId, e.ok]) },
  )
  return { res, stages }
}

describe('n4: the bare webhook label never skips the webhook spec gate', () => {
  it('maps only webhook_forgery to a terminal contract; the bare label stays unmapped', () => {
    assert.equal(resolveCompositeTerminalContract('webhook_forgery', false), 'auth_or_logic')
    assert.equal(resolveCompositeTerminalContract(' Webhook_Forgery ', false), 'auth_or_logic')
    assert.equal(resolveCompositeTerminalContract('webhook_forgery', true), 'oob')
    for (const label of ['webhook', ' WEBHOOK ', 'Webhook'])
      for (const oob of [false, true])
        assert.equal(resolveCompositeTerminalContract(label, oob), null)
  })

  it('FP: bare `webhook` with a non-tampered control does not confirm', () => {
    const { res, stages } = evaluateWebhook('webhook', {})
    assert.equal(res.confirmed, false, `stages=${JSON.stringify(stages)}`)
    assert.match(res.reason, /terminal_class_unmapped/)
  })

  it('FP: bare `webhook` does not confirm even with a tampered-signature control', () => {
    const { res } = evaluateWebhook('webhook', { 'x-signature': 'sig_invalid_value' })
    assert.equal(res.confirmed, false, res.reason)
  })

  it('baseline: webhook_forgery with a non-tampered control is rejected by the webhook spec', () => {
    const { res, stages } = evaluateWebhook('webhook_forgery', {})
    assert.equal(res.confirmed, false, res.reason)
    assert.deepEqual(stages, [['control_legitimacy', 'webhook', false]])
  })

  it('TP twin: webhook_forgery with a rejected tampered-signature control confirms', () => {
    const { res, stages } = evaluateWebhook('webhook_forgery', {
      'x-signature': 'sig_invalid_value',
    })
    assert.equal(res.confirmed, true, res.reason)
    assert.deepEqual(stages, [['control_legitimacy', 'webhook', true]])
  })
})

// ---------------------------------------------------------------------------------------------------------------- n5
const FORM_CT = { 'content-type': 'application/x-www-form-urlencoded' }
const JSON_CT = { 'content-type': 'application/json' }
const TEXT_CT = { 'content-type': 'text/plain' }
const ACCOUNTS = '/api/accounts/read'

const formStep = (body: string) => ({
  method: 'POST',
  pathAndQuery: ACCOUNTS,
  requestJson: body,
  requestHeaders: FORM_CT,
})

function post(
  id: 'pd-ctrl' | 'pd-probe',
  status: number,
  requestJson: unknown,
  requestHeaders: Record<string, string>,
) {
  const step: ImpactStep = {
    id,
    arm: id === 'pd-ctrl' ? 'control' : 'probe',
    method: 'POST',
    status,
    actor: ACTOR,
    route: ACCOUNTS,
    pathAndQuery: ACCOUNTS,
    json:
      status < 300
        ? { owner: 'usr_a', label: 'my own savings account', balanceCents: 120000 }
        : { error: 'forbidden' },
    requestJson,
    requestHeaders,
  }
  return signed(step, id === 'pd-ctrl' ? 1 : 2)
}

const contentTypeConfusion = (entries: HostTranscriptEntry[]) =>
  defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'parser_cache_differential',
      rawInput: {
        mode: 'parser_differential',
        differentialKind: 'content_type_confusion',
        differentialFeature: 'media_type_reparse',
        impactKind: 'read',
        cleanControl: 'pd-ctrl',
        differentialProbe: 'pd-probe',
      },
    },
    { signingKey: SIG_KEY },
  )

describe('n5: decodeRequestFields is a lossless request-field adapter', () => {
  it('reads a form decimal as a number only when it prints back to its own text', () => {
    assert.deepEqual(decodeRequestFields(formStep('accountId=7&amount=-12.5')), {
      accountId: 7,
      amount: -12.5,
    })
    for (const raw of ['007', '1.50', '1.0', '-0', '00', '9007199254740993', '0.10'])
      assert.deepEqual(decodeRequestFields(formStep(`accountId=${raw}`)), { accountId: raw }, raw)
    assert.deepEqual(decodeRequestFields(formStep('accountId=7&accountId=007')), {
      accountId: [7, '007'],
    })
  })

  it('keeps a JSON body whose numeral the double folds opaque (its wire text), never the folded reading', () => {
    const folded = '{"accountId":9007199254740993}'
    for (const step of [
      { method: 'POST', pathAndQuery: ACCOUNTS, requestJson: folded, requestHeaders: JSON_CT },
      { method: 'POST', pathAndQuery: ACCOUNTS, requestBody: folded, requestHeaders: JSON_CT },
    ])
      assert.equal(decodeRequestFields(step), folded)
    const exact = '{"accountId":9007199254740991,"amount":1.5}'
    assert.deepEqual(
      decodeRequestFields({ method: 'POST', requestJson: exact, requestHeaders: JSON_CT }),
      { accountId: 9007199254740991, amount: 1.5 },
    )
  })

  it('HostFactLog impact steps carry the unfolded wire text of a double-folded request body', () => {
    const log = HostFactLog.fromTranscript({
      entries: [post('pd-ctrl', 403, '{"accountId":9007199254740993}', JSON_CT)],
    })
    const step = log.toImpactStep('pd-ctrl')!
    assert.equal(step.requestBody, '{"accountId":9007199254740993}')
    assert.equal(decodeRequestFields(step), '{"accountId":9007199254740993}')
  })
})

describe('n5: content_type_confusion binds arms only through a lossless request reading', () => {
  it('FP: a JSON control naming account 7 and a form probe naming account 007 never confirm', () => {
    const res = contentTypeConfusion([
      post('pd-ctrl', 403, '{"accountId":7}', JSON_CT),
      post('pd-probe', 200, 'accountId=007', FORM_CT),
    ])
    assert.equal(res.confirmed, false, res.reason)
    assert.match(res.reason, /no_request_differential_between_control_and_probe/)
  })

  it('FP: non-canonical form decimals (1.50 / -0) never bind to a JSON numeral', () => {
    for (const [json, form] of [
      ['{"accountId":1.5}', 'accountId=1.50'],
      ['{"accountId":0}', 'accountId=-0'],
    ] as const) {
      const res = contentTypeConfusion([
        post('pd-ctrl', 403, json, JSON_CT),
        post('pd-probe', 200, form, FORM_CT),
      ])
      assert.equal(res.confirmed, false, `${form}: ${res.reason}`)
    }
  })

  it('FP: a JSON control naming 2^53+1 and a form probe naming 2^53 never confirm', () => {
    const res = contentTypeConfusion([
      post('pd-ctrl', 403, '{"accountId":9007199254740993}', JSON_CT),
      post('pd-probe', 200, 'accountId=9007199254740992', FORM_CT),
    ])
    assert.equal(res.confirmed, false, res.reason)
    assert.match(res.reason, /no_request_differential_between_control_and_probe/)
  })

  it('TP twin: a form probe re-declaring the same canonical account still confirms', () => {
    const res = contentTypeConfusion([
      post('pd-ctrl', 403, '{"accountId":7}', JSON_CT),
      post('pd-probe', 200, 'accountId=7', FORM_CT),
    ])
    assert.equal(res.confirmed, true, res.reason)
  })

  it('TP twin: a double-folded body re-declared byte-identically still confirms', () => {
    const body = '{"accountId":9007199254740993}'
    const res = contentTypeConfusion([
      post('pd-ctrl', 403, body, JSON_CT),
      post('pd-probe', 200, body, TEXT_CT),
    ])
    assert.equal(res.confirmed, true, res.reason)
  })
})

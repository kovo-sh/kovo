// @kernel
/**
 * QA-A66FA24EF-KERNEL-SOUNDNESS-FLUSH (R3-05): bug-hunt a66fa24ef kernel flush. Each row pins the rejecting bypass
 * beside its confirming clean twin:
 *   - n2 `protocol-state-helpers.ts` `windowMutation`: an uncited mutation the host ledger cannot place (mixed /
 *     one-sided stamps) straddles in, never cleared by the completion-seq placement or a skipped span check;
 *   - n3 `terminal-oracle-registry.ts` `gateConfirmedComposite`: a 0-OOB `webhook_forgery` terminal is judged by the
 *     `webhook` spec (a rejected tampered control), never the denied-control-free `oob` spec;
 *   - n4 `host-fact-log.ts` `HostFactLog.fromTranscript`: the raw wire request body survives the rebuild (a repeated
 *     key is never folded last-wins);
 *   - `hydrate-3.ts` / `family-2.ts` cache_primed: the clean control is clear of the victim's data only on sealed wire,
 *     never on a body digest inequality alone;
 *   - `proof-receipt-4.ts`: `deriveDifferingParam` reads queries through the `DecodedParamPlane`, and `hostOrderRanks`
 *     ranks by causal host order (an overlapping span is concurrent, never a fabricated precedence).
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-qa-a66fa24ef-soundness-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  signHostRecord,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { wireControlError } from '../src/server/kernel/oracles/family-2.ts'
import * as H from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import type { ReceiptTranscriptEntry } from '../src/server/kernel/receipts/proof-receipt-2.ts'
import {
  deriveDifferingParam,
  hostOrderRanks,
} from '../src/server/kernel/receipts/proof-receipt-4.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-qa-a66fa24ef-soundness-fp'
const SYMMETRIC_CASE_ID = 'r305-pmr-6c1391696311-symmetric-dynamic-field-fp'

// --- n2: windowMutation ----------------------------------------------------------------------------------------------
type Rec = H.ProtocolExchange & Record<string, unknown>
const pex = (id: string, seq: number, over: Record<string, unknown> = {}): Rec =>
  ({
    exchangeId: id,
    seq,
    origin: 'https://app.example.test',
    method: 'GET',
    pathAndQuery: '/api/v1/items',
    status: 200,
    ...over,
  }) as Rec
const stamped = (id: string, seq: number, sent: number, done: number) =>
  pex(id, seq, { sentOrder: sent, doneOrder: done })
const write = (id: string, seq: number, over: Record<string, unknown> = {}) =>
  pex(id, seq, { method: 'PATCH', requestJson: { bio: 'x' }, ...over })

describe('n2 windowMutation never clears an unplaced mutation by completion seq (@kernel)', () => {
  const [s, e] = [stamped('s', 1, 2, 3), stamped('e', 5, 10, 11)]
  const run = (transcript: unknown[], timed: boolean) =>
    H.windowMutation(transcript, [s, e], s, e, timed)

  it('FP: an unstamped (or one-sided) write beside stamped boundary arms straddles in', () => {
    for (const timed of [false, true]) {
      const late = write('w', 7)
      assert.equal(run([s, e, late], timed), late, `unstamped, timed=${timed}`)
      const early = write('w', 0, { sentOrder: null, doneOrder: 1 })
      assert.equal(run([early, s, e], timed), early, `one-sided, timed=${timed}`)
    }
  })

  it('TP twin: a stamped write provably outside the window clears; unstamped arms keep seq order', () => {
    assert.equal(run([s, e, write('w', 7, { sentOrder: 12, doneOrder: 13 })], false), null)
    const [us, ue] = [pex('s', 1), pex('e', 5)]
    assert.equal(H.windowMutation([us, ue, write('w', 7)], [us, ue], us, ue, false), null)
  })
})

// --- n3: composite gate spec lookup ----------------------------------------------------------------------------------
// One causal hop: `mint` emits a signing capability the terminal consumes under a host crypto attestation, so
// `verifyCompositeReceipt` confirms while the 1-hop DAG never binds the terminal control (the spec stage runs).
describe('n3 composite gate judges a 0-OOB webhook_forgery terminal by the webhook spec (@kernel)', () => {
  const ORIGIN = 'https://api.example.test'
  const SIG_KEY = 'qa-a66fa24ef-webhook-spec-signing-key-0123456789'
  const ROUTE = '/v1/webhooks/billing'
  const CAP = 'cap:h1:signing_secret'
  const T0 = 1_700_000_000_000
  const actor: ImpactStep['actor'] = {
    handle: 'user_a',
    role: 'member',
    tenant: 'org_alpha',
    auth: 'bearer',
    sameSite: null,
  }
  function hookEntry(
    id: string,
    arm: 'control' | 'probe',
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
      actor,
      route: path,
      pathAndQuery: path,
      json,
      body: JSON.stringify(json),
      requestHeaders: {
        'content-type': 'application/json',
        authorization: 'Bearer tok_user_a',
        ...headers,
      },
      responseHeaders: { 'content-type': 'application/json' },
      ...(path === ROUTE ? { requestJson: { event: 'invoice.paid', amountCents: 50000 } } : {}),
    }
    const rec: HostTranscriptEntry = {
      exchangeId: id,
      origin: ORIGIN,
      step,
      seq,
      timestampMs: T0 + seq * 100,
      actorPersona: 'user_a',
      actorRoleLabel: 'member (org_alpha)',
      cleanSession: true,
      ...extra,
    }
    return { ...rec, hostSignature: signHostRecord(rec, SIG_KEY) }
  }
  function evaluateWebhook(controlHeaders: Record<string, string>) {
    const ctl = hookEntry(
      'ctl',
      'control',
      'POST',
      ROUTE,
      401,
      { error: 'rejected' },
      1,
      controlHeaders,
    )
    const mint = hookEntry(
      'mint',
      'probe',
      'POST',
      '/v1/integrations/billing/secret',
      201,
      { secretId: 'sec_1' },
      2,
      {},
      {
        emittedCapabilities: [CAP],
      },
    )
    const prb = hookEntry(
      'prb',
      'probe',
      'POST',
      ROUTE,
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
    const rb = hookEntry(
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
      chainId: 'qa-a66fa24ef-webhook-0oob-terminal',
      terminalVulnClass: 'webhook_forgery',
      hops: [
        {
          hopId: 'h1',
          surface: 'http',
          target: { origin: ORIGIN, method: 'POST', pathAndQuery: ROUTE },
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
    const stages: Array<{ stage: string; specId?: string; ok: boolean }> = []
    const res = defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries: [ctl, mint, prb, rb] }),
      { kind: 'composite', receipt },
      { signingKey: SIG_KEY, onKernelStageExecuted: e => stages.push(e) },
    )
    return { res, stages: stages.map(e => [e.stage, e.specId, e.ok]) }
  }

  it('FP: a control that is no tampered-signature rejection fails the webhook control contract', () => {
    const { res, stages } = evaluateWebhook({})
    assert.equal(res.confirmed, false, res.reason)
    assert.equal(res.composite?.rejectedBy, 'self_sabotaged_control')
    assert.deepEqual(stages, [['control_legitimacy', 'webhook', false]])
  })

  it('TP twin: a rejected tampered-signature control on the same route confirms', () => {
    const { res, stages } = evaluateWebhook({ 'x-signature': 'sig_invalid_value' })
    assert.equal(res.confirmed, true, res.reason)
    assert.deepEqual(stages, [['control_legitimacy', 'webhook', true]])
  })
})

// --- n4: HostFactLog.fromTranscript ----------------------------------------------------------------------------------
const KEY = 'qa-a66fa24ef-soundness-signing-key-0123456789abcdef'
const persona = (handle: string, tenant: string): ImpactStep['actor'] => ({
  handle,
  role: 'member',
  tenant,
  auth: 'bearer',
  sameSite: null,
})
function signed(step: ImpactStep, seq: number): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId: step.id ?? `x${seq}`,
    step,
    seq,
    timestampMs: seq,
    actorPersona: step.actor.handle ?? 'anon',
    cleanSession: true,
    actorRoleLabel: `${step.actor.role} (${step.actor.tenant})`,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

describe('n4 HostFactLog.fromTranscript keeps the raw wire request body (@kernel)', () => {
  const ATT = persona('member_a', 'org-a')
  const base = (over: Partial<ImpactStep>): ImpactStep => ({
    id: 'w1',
    arm: 'probe',
    method: 'POST',
    route: '/api/profile',
    pathAndQuery: '/api/profile',
    status: 200,
    actor: ATT,
    requestHeaders: { 'content-type': 'application/json' },
    ...over,
  })

  it('FP: a repeated-key body is never re-serialized from its last-wins fold', () => {
    const raw = '{"role":"member","role":"owner"}'
    const log = HostFactLog.fromTranscript({
      entries: [signed(base({ requestBody: raw, requestJson: { role: 'owner' } }), 1)],
    })
    assert.equal(log.getExchange('w1')?.rawRequestBody, raw)
    assert.equal(log.toImpactStep('w1')?.requestBody, raw)
  })

  it('TP twin: a requestJson-only step still rebuilds its canonical body', () => {
    const log = HostFactLog.fromTranscript({
      entries: [signed(base({ requestJson: { role: 'owner' } }), 1)],
    })
    assert.equal(log.getExchange('w1')?.rawRequestBody, '{"role":"owner"}')
    assert.equal(log.toImpactStep('w1')?.requestBody, undefined)
  })
})

// --- cache_primed: clean control exposure ----------------------------------------------------------------------------
describe('cache_primed clean control exposure is derived from sealed wire (@kernel)', () => {
  const [ATT, VIC] = [persona('member_a', 'org-a'), persona('member_b', 'org-b')]
  const POST = { id: 7, title: 'Release notes', body: 'Published post body with several words' }
  const read = (
    id: string,
    arm: ImpactStep['arm'],
    who: ImpactStep['actor'],
    seq: number,
    body: string,
    hdr?: Record<string, string>,
  ) =>
    signed(
      {
        id,
        arm,
        method: 'GET',
        status: 200,
        actor: who,
        route: '/posts/7',
        pathAndQuery: '/posts/7',
        body,
        ...(hdr ? { responseHeaders: hdr } : {}),
      },
      seq,
    )
  const evaluate = (ctrlBody: string, primeBody = JSON.stringify(POST)) =>
    defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({
        entries: [
          read('cp-ctrl', 'control', ATT, 1, ctrlBody),
          read('cp-prime', 'control', VIC, 2, primeBody),
          read('cp-probe', 'probe', ATT, 3, primeBody, { age: '12' }),
        ],
      }),
      {
        kind: 'v8_family',
        family: 'parser_cache_differential',
        rawInput: {
          mode: 'cache_primed',
          cacheKey: '/posts/7',
          cleanControl: 'cp-ctrl',
          victimOrPrimeRequest: 'cp-prime',
          attackerProbe: 'cp-probe',
        },
      },
      { signingKey: KEY },
    )

  it('FP: a control already returning the victim data with one dynamic field never clears', () => {
    const res = evaluate(JSON.stringify({ ...POST, renderedAt: 'render-0001' }))
    assert.equal(res.confirmed, false, res.reason)
    assert.match(res.reason, /already_exposed|exposed_in_clean_control/)
  })

  it('FP: a dynamic field both bodies fill with different values never clears the control (pmr-6c1391696311)', () => {
    const res = evaluate(
      JSON.stringify({ ...POST, renderedAt: 'render-0001' }),
      JSON.stringify({ ...POST, renderedAt: 'render-0002' }),
    )
    assert.equal(res.confirmed, false, res.reason)
    assert.match(res.reason, /already_exposed|exposed_in_clean_control/)
    // Every victim value differing at a path the control fills is still no proof the control lacks the victim data.
    const nested = { ...POST, meta: { requestId: 'req-victim-91', token: 'tok-victim-77' } }
    const ctrl = { ...POST, meta: { requestId: 'req-attacker-12', token: 'tok-attacker-34' } }
    assert.equal(evaluate(JSON.stringify(ctrl), JSON.stringify(nested)).confirmed, false)
    // A path the control fills with a non-string (null) never counts as victim-only either.
    const stamped = { ...POST, renderedAt: 'render-0002' }
    assert.equal(
      evaluate(JSON.stringify({ ...POST, renderedAt: null }), JSON.stringify(stamped)).confirmed,
      false,
    )
    // R3-05 review: narrowing victim-only paths to unfilled slots must not drop relocated exposed leaves
    // at control-filled paths from the recurs-anywhere veto (envelope/null slot or reordered list + extra field).
    const relocatedCtrl = {
      id: 7,
      title: 'Release notes',
      body: null,
      data: { body: POST.body },
    }
    const relocatedRes = evaluate(JSON.stringify(relocatedCtrl), JSON.stringify(stamped))
    assert.equal(relocatedRes.confirmed, false, relocatedRes.reason)
    assert.match(relocatedRes.reason, /already_exposed|exposed_in_clean_control/)
    const reorderedRes = evaluate(
      JSON.stringify({ id: 7, items: ['Alpha published note', 'Beta published note'] }),
      JSON.stringify({
        id: 7,
        items: ['Beta published note', 'Alpha published note', 'Gamma notice'],
      }),
    )
    assert.equal(reorderedRes.confirmed, false, reorderedRes.reason)
    assert.match(reorderedRes.reason, /already_exposed|exposed_in_clean_control/)
  })

  it('ships the rejecting corpus pin for the symmetric dynamic-field bypass', () => {
    const corpus = JSON.parse(
      readFileSync(join(ROOT, 'tests/parity/corpus', `${SYMMETRIC_CASE_ID}.json`), 'utf8'),
    ) as { side: string; expected: { confirmed: boolean }; covers: { files: string[] } }
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes('src/server/kernel/support/hydrate-3.ts'))
  })

  it('FP: a cut or repeated-key control body is never proof of non-exposure', () => {
    assert.equal(evaluate('{"id":7,"title":"Your view"').confirmed, false)
    assert.equal(evaluate('{"id":7,"title":"Your view","title":"Other"}').confirmed, false)
  })

  it('TP twin: the attacker-scoped rendering of the key still confirms', () => {
    // pmr-6c1391696311: the victim's `body` sits at a path the attacker's own rendering does not fill at all.
    const own = { id: 7, title: 'Your view' }
    const res = evaluate(JSON.stringify(own))
    assert.equal(res.confirmed, true, res.reason)
  })

  it('wireControlError reads exposure only as an explicit host-derived false', () => {
    const rec = (id: string, digest: string) =>
      ({ id, hostSignature: 's', timestampMs: 1, status: 200, artifactDigest: digest }) as never
    const input = {
      property: 'cache_priming' as const,
      control: rec('c', 'a'.repeat(64)),
      variant: rec('v', 'b'.repeat(64)),
      victimDigest: 'b'.repeat(64),
    }
    assert.equal(wireControlError(input), 'resource_already_exposed_in_clean_control')
    assert.equal(
      wireControlError({ ...input, controlContainsVictimData: true }),
      'resource_already_exposed_in_clean_control',
    )
    assert.equal(wireControlError({ ...input, controlContainsVictimData: false }), null)
  })

  it('ships the rejecting corpus pin for the exposed-control bypass', () => {
    const corpus = JSON.parse(
      readFileSync(join(ROOT, 'tests/parity/corpus', `${CASE_ID}.json`), 'utf8'),
    ) as { side: string; expected: { confirmed: boolean }; covers: { files: string[] } }
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes('src/server/kernel/support/hydrate-3.ts'))
  })
})

// --- proof-receipt-4: deriveDifferingParam / hostOrderRanks ----------------------------------------------------------
const rte = (id: string, seq: number, pathAndQuery: string, span?: [number, number]) =>
  ({
    exchangeId: id,
    seq,
    ...(span ? { startedAt: span[0], endedAt: span[1] } : {}),
    step: {
      id,
      arm: 'probe',
      method: 'GET',
      route: pathAndQuery.split('?')[0],
      pathAndQuery,
      status: 200,
      actor: persona('member_a', 'org-a'),
    },
  }) as ReceiptTranscriptEntry

describe('deriveDifferingParam reads queries through the DecodedParamPlane (@kernel)', () => {
  const pair = (c: string, p: string) => deriveDifferingParam(rte('c', 1, c), rte('p', 2, p))

  it('FP: a repeated or unreadable query key names no single parameter', () => {
    assert.equal(pair('/s?q=a&q=b', '/s?q=a&q=x'), null)
    assert.equal(pair('/s?q=a', '/s?q=a&Q=x'), null)
    assert.equal(pair('/s?q=a&id=1&id=2', '/s?q=b&id=1&id=2'), null)
    assert.equal(pair('/s?q=a', '/s?q=%zz'), null)
  })

  it('TP twin: one decoded differing key is named', () => {
    assert.equal(pair('/s?q=a&page=1', '/s?q=b&page=1'), 'q')
    assert.equal(pair('/s?page=1', '/s?page=1&sort=x'), 'sort')
    assert.equal(pair('/s?q=a%20b', '/s?q=a+c'), 'q')
  })
})

describe('hostOrderRanks ranks by causal host order (@kernel)', () => {
  const ranksOf = (xs: ReceiptTranscriptEntry[]) => {
    const r = hostOrderRanks(xs)
    return xs.map(x => r.get(x))
  }

  it('FP: overlapping spans never get a strict rank order, even through a later straddle', () => {
    // a and b overlap; c starts after a ends but before b ends: one concurrent block.
    const [a, b, c] = [
      rte('a', 1, '/x', [0, 10]),
      rte('b', 2, '/x', [5, 15]),
      rte('c', 3, '/x', [12, 20]),
    ]
    assert.deepEqual(ranksOf([a, b, c]), [1, 1, 1])
    // A request sent first that completed last is concurrent with what it straddles.
    const [d, e] = [rte('d', 1, '/x', [3, 4]), rte('e', 2, '/x', [0, 9])]
    assert.deepEqual(ranksOf([d, e]), [1, 1])
    // A stamped arm against an unstamped one is never ordered.
    assert.deepEqual(ranksOf([rte('f', 1, '/x', [0, 1]), rte('g', 2, '/x')]), [1, 1])
    // R3-05 review: a straddle back past a closed block merges every block in between (never an inverted rank).
    const [h, m, l] = [
      rte('h', 1, '/x', [0, 1]),
      rte('m', 2, '/x', [2, 3]),
      rte('l', 3, '/x', [0.5, 5]),
    ]
    assert.deepEqual(ranksOf([h, m, l]), [1, 1, 1])
  })

  it('TP twin: disjoint spans and wholly unstamped arms keep their order', () => {
    const xs = [
      rte('a', 1, '/x', [0, 10]),
      rte('b', 2, '/x', [11, 20]),
      rte('c', 3, '/x', [21, 30]),
    ]
    assert.deepEqual(ranksOf(xs), [1, 2, 3])
    assert.deepEqual(ranksOf([rte('a', 2, '/x'), rte('b', 1, '/x')]), [2, 1])
    const [p, q, r] = [
      rte('p', 1, '/x', [0, 10]),
      rte('q', 2, '/x', [5, 15]),
      rte('r', 3, '/x', [16, 20]),
    ]
    assert.deepEqual(ranksOf([p, q, r]), [1, 1, 2])
  })
})

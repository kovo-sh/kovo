/**
 * Coding prove host wire + settlement primitives (Rung-1, hermetic, <5s):
 *   (a) the shared XML wire codec scopes strictly to XML media types, rejects DOCTYPE internal subsets / external
 *       entities / HTML / XHTML, never accepts a document whose malformation or extra root arrives late, and projects a
 *       denial document faithfully (the denial is never dropped or rewritten);
 *   (b) a 2-round kernel-confirmed prove receipt persists directly through the FindingSink for every canonical prove
 *       route, attributed to the exact settled sub-class;
 *   (c) a forged / unrecorded Round-1 or Round-2 exchange id (or decisive probe) fails closed with zero rows;
 *   (d) the single-hop settlement helper (and the shared `kernel.prove` primitive over it) confirms the vulnerable twin
 *       and rejects the clean twins (0 FP); a single-hop receipt persists with single-hop (not 2-round) copy.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { decodeXmlWireBody, parseXmlDocument } from '../src/server/core/http/xml-wire-codec.ts'
import {
  bindHostReceiptPersistence,
  type HostReceiptTarget,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  CANONICAL_PROVE_ORACLES,
  resolveOracleRoute,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { frameProveHttpResponse } from '../src/server/verify/coding-prove/prove-response-helpers.ts'
import { parseStructuredProveResponse } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  evaluateSingleHopProof,
  settleSingleHopProve,
} from '../src/server/verify/coding-prove/prove-single-hop.ts'
import { personaPrivilegeLookup } from '../src/server/verify/coding-prove/prove-persona-privilege.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'

const ORIGIN = 'http://127.0.0.1:1'
const XML = { 'Content-Type': 'application/xml; charset=utf-8' }

describe('(a) XML wire codec', () => {
  it('decodes only XML media types (incl. +xml suffixes) and never HTML / XHTML / plain text', () => {
    const doc = '<page><id>p-1</id><title>A &amp; B</title></page>'
    const expected = { page: { id: 'p-1', title: 'A & B' } }
    assert.deepEqual(decodeXmlWireBody(XML, doc), expected)
    assert.deepEqual(decodeXmlWireBody({ 'content-type': 'text/xml' }, doc), expected)
    assert.deepEqual(decodeXmlWireBody({ 'content-type': 'application/atom+xml' }, doc), expected)
    for (const ctype of ['text/html', 'application/xhtml+xml', 'text/plain', 'application/json']) {
      assert.equal(decodeXmlWireBody({ 'content-type': ctype }, doc), null, ctype)
    }
    assert.equal(decodeXmlWireBody({}, doc), null, 'no content-type: never sniffed')
    assert.equal(decodeXmlWireBody(XML, undefined), null)
  })

  it('rejects DOCTYPE internal subsets, external / undeclared entities and HTML-typed bodies', () => {
    const rejected = [
      '<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>',
      '<!DOCTYPE r [<!ENTITY x "boom">]><r>&x;</r>',
      '<r>&ext;</r>',
      '<r><!DOCTYPE late></r>',
    ]
    for (const body of rejected) assert.equal(parseXmlDocument(body), null, body)
    const html = '<!doctype html><html><body><p>hi</p></body></html>'
    assert.equal(
      decodeXmlWireBody({ 'content-type': 'text/html' }, html),
      null,
      'HTML is never projected',
    )
    assert.deepEqual(parseXmlDocument('<!DOCTYPE r SYSTEM "r.dtd"><r>ok</r>'), { r: 'ok' })
  })

  it('late malformation or a second root after a valid prefix fails closed (no partial projection)', () => {
    for (const body of [
      '<ok><id>1</id></ok><error>denied</error>',
      '<ok><id>1</id></ok>trailing',
      '<ok><id>1</id>',
      '<ok><id>1</id></ko>',
    ]) {
      assert.equal(decodeXmlWireBody(XML, body), null, body)
    }
  })

  it('a denial document projects faithfully through prove json()', () => {
    const body = '<error code="403"><message>Access denied</message></error>'
    const denial = { error: { message: 'Access denied', code: '403' } }
    assert.deepEqual(parseStructuredProveResponse(body, XML), denial)
    const framed = frameProveHttpResponse(
      { status: 403, responseHeaders: XML, exchangeId: 'gx-1' },
      body,
      t => t,
    )
    assert.deepEqual(framed.json(), denial)
    // JSON still wins; HTML never gains structure on the prove sandbox path.
    assert.deepEqual(parseStructuredProveResponse('{"a":1}', XML), { a: 1 })
    assert.equal(
      parseStructuredProveResponse('<p>x</p>', { 'content-type': 'text/html' }),
      undefined,
    )
  })
})

function recordedLog(ids: readonly string[]): HostFactLog {
  const log = new HostFactLog({ runId: 'run-1' })
  ids.forEach((exchangeId, i) =>
    log.recordExchange({
      seq: i + 1,
      exchangeId,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: exchangeId.endsWith('probe') ? '/items?q=probe' : '/items?q=base',
      status: 200,
      actor: 'alice',
    }),
  )
  return log
}

function sinkHarness(log: HostFactLog) {
  const confirms: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    confirmedPersisted: 0,
  }
  return { confirms, persist: bindHostReceiptPersistence({ sink, factLog: log, secrets: [] }) }
}

const ROUND_IDS = ['r1-control', 'r1-probe', 'r2-control', 'r2-probe'] as const

describe('(b)/(c) direct host-confirmed receipt persistence', () => {
  const settled: Readonly<Record<string, string>> = {
    cross_tenant_read: 'bola',
    cross_tenant_write: 'bola',
    tenancy_handle_squat: 'bola',
    tenancy_aggregate_count: 'bola',
    intra_tenant_rbac: 'bfla',
    query_differential: 'sqli_error',
    compute_expr: 'cmdi',
    oob_custody: 'ssrf',
    file_boundary: 'path_traversal',
    auth_state_machine: 'auth_bypass',
    header_contract: 'open_redirect',
    missing_authentication: 'missing_authentication',
    anti_abuse_parity: 'auth_bypass',
    signed_url_upload_policy: 'signed_url_upload_policy',
    protocol_state: 'race_condition',
    timing_dose: 'blind_time_sqli',
    auth_bypass: 'auth_bypass',
    xss_stored: 'xss_reflected',
    egress_exfil: 'cross_tenant_exfiltration',
    blind_exec_sentinel: 'rce',
    field_scope_rls: 'bola',
    sensitive_disclosure: 'info_disclosure',
    xff_ratelimit_bypass: 'xff_ratelimit_bypass',
    forced_session_invalidation: 'auth_bypass',
    credential_redemption: 'auth_bypass',
    app_stated_limits: 'auth_bypass',
    browser_csrf: 'csrf',
  }

  it('persists every canonical prove route under its exact settled sub-class', () => {
    // The registry is the source of truth: every canonical route needs a fixture row, and the fixture holds no stale rows.
    const missing = CANONICAL_PROVE_ORACLES.filter(o => !(o in settled))
    const stale = Object.keys(settled).filter(
      o => !(CANONICAL_PROVE_ORACLES as readonly string[]).includes(o),
    )
    assert.deepEqual(
      { missing, stale },
      { missing: [], stale: [] },
      'settled fixture rows match the canonical registry',
    )
    for (const oracle of CANONICAL_PROVE_ORACLES) {
      const vulnClass = settled[oracle]
      assert.ok(vulnClass, `fixture covers ${oracle}`)
      // A `browser_exec` route attributes to its executing page; every other route to its decisive probe exchange.
      const browserExec = resolveOracleRoute(oracle)?.settlement === 'browser_exec'
      const target: HostReceiptTarget = browserExec
        ? {
            kind: 'executing_page',
            page: { navigationId: 'r2:nav:1', origin: ORIGIN, path: '/render/9' },
          }
        : { kind: 'probe_exchange', exchangeId: 'r2-probe' }
      const h = sinkHarness(recordedLog(ROUND_IDS))
      const ref = h.persist({
        oracle,
        vulnClass,
        confirmed: true,
        reasonCode: 'kernel_confirmed',
        exchangeIds: [...ROUND_IDS],
        oobEventIds: [],
        target,
        settlement: 'two_round',
      })
      assert.ok(ref && 'calibration' in ref, oracle)
      const { calibration, ...persisted } = ref
      assert.deepEqual(persisted, { findingId: 'finding-1', created: true }, oracle)
      const c = h.confirms[0]!
      // The ref's calibration (read by the run-shared receipt capsule) is the persisted finding's own band + class.
      assert.equal(calibration.severity, c.finding.severity, oracle)
      assert.equal(calibration.primitive, vulnClass, oracle)
      assert.equal(c.vulnClass, vulnClass, oracle)
      assert.equal(c.receipt.receipt.vulnClass, vulnClass, oracle)
      assert.equal(c.receipt.verification.vulnClass, vulnClass, oracle)
      const expectedPath = browserExec ? '/render/9' : '/items?q=probe'
      assert.equal(c.path, expectedPath, `${oracle}: the attribution target is the finding target`)
      assert.deepEqual(c.finding.exchangeIds, [...ROUND_IDS])
      assert.equal(c.receipt.verification.confirmed, true)
    }
    const nosqli = sinkHarness(recordedLog(ROUND_IDS))
    const ref = nosqli.persist({
      oracle: 'query_differential',
      vulnClass: 'nosqli',
      confirmed: true,
      reasonCode: 'kernel_confirmed',
      exchangeIds: [...ROUND_IDS],
      oobEventIds: [],
      target: { kind: 'last_cited_exchange' },
      settlement: 'two_round',
    })
    assert.ok(ref)
    assert.equal(nosqli.confirms[0]!.vulnClass, 'nosqli')
    assert.equal(nosqli.confirms[0]!.path, '/items?q=probe', 'last cited exchange target')
  })

  it('fails closed (null, 0 rows) on forged / missing exchange ids, a non-canonical route, or no verdict', () => {
    const base = {
      oracle: 'query_differential',
      vulnClass: 'sqli_error',
      confirmed: true,
      reasonCode: 'kernel_confirmed',
      exchangeIds: [...ROUND_IDS] as readonly string[],
      oobEventIds: [] as readonly string[],
      target: { kind: 'probe_exchange', exchangeId: 'r2-probe' } as HostReceiptTarget,
      settlement: 'two_round' as const,
    }
    const cases: ReadonlyArray<readonly [string, HostFactLog, typeof base]> = [
      ['round-1 id unrecorded', recordedLog(ROUND_IDS.slice(1)), base],
      ['round-2 id unrecorded', recordedLog(ROUND_IDS.slice(0, 3)), base],
      [
        'forged id cited',
        recordedLog(ROUND_IDS),
        { ...base, exchangeIds: [...ROUND_IDS, 'forged'] },
      ],
      [
        'forged decisive probe',
        recordedLog(ROUND_IDS),
        { ...base, target: { kind: 'probe_exchange', exchangeId: 'forged' } },
      ],
      ['no cited exchange', recordedLog(ROUND_IDS), { ...base, exchangeIds: [] }],
      ['forged OOB event cited', recordedLog(ROUND_IDS), { ...base, oobEventIds: ['oob:forged'] }],
      ['alias, not canonical', recordedLog(ROUND_IDS), { ...base, oracle: 'sqli' }],
      ['unknown route', recordedLog(ROUND_IDS), { ...base, oracle: 'made_up' }],
      ['kernel did not confirm', recordedLog(ROUND_IDS), { ...base, confirmed: false }],
    ]
    for (const [label, log, receipt] of cases) {
      const h = sinkHarness(log)
      assert.equal(h.persist(receipt), null, label)
      assert.equal(h.confirms.length, 0, `${label}: 0 persisted rows`)
    }
  })
})

describe('(d) single-hop settlement helper', () => {
  const adminPath = '/api/v1/admin/settings'
  const authBypassLog = (vulnerable: boolean): HostFactLog => {
    const log = new HostFactLog({ runId: 'run-sh' })
    log.recordExchange({
      seq: 1,
      exchangeId: 'ctl',
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: adminPath,
      status: 401,
      rawResponseBody: '{"error":"unauthorized"}',
      timestampMs: 1000,
      cleanSession: true,
      actor: 'anonymous',
    })
    log.recordExchange({
      seq: 2,
      exchangeId: 'prb',
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: adminPath,
      status: vulnerable ? 200 : 401,
      requestHeaders: {
        authorization: 'Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.',
      },
      rawResponseBody: vulnerable
        ? '{"admin":true,"email":"root@tenant.example","apiKeys":["k_01"]}'
        : '{"error":"unauthorized"}',
      timestampMs: 1100,
      cleanSession: true,
      actor: 'anonymous',
    })
    return log
  }
  const settle = (factLog: HostFactLog, oracle: string, evidenceRefs: readonly string[]) =>
    evaluateSingleHopProof(
      {
        runId: 'run-sh',
        origin: ORIGIN,
        factLog,
        kernel: createKernel(),
        personaPrivilegeOf: personaPrivilegeLookup([]),
      },
      { oracle, hypothesis: 'forged token reads admin settings', opId: null, evidenceRefs },
    )

  it('confirms the vulnerable twin through the kernel terminal oracle', () => {
    const res = settle(authBypassLog(true), 'auth_bypass', ['ctl', 'prb'])
    assert.equal(res.confirmed, true, res.reason)
  })

  it('rejects the clean twin and never promotes an authorized control on authz oracles (0 FP)', () => {
    assert.equal(settle(authBypassLog(false), 'auth_bypass', ['ctl', 'prb']).confirmed, false)
    const owner = new HostFactLog({ runId: 'run-sh' })
    owner.recordExchange({
      seq: 1,
      exchangeId: 'own',
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: '/api/items/7',
      status: 200,
      rawResponseBody: '{"id":7,"name":"mine"}',
      actor: 'alice',
      actorTenant: 'tenant-a',
    })
    for (const oracle of ['bola', 'cross_tenant_read', 'intra_tenant_rbac']) {
      assert.equal(settle(owner, oracle, ['own']).confirmed, false, oracle)
    }
  })

  const prove = (factLog: HostFactLog, oracle: string, evidenceRefs: readonly string[]) =>
    settleSingleHopProve(
      {
        runId: 'run-sh',
        origin: ORIGIN,
        factLog,
        kernel: createKernel(),
        personaPrivilegeOf: personaPrivilegeLookup([]),
        isRecorded: id => factLog.getExchange(id) !== undefined,
      },
      { oracle, hypothesis: 'forged token reads admin settings', evidenceRefs },
    )

  it('kernel.prove primitive: relays the confirmation under the canonical oracle and sorted receipt id', () => {
    const out = prove(authBypassLog(true), ' Auth_State_Machine ', ['prb', 'ctl', 'prb'])
    assert.equal(out.kind, 'confirmed', JSON.stringify(out.result))
    assert.ok(out.kind === 'confirmed')
    assert.equal(out.result.confirmed, true)
    assert.equal(out.result.oracle, 'auth_state_machine')
    assert.equal(out.result.receiptId, 'run-sh:ctl+prb')
    assert.equal(out.vulnClass, 'auth_bypass')
    assert.deepEqual(out.exchangeIds, ['prb', 'ctl'])
  })

  it('kernel.prove primitive: clean twin, unrecorded evidence and unroutable oracles reject (0 FP)', () => {
    const clean = prove(authBypassLog(false), 'auth_state_machine', ['ctl', 'prb'])
    assert.equal(clean.kind, 'rejected')
    assert.equal(clean.result.confirmed, false)
    const forged = prove(authBypassLog(true), 'auth_state_machine', ['ctl', 'prb', 'forged'])
    assert.deepEqual(forged, {
      kind: 'rejected',
      result: {
        confirmed: false,
        oracle: 'auth_state_machine',
        reasonCode: 'evidence_not_in_fact_log',
      },
    })
    const none = prove(authBypassLog(true), 'auth_state_machine', [])
    assert.equal(none.result.reasonCode, 'evidence_not_in_fact_log')
    const unroutable = prove(authBypassLog(true), 'made_up_oracle', ['ctl', 'prb'])
    assert.equal(unroutable.kind, 'rejected')
    assert.equal(unroutable.result.reasonCode, 'oracle_not_routable')
    assert.ok(unroutable.kind === 'rejected' && unroutable.result.hint?.includes('made_up_oracle'))
    assert.equal(prove(authBypassLog(true), '  ', ['ctl']).result.reasonCode, 'invalid_args')
  })

  it('a single-hop receipt persists with single-hop copy, never a 2-round claim', () => {
    const h = sinkHarness(authBypassLog(true))
    const receipt = {
      oracle: 'auth_state_machine',
      vulnClass: 'auth_bypass',
      confirmed: true,
      reasonCode: 'kernel_confirmed',
      exchangeIds: ['ctl', 'prb'],
      oobEventIds: [],
      target: { kind: 'last_cited_exchange' },
      settlement: 'single_hop',
    } as const
    const ref = h.persist(receipt)
    assert.deepEqual(ref, {
      findingId: 'finding-1',
      created: true,
      calibration: { severity: 'high', cvssScore: 8.1, primitive: 'auth_bypass' },
    })
    const c = h.confirms[0]!
    assert.equal(c.path, adminPath)
    assert.match(c.finding.reason, /single-hop settlement/)
    assert.doesNotMatch(c.finding.reason, /2 isolated rounds/)
    assert.doesNotMatch(c.finding.recheck ?? '', /two isolated host rounds/)
    assert.equal(h.persist({ ...receipt, confirmed: false }), null)
    assert.equal(h.confirms.length, 1, 'a non-confirmed single-hop receipt never reaches the sink')
  })
})

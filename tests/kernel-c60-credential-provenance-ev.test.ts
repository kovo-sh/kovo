// @kernel @fixes C60-1FILE-CREDENTIAL-PROVENANCE
/**
 * C60-1FILE-CREDENTIAL-PROVENANCE: `credential-provenance.ts` reads every request body only through a sealed
 * `EvidenceView` request plane (`outcome_oracle_exchanges`: raw wire text before the losslessly re-encoded record).
 *
 * Pins, on the synthetic-sentinel credential-less root (`canAllowCredentiallessRootWithoutAuthHop`):
 *   - preserved TPs: bodyless GET, a JSON body kept only as the host's pre-parsed record, and a raw-wire JSON body beside
 *     a key-reordered record of the same value (one lossless decoded reading on both arms);
 *   - rejecting FPs: a credential field in a form body recorded only as a string record, a repeated JSON key the record
 *     folded (unseen fails closed), an unserializable record, a body on one arm only, differing decoded JSON values;
 *   - ordering stays host-clock fail-closed (a control completed after the probe never binds); the one-exchange view's
 *     constant seq never orders anything.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  canAllowCredentiallessRootWithoutAuthHop,
  KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL,
} from '../src/server/kernel/invariants/credential-provenance.ts'

const ORIGIN = 'https://portal.acme.test'
const T0 = 1_700_000_000_000

type Body = { requestJson?: unknown; requestBody?: string }

function entry(
  id: 'ctl' | 'prb',
  method: string,
  body: Body,
  opts: { timestampMs?: number } = {},
): HostTranscriptEntry {
  const probe = id === 'prb'
  const json = probe
    ? { records: [{ id: 'rec-1', email: 'ops@acme.test' }] }
    : { error: 'unauthorized' }
  return {
    exchangeId: id,
    origin: ORIGIN,
    timestampMs: opts.timestampMs ?? (probe ? T0 + 500 : T0),
    actorPersona: null,
    cleanSession: true,
    step: {
      id,
      arm: probe ? 'probe' : 'control',
      method,
      route: '/api/admin/records',
      pathAndQuery: '/api/admin/records',
      status: probe ? 200 : 401,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      json,
      body: JSON.stringify(json),
      responseHeaders: { 'content-type': 'application/json' },
      requestHeaders: {
        'content-type': 'application/json',
        ...(probe ? { authorization: `Bearer ${KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL}` } : {}),
      },
      ...body,
    },
  } as unknown as HostTranscriptEntry
}

function allows(ctl: HostTranscriptEntry, prb: HostTranscriptEntry): boolean {
  const receipt = {
    hops: [{ hopId: 'hop_1' }],
    terminalImpact: { preChainControlExchangeIds: ['ctl'] },
  } as unknown as CompositeProofReceipt
  return canAllowCredentiallessRootWithoutAuthHop({
    receipt,
    execEntries: [prb],
    termHopExchangeIds: ['prb'],
    termEx: prb,
    termContract: 'access_control',
    isCrossTenantCls: false,
    entriesById: new Map([
      ['ctl', ctl],
      ['prb', prb],
    ]),
    options: {},
  })
}

const both = (method: string, ctl: Body, prb: Body = ctl) =>
  allows(entry('ctl', method, ctl), entry('prb', method, prb))

test('C60 credential-provenance: bodyless sentinel root stays credited (baseline TP)', () => {
  assert.equal(both('GET', {}), true)
})

test('C60 credential-provenance: a JSON body kept only as a pre-parsed record re-encodes losslessly (TP)', () => {
  assert.equal(both('POST', { requestJson: { page: 2, filter: { team: 'ops' } } }), true)
})

test('C60 credential-provenance: raw wire JSON and a key-reordered record decode to one reading (TP)', () => {
  const raw = { requestBody: '{"filter":{"team":"ops"},"page":2}' }
  assert.equal(both('POST', raw, { requestJson: { page: 2, filter: { team: 'ops' } } }), true)
})

test('C60 credential-provenance: a credential field in a string-record form body is decoded and vetoes', () => {
  assert.equal(both('POST', { requestJson: 'note=hello&token=member-session-cookie' }), false)
  // The same form body without the credential field stays credited: the veto is the decoded field, not the encoding.
  assert.equal(both('POST', { requestJson: 'note=hello&page=2' }), true)
})

test('C60 credential-provenance: a repeated JSON key the record folded is unseen and fails closed', () => {
  const folded = { requestJson: { note: 'hi' } }
  const dup = { requestBody: '{"note":"carried-value","note":"hi"}', requestJson: { note: 'hi' } }
  assert.equal(both('POST', folded), true)
  assert.equal(both('POST', dup), false)
  assert.equal(both('POST', folded, dup), false)
})

test('C60 credential-provenance: an unserializable pre-parsed record is unseen and fails closed', () => {
  assert.equal(both('POST', { requestJson: { n: 1n } }), false)
})

test('C60 credential-provenance: control/probe request planes must match after lossless decode', () => {
  assert.equal(both('POST', {}, { requestJson: { page: 2 } }), false)
  assert.equal(both('POST', { requestJson: { page: 2 } }, {}), false)
  assert.equal(both('POST', { requestJson: { page: 2 } }, { requestJson: { page: 3 } }), false)
  assert.equal(both('POST', { requestJson: 'page=2' }, { requestJson: { page: 2 } }), false)
  // An empty wire body is the same unsent plane as no body.
  assert.equal(both('POST', { requestBody: '' }, {}), true)
})

test('C60 credential-provenance: a control completed after the probe never binds (host clock, no seq)', () => {
  const ctl = entry('ctl', 'GET', {}, { timestampMs: T0 + 1_000 })
  assert.equal(allows(ctl, entry('prb', 'GET', {})), false)
})

test('C60 credential-provenance (R3-05 review): a string-record text body keeps the pre-C60 whole-text veto', () => {
  const part = (name: string, value: string) =>
    `--kovoB\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`
  const multipart = `${part('note', 'hello')}${part('session_token', 'member-session-cookie')}--kovoB--\r\n`
  // A multipart credential part the `&` / newline field split cannot name still vetoes.
  assert.equal(both('POST', { requestJson: multipart }), false)
  // A bracketed form key (not a registered credential key) carrying a short mixed-class secret still vetoes.
  assert.equal(both('POST', { requestJson: 'note=hello&auth[token]=Mx7Qp2Lz9Kw' }), false)
  // A plain low-entropy form body stays credited.
  assert.equal(both('POST', { requestJson: 'note=hello&page=2' }), true)
})

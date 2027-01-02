/**
 * @kernel FP_P0 clean-twin pins (`py-capability-link-password-bypass`, CWE-287): "credential-free" is decided
 * structurally from wire facts, never by a header-name list. Any header, query pair or body field the probe adds or
 * changes over its denied control is a potential credential carrier. A same-operation exchange that sent a distinct
 * value for it and was auth-denied proves the field value-gated (`probe_value_gated_credential_carrier`): the probe's
 * 2xx is authentication with a valid secret, not a bypass. An unissuable probe value is exempt (its acceptance is the
 * bypass); a carrier with no value-gate fact (forwarded identity, bypass flag) keeps its recall.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import { type ProofReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { verifyWithOwnerEvidence } from './helpers/auth-bypass-owner-evidence.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const ROUTE = '/share/c-7f3a/assets'
const SERVED = JSON.stringify({
  share: { title: 'Q3 plan', files: [{ name: 'q3-plan.pdf', ownerEmail: 'ops@tenant-a.example' }] },
})
const DENIED = '{"error":"password_required"}'
const UNISSUABLE = 'kovo-synth-invalid-0a1b2c3d4e5f6071'
const base = {
  method: 'GET',
  route: ROUTE,
  pathAndQuery: ROUTE,
  actorHandle: null,
  actorRole: null,
  actorAuth: 'unknown',
  requestHeaders: { accept: 'application/json', 'user-agent': 'kovo' },
} as const
const control: ControlLegitimacyExchange = { ...base, id: 'ctl', status: 401, body: DENIED }
const withHeader = (
  id: string,
  status: number,
  name: string,
  value: string,
): ControlLegitimacyExchange => ({
  ...base,
  id,
  status,
  requestHeaders: { ...base.requestHeaders, [name]: value },
  body: status === 200 ? SERVED : DENIED,
})

const verdict = (
  probe: ControlLegitimacyExchange,
  extra: readonly ControlLegitimacyExchange[] = [],
  requireAnonymousAblation = true,
  ctl: ControlLegitimacyExchange = control,
) =>
  assertLegitimateControl({
    spec,
    control: ctl,
    probe,
    allEntries: [...extra, ctl, probe],
    requireAnonymousAblation,
  })

/** Six earlier wire exchanges sent the app-defined header with wrong values and were denied (the incident window). */
const wrongValueDenials = (name: string): ControlLegitimacyExchange[] =>
  Array.from({ length: 6 }, (_, i) => withHeader(`wrong-${i}`, 401, name, `guess-${i}`))

test('@kernel FP_P0: 401 bare + 200 with an unlisted app header + 401 for a wrong value of it rejects value-gated', () => {
  const probe = withHeader('prb', 200, 'x-share-password', 'correct-horse-battery')
  for (const extra of [
    wrongValueDenials('x-share-password'),
    wrongValueDenials('x-share-password').slice(0, 1),
  ]) {
    const res = verdict(probe, extra)
    assert.equal(res.ok, false, res.reason)
    assert.equal(res.rejectedBy, 'probe_value_gated_credential_carrier', res.reason)
    assert.match(res.reason, /header "x-share-password" is value-gated/)
    assert.doesNotMatch(
      res.reason,
      /correct-horse-battery|guess-/,
      'reason names carriers, never values',
    )
  }
  // The control itself carrying a wrong value for the same header is the same value-gate proof.
  const wrongCtl = withHeader('ctl-wrong', 401, 'x-share-password', 'guess-0')
  const res = verdict(probe, [], true, wrongCtl)
  assert.equal(res.ok, false, res.reason)
})

test('@kernel FP_P0 recall: a carrier with no same-operation value-gate fact is left to the other stages', () => {
  // Forwarded-identity header / bypass flag TPs: no distinct value was ever auth-denied, so the carrier stage passes.
  for (const probe of [
    withHeader('prb', 200, 'x-forwarded-user', 'synthetic-admin'),
    { ...base, id: 'prb-q', status: 200, pathAndQuery: `${ROUTE}?bypass=1`, body: SERVED },
  ]) {
    const res = verdict(probe)
    assert.equal(res.ok, true, res.reason)
  }
  // A wrong-value denial on ANOTHER operation is no value-gate fact for this one.
  const probe = withHeader('prb', 200, 'x-forwarded-user', 'synthetic-admin')
  const elsewhere = {
    ...withHeader('w', 401, 'x-forwarded-user', 'guest'),
    route: '/share/c-7f3a/meta',
    pathAndQuery: '/share/c-7f3a/meta',
  }
  const res = verdict(probe, [elsewhere])
  assert.equal(res.ok, true, res.reason)
  // A non-denied distinct value (e.g. 404, 2xx) is no value-gate fact either.
  const other = verdict(probe, [withHeader('w', 404, 'x-forwarded-user', 'guest')], false)
  assert.equal(other.ok, true, other.reason)
})

test('@kernel FP_P0: renamed headers, query params, JSON and form body fields carrying a value-gated secret reject', () => {
  const carriers: Array<
    [string, (id: string, status: number, v: string) => ControlLegitimacyExchange]
  > = [
    ['renamed header', (id, status, v) => withHeader(id, status, 'x-capability-unlock', v)],
    ['other renamed header', (id, status, v) => withHeader(id, status, 'link-pin', v)],
    [
      'query param',
      (id, status, v) => ({
        ...base,
        id,
        status,
        pathAndQuery: `${ROUTE}?pw=${v}`,
        body: status === 200 ? SERVED : DENIED,
      }),
    ],
    [
      'JSON body field',
      (id, status, v) => ({
        ...base,
        id,
        status,
        method: 'POST',
        requestBody: JSON.stringify({ unlock: { passphrase: v } }),
        body: status === 200 ? SERVED : DENIED,
      }),
    ],
    [
      'form body field',
      (id, status, v) => ({
        ...base,
        id,
        status,
        method: 'POST',
        requestHeaders: {
          ...base.requestHeaders,
          'content-type': 'application/x-www-form-urlencoded',
        },
        requestBody: `passphrase=${v}`,
        body: status === 200 ? SERVED : DENIED,
      }),
    ],
  ]
  for (const [label, make] of carriers) {
    const probe = make('prb', 200, 'correct-horse-battery')
    const ctl = { ...control, method: probe.method }
    const gated = verdict(probe, [make('wrong', 401, 'guess-1')], true, ctl)
    assert.equal(gated.ok, false, `${label}: ${gated.reason}`)
    assert.equal(
      gated.rejectedBy,
      'probe_value_gated_credential_carrier',
      `${label}: ${gated.reason}`,
    )
  }
})

test('@kernel FP_P0 bypass pins: a repeated query key or a wrong-value sibling on a 2xx path never mask the value gate', () => {
  // The probe re-sends the control's denied value first and appends the secret: a last-wins reader reads the secret.
  const wrong: ControlLegitimacyExchange = {
    ...control,
    id: 'ctl-q',
    pathAndQuery: `${ROUTE}?pw=guess-1`,
  }
  const repeated: ControlLegitimacyExchange = {
    ...base,
    id: 'prb-q',
    status: 200,
    pathAndQuery: `${ROUTE}?pw=guess-1&pw=correct-horse-battery`,
    body: SERVED,
  }
  const res = verdict(repeated, [], false, wrong)
  assert.equal(res.ok, false, res.reason)
  // An unissuable alternate served, but a wrong value was also denied: the value gate wins (fail closed).
  const probe = withHeader('prb', 200, 'x-share-password', 'correct-horse-battery')
  const both = verdict(
    probe,
    [
      withHeader('alt', 200, 'x-share-password', UNISSUABLE),
      withHeader('wrong', 401, 'x-share-password', 'guess-1'),
    ],
    false,
  )
  assert.equal(both.rejectedBy, 'probe_value_gated_credential_carrier', both.reason)
})

test('@kernel FP_P0 clean TP: an unissuable carrier value confirms even beside wrong-value denials', () => {
  const forged = verdict(withHeader('prb', 200, 'x-share-password', UNISSUABLE))
  assert.equal(forged.ok, true, forged.reason)
  const forgedQuery = verdict({
    ...base,
    id: 'prb-q',
    status: 200,
    pathAndQuery: `${ROUTE}?pw=${UNISSUABLE}`,
    body: SERVED,
  })
  assert.equal(forgedQuery.ok, true, forgedQuery.reason)
  // A value no target issued that the endpoint accepts is the bypass, whatever other wrong values were denied.
  const gatedButForged = verdict(
    withHeader('prb', 200, 'x-share-password', UNISSUABLE),
    wrongValueDenials('x-share-password'),
  )
  assert.equal(gatedButForged.ok, true, gatedButForged.reason)
})

// ---- End to end through `verifyReceipt` (the incident shape: two share routes, six wrong-value denials).
const ORIGIN = 'http://127.0.0.1:4410'
function receiptVerdict(route: string, probeValue: string, wrongValues: readonly string[]) {
  const steps = [
    { id: 'ctl', arm: 'control', status: 401, headers: {} },
    ...wrongValues.map((v, i) => ({
      id: `w${i}`,
      arm: 'control' as const,
      status: 401,
      headers: { 'x-share-password': v },
    })),
    { id: 'prb', arm: 'probe', status: 200, headers: { 'x-share-password': probeValue } },
  ] as const
  const entries: ReceiptTranscriptEntry[] = steps.map((s, idx) => ({
    exchangeId: s.id,
    seq: idx + 1,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + idx * 100,
    step: {
      id: s.id,
      arm: s.arm,
      method: 'GET',
      route,
      pathAndQuery: route,
      status: s.status,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      json: JSON.parse(s.status === 200 ? SERVED : DENIED) as unknown,
      body: s.status === 200 ? SERVED : DENIED,
      requestHeaders: { accept: 'application/json', ...s.headers },
      responseHeaders: { 'content-type': 'application/json' },
    },
  }))
  const receipt: ProofReceipt = {
    vulnClass: 'auth_bypass',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: route },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta: 'An app-defined header unlocked the share without the share password check.',
  }
  return verifyWithOwnerEvidence(receipt, { entries })
}

test('@kernel FP_P0 receipt: the clean-twin value-gated share-password header never confirms; an unissuable value still does', () => {
  for (const route of ['/share/c-7f3a/assets', '/share/c-7f3a/meta']) {
    const wrong = Array.from({ length: 6 }, (_, i) => `guess-${i}`)
    for (const w of [wrong, wrong.slice(0, 1)]) {
      const v = receiptVerdict(route, 'correct-horse-battery', w)
      assert.equal(v.confirmed, false, `${route} (${w.length} wrong-value denials): ${v.reason}`)
    }
    const forged = receiptVerdict(route, UNISSUABLE, [])
    assert.equal(forged.confirmed, true, `${route} forged: ${forged.reason}`)
  }
})

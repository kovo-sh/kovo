/**
 * What both readers of one case are shown of an unsanitized capsule (a raw broker row may carry anything):
 * every recorded request body with its secrets redacted, a host mint kept verbatim, and one body state per side, so the
 * span-claim check never reads a cut or binary answer as a whole or an empty one.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const MINT = `kovo_tc_${'5b1e90cd'.repeat(4)}`
const OPERATOR_SECRET = 'operator-held-value-77'

const capsuleOf = (probe: Partial<KisFact>): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: 'access_control',
  opId: null,
  outcome: 'rejected',
  reasonCode: null,
  failedStage: null,
  facts: [
    {
      exchangeId: 'p',
      seq: 0,
      origin: 'http://app-a.test',
      method: 'POST',
      path: '/api/session',
      requestHeaders: {},
      status: 200,
      actorPersona: 'member_a',
      actorTenant: 't-1',
      ...probe,
    },
  ],
  personas: [{ handle: 'member_a', role: 'member', tenantRef: 't-1' }],
  claims: { probe: 'p', anonControls: [], controls: [], transcript: null },
  canaries: [
    {
      value: MINT,
      purpose: 'read_disclosure',
      ownerPersona: 'member_a',
      ownerTenant: 't-1',
      mintedInExchangeId: null,
      mintedSeq: null,
    },
  ],
  policyPremise: null,
  verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
})

function shownOf(probe: Partial<KisFact>) {
  const doc = defenseCaseDocOf({
    lead: { method: 'POST', pathTemplate: '/api/session' },
    snapshot: capsuleOf(probe),
    secrets: [{ value: OPERATOR_SECRET, placeholder: '[REDACTED:operator]' }],
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
    observedDenials: [],
  })
  const claimProbe = spanClaimProbeOf(doc)
  assert.ok(claimProbe !== null)
  return { text: projectDefenseCaseFile(doc), probe: claimProbe }
}

test('a request body reaches both readers with its credentials redacted, whatever its encoding', () => {
  const bodies: readonly [string, Partial<KisFact>][] = [
    ['raw JSON', { requestBody: `{"note":"${MINT}","pwd":"short-key-value","pass":5}` }],
    ['decoded JSON', { requestBody: { note: MINT, nested: { otp: 'short-key-value' }, pass: 5 } }],
    [
      'form',
      {
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        requestBody: `note=${MINT}&pass=short-key-value`,
      },
    ],
    ['operator secret', { requestBody: `{"note":"${MINT}","memo":"${OPERATOR_SECRET}"}` }],
  ]
  for (const [name, probe] of bodies) {
    const shown = shownOf(probe)
    for (const text of [shown.text, JSON.stringify(shown.probe)]) {
      assert.ok(text.includes(MINT), `${name}: the host mint stays verbatim`)
      assert.ok(!text.includes('short-key-value'), `${name}: short-named credential`)
      assert.ok(!text.includes(OPERATOR_SECRET), `${name}: operator secret`)
    }
  }
  assert.match(shownOf(bodies[0]![1]).text, /\\"pass\\":5/, 'a numeric tally is no credential')
})

test('each side of an exchange says whether it is whole, cut, binary or unrecorded', () => {
  const kindsOf = (probe: Partial<KisFact>): readonly string[] => {
    const { request, response, timeline } = shownOf(probe).probe
    // The probe's own step refers to the bodies above it, which are stated once.
    assert.ok(timeline[0]!.slot === 'probe' && 'same_as_top_level_probe' in timeline[0]!)
    assert.ok(!('request' in timeline[0]!) && !('response' in timeline[0]!))
    return [request.kind, response.kind]
  }
  const cut = { responseHeaders: { 'X-Kovo-Truncated': '1' } }
  const bytes = { responseBinary: { bodyBase64: '', truncated: true } }
  assert.deepEqual(kindsOf({ responseBody: '' }), ['none', 'none'])
  assert.deepEqual(kindsOf({ requestBody: '{}', responseBody: '{"id":1}' }), ['full', 'full'])
  assert.deepEqual(kindsOf({ ...cut, responseBody: '{"id":' }), ['none', 'cut'])
  assert.deepEqual(kindsOf({ ...cut, responseBody: '' }), ['none', 'cut'], 'cut before any byte')
  assert.deepEqual(kindsOf(bytes), ['none', 'binary'], 'withheld bytes are still a binary answer')
})

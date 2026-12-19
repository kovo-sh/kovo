/**
 * dj-w0 G2: the RBAC arm broker's inferred privileged control is the latest exchange the kernel's own K3 verifier
 * (`verifyPrivilegedControl`) admits over the round's sealed fact graph, never a raw `2xx` status range (<1s, `$0`):
 *   1. a bound `privilegedControl` / `control` slot still wins unverified (the kernel judges a script-tagged slot);
 *   2. a same-origin `302` PRG control is admitted only when its fresh control canary lands in the tagged `beforeRead`
 *      before the probe (an unlanded canary, or no `beforeRead`, infers no control: `missing_privileged_control`);
 *   3. a refused or committed-but-unverifiable later candidate never shadows an earlier admitted `2xx`;
 *   4. labels are necessary, never sufficient: an unrecorded role, the probe's own persona, a non-outranking persona,
 *      another tenant, an anonymous caller or a post-probe exchange is never inferred.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { selectPrivilegedControl } from '../src/server/verify/coding-prove/prove-rbac-arm-broker.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const CONTROL_CANARY = 'kovo_rb_c0ffee00c0ffee00c0ffee00'
const PROBE_CANARY = 'kovo_rb_beef0000beef0000beef0000'

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: '/settings',
  pathAndQuery: '/settings',
  query: {},
  rawRequestUrl: '/settings',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: { 'content-type': 'text/html' },
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'admin_a',
  actorTenant: 'tenant-a',
  actorRole: 'admin',
  credentialFingerprint: 'fp-admin',
  usedHandles: [],
  ...over,
})

const post = (label: string): Partial<RecordedProveExchange> => ({
  method: 'POST',
  requestHeaders: FORM,
  rawRequestHeaders: FORM,
  requestBody: `label=${label}`,
  rawRequestBody: `label=${label}`,
})
const viewer = {
  actorPersona: 'viewer_a',
  actorRole: 'viewer',
  credentialFingerprint: 'fp-v',
} as const
const outranks = (a: string, b: string) => a === 'admin_a' && b === 'viewer_a'
const probe = ex({
  exchangeId: 'probe',
  seq: 9,
  ...post(PROBE_CANARY),
  ...viewer,
  roleTag: 'probe',
})
const beforeRead = (body: string) =>
  ex({ exchangeId: 'before', seq: 5, responseBody: body, roleTag: 'beforeRead' })
const prg = (seq: number, label = CONTROL_CANARY) =>
  ex({
    exchangeId: `prg-${seq}`,
    seq,
    ...post(label),
    status: 302,
    responseHeaders: { location: '/settings' },
  })
const pick = (xs: readonly RecordedProveExchange[]) =>
  selectPrivilegedControl(xs, probe, outranks)?.exchangeId

describe('G2: inferred privileged control is K3-admitted, never a raw 2xx range', () => {
  it('a bound slot wins unverified: the kernel judges a script-tagged control', () => {
    const tagged = ex({
      exchangeId: 'tagged',
      seq: 3,
      ...post('x'),
      status: 403,
      roleTag: 'privilegedControl',
    })
    const ok = ex({ exchangeId: 'ok', seq: 2, ...post('y') })
    assert.equal(pick([ok, tagged, probe]), 'tagged')
    const control = ex({ exchangeId: 'control', seq: 4, ...viewer, roleTag: 'control' })
    assert.equal(pick([ok, control, probe]), 'control')
  })

  it('a 302 PRG control counts only once its fresh canary lands in the beforeRead before the probe', () => {
    assert.equal(pick([prg(2), beforeRead(`<p>${CONTROL_CANARY}</p>`), probe]), 'prg-2')
    assert.equal(pick([prg(2), beforeRead('<p>unchanged</p>'), probe]), undefined)
    assert.equal(pick([prg(2), probe]), undefined)
  })

  it('an unverifiable later candidate never shadows an earlier admitted 2xx', () => {
    const ok = ex({ exchangeId: 'ok', seq: 2, ...post('y') })
    const refused = ex({ exchangeId: 'refused', seq: 3, ...post('z'), status: 403 })
    const before = beforeRead('<p>unchanged</p>')
    assert.equal(pick([ok, refused, prg(4), before, probe]), 'ok')
  })

  it('labels are necessary, never sufficient: no inferred control off an unattested principal or order', () => {
    const at = (over: Partial<RecordedProveExchange>) => [
      ex({ exchangeId: 'c', seq: 2, ...post('y'), ...over }),
      probe,
    ]
    assert.equal(pick(at({})), 'c')
    for (const [why, over] of [
      ['unrecorded role', { actorRole: null }],
      ['the probe persona', { ...viewer, credentialFingerprint: 'fp-v2' }],
      ['a non-outranking persona', { actorPersona: 'editor_a' }],
      ['another tenant', { actorTenant: 'tenant-b' }],
      ['anonymous', { actorPersona: 'anonymous', actorTenant: null, credentialFingerprint: null }],
      ['after the probe', { seq: 12 }],
      ['another operation', { method: 'GET', requestBody: undefined, rawRequestBody: undefined }],
    ] as const)
      assert.equal(pick(at(over)), undefined, why)
  })
})

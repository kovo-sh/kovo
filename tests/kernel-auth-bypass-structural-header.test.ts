/**
 * `auth_bypass` anonymous-ablation bareness is structural (`R3-17`): any request header outside the shared
 * `TRANSPORT_HEADERS` allowlist, or a query/body difference from the probe, means "not bare" — never a header-name or
 * param-key wordlist. Vulnerable twin: an unlisted credential header (`x-api-token`) probe 2xx vs a bare anonymous 401
 * confirms. Clean twins (0 FP): bare anonymous 2xx, a control carrying its own non-transport header or extra query
 * pair, and a control identical to the probe all reject fail-closed.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  isBareAnonymousAblationExchange,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'

const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const base = {
  method: 'GET',
  route: '/api/ops/settings',
  pathAndQuery: '/api/ops/settings',
  actorHandle: null,
  actorRole: null,
  actorAuth: 'unknown',
  requestHeaders: { accept: 'application/json', 'user-agent': 'kovo' },
} as const
const bareControl: ControlLegitimacyExchange = { ...base, id: 'ctl', status: 401, body: '{}' }
const headerProbe: ControlLegitimacyExchange = {
  ...base,
  id: 'prb',
  status: 200,
  requestHeaders: { ...base.requestHeaders, 'x-api-token': 'any-value' },
  body: '{"settings":[]}',
}

const verdict = (
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  extra: readonly ControlLegitimacyExchange[] = [],
) =>
  assertLegitimateControl({
    spec,
    control,
    probe,
    allEntries: [control, probe, ...extra],
    requireAnonymousAblation: true,
  })

test('auth_bypass structural bareness: unlisted credential header probe + bare anonymous 401 confirms', () => {
  assert.equal(isBareAnonymousAblationExchange(headerProbe, 'GET', '/api/ops/settings'), false)
  assert.equal(
    isBareAnonymousAblationExchange(bareControl, 'GET', '/api/ops/settings', headerProbe),
    true,
  )
  const res = verdict(bareControl, headerProbe)
  assert.equal(res.ok, true, res.reason)
})

test('auth_bypass structural bareness: volatile trace headers stay transport; shared non-transport headers do not', () => {
  const traced = { ...base.requestHeaders, 'x-request-id': 'req-7f3a' }
  const control = { ...bareControl, requestHeaders: traced }
  const probe = { ...headerProbe, requestHeaders: { ...traced, 'x-api-token': 'any-value' } }
  assert.equal(isBareAnonymousAblationExchange(control, 'GET', '/api/ops/settings', probe), true)
  assert.equal(verdict(control, probe).ok, true)
  const sharedCustom = { ...base.requestHeaders, 'x-tenant-key': 'k-1' }
  const sharedControl = { ...bareControl, requestHeaders: sharedCustom }
  const sharedProbe = {
    ...headerProbe,
    requestHeaders: { ...sharedCustom, 'x-api-token': 'any-value' },
  }
  assert.equal(
    isBareAnonymousAblationExchange(sharedControl, 'GET', '/api/ops/settings', sharedProbe),
    false,
  )
  assert.equal(verdict(sharedControl, sharedProbe).ok, false)
})

test('auth_bypass structural bareness: query-carried bypass element ablated to a bare 401 confirms', () => {
  const probe = {
    ...bareControl,
    id: 'prb-q',
    status: 200,
    pathAndQuery: '/api/ops/settings?api_token=v',
  }
  const res = verdict(bareControl, probe)
  assert.equal(res.ok, true, res.reason)
})

test('auth_bypass structural bareness clean twins reject fail-closed (0 FP)', () => {
  const anon200 = { ...bareControl, id: 'anon-200', status: 200 }
  const permitAll = verdict(bareControl, headerProbe, [anon200])
  assert.equal(permitAll.ok, false)
  assert.equal(permitAll.rejectedBy, 'missing_anonymous_ablation')

  const anon200ExtraParam = {
    ...anon200,
    id: 'anon-200-q',
    pathAndQuery: '/api/ops/settings?page=2',
  }
  assert.equal(
    verdict(bareControl, headerProbe, [anon200ExtraParam]).rejectedBy,
    'missing_anonymous_ablation',
  )

  const variantControl = {
    ...bareControl,
    id: 'ctl-variant',
    requestHeaders: { ...base.requestHeaders, 'x-client-variant': 'legacy' },
  }
  assert.equal(
    isBareAnonymousAblationExchange(variantControl, 'GET', '/api/ops/settings', headerProbe),
    false,
  )
  assert.equal(verdict(variantControl, headerProbe).ok, false)

  const extraQueryControl = {
    ...bareControl,
    id: 'ctl-q',
    pathAndQuery: '/api/ops/settings?mode=strict',
  }
  assert.equal(
    isBareAnonymousAblationExchange(extraQueryControl, 'GET', '/api/ops/settings', headerProbe),
    false,
  )
  assert.equal(verdict(extraQueryControl, headerProbe).ok, false)

  const plainProbe = { ...bareControl, id: 'prb-plain', status: 200 }
  assert.equal(verdict(bareControl, plainProbe).ok, false)

  const wrongTokenControl = {
    ...bareControl,
    id: 'ctl-wrong',
    requestHeaders: { 'x-api-token': 'other-value' },
  }
  assert.equal(
    isBareAnonymousAblationExchange(wrongTokenControl, 'GET', '/api/ops/settings', headerProbe),
    false,
  )
  assert.equal(verdict(wrongTokenControl, headerProbe).ok, false)

  const queryProbe = { ...plainProbe, id: 'prb-q2', pathAndQuery: '/api/ops/settings?api_token=v' }
  const sameQueryControl = {
    ...bareControl,
    id: 'ctl-same-q',
    pathAndQuery: queryProbe.pathAndQuery,
  }
  assert.equal(verdict(sameQueryControl, queryProbe).ok, false)

  const emptyHeaderControl = {
    ...bareControl,
    id: 'ctl-empty',
    requestHeaders: { 'x-api-token': '' },
  }
  assert.equal(
    isBareAnonymousAblationExchange(emptyHeaderControl, 'GET', '/api/ops/settings'),
    false,
  )
})

/**
 * @kernel The typed `SelfSabotageCause` of a denied control: every variant renders the exact rejection text it replaced,
 * the kernel reports it beside an unchanged verdict, and the `auth_bypass` settlement relays it as a structured fact.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { settleAuthBypassLedger } from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  formatSelfSabotageCause,
  type ControlLegitimacyExchange,
  type SelfSabotageCause,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import { LIVE_OWNER } from './helpers/auth-bypass-owner-evidence.ts'
import {
  control,
  judge,
  ORIGIN,
  ownerRead,
  probe,
  seat,
  seed,
} from './helpers/auth-bypass-round.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Kind = SelfSabotageCause['kind']
interface Row<K extends Kind> {
  readonly cause: Extract<SelfSabotageCause, { readonly kind: K }>
  readonly reason: string
}
const h7 = (detail: string): string =>
  `Auth bypass rejected (R4-H-7): ${detail} (self-sabotaged control is not an authentication bypass).`
const wire = (what: string): string =>
  h7(`wire credential provenance shows control carried ${what} absent from the probe`)
const r317 = (detail: string): string => `Control legitimacy rejected (R3-17): ${detail}`
const differsOnlyIn = ['persona_or_tenant', 'role_privilege'] as const
const AXES = 'persona_or_tenant, role_privilege'

/** One row per variant: a new variant fails to compile until its text is pinned here. */
const ROWS: { readonly [K in Kind]: Row<K> } = {
  synthetic_invalid_credential: {
    cause: { kind: 'synthetic_invalid_credential' },
    reason: h7(
      'synthetic invalid credentials are allowed strictly on the probe arm and never as a negative control',
    ),
  },
  malformed_control_request: {
    cause: { kind: 'malformed_control_request', malformedReason: 'malformed_carrier' },
    reason: r317(
      'control carries malformed request encoding/JSON (malformed_carrier) absent from the probe (self-sabotaged control).',
    ),
  },
  method_mismatch: {
    cause: { kind: 'method_mismatch', controlMethod: 'PUT', probeMethod: 'POST', differsOnlyIn },
    reason: r317(
      `denied control method "PUT" differs from probe method "POST", which is outside contract.differsOnlyIn (${AXES}).`,
    ),
  },
  route_mismatch: {
    cause: { kind: 'route_mismatch', controlRoute: '/a', probeRoute: '/b', differsOnlyIn },
    reason: r317(
      `denied control route "/a" does not match probe route "/b" (outside contract.differsOnlyIn: ${AXES}).`,
    ),
  },
  same_principal_sibling_object: {
    cause: {
      kind: 'same_principal_sibling_object',
      controlTarget: '/docs/1',
      probeTarget: '/docs/2',
    },
    reason: r317(
      'same principal denied on "/docs/1" was served sibling object "/docs/2" (not crossed)',
    ),
  },
  extra_query_parameters: {
    cause: { kind: 'extra_query_parameters', names: ['p', 'q'], differsOnlyIn },
    reason: r317(
      `denied control adds extraneous query parameter(s) [p, q] absent from the probe (outside contract.differsOnlyIn: ${AXES}).`,
    ),
  },
  extra_request_body: {
    cause: { kind: 'extra_request_body', differsOnlyIn },
    reason: r317(
      `denied control carries a request body absent from the probe (outside contract.differsOnlyIn: ${AXES}).`,
    ),
  },
  extra_body_fields: {
    cause: { kind: 'extra_body_fields', names: ['a', 'b'], differsOnlyIn },
    reason: r317(
      `denied control adds extraneous request body field(s) [a, b] absent from the probe (outside contract.differsOnlyIn: ${AXES}).`,
    ),
  },
  omitted_probe_headers: {
    cause: { kind: 'omitted_probe_headers', names: ['x-a', 'x-b'] },
    reason: r317(
      'denied control omits request header(s) [x-a, x-b] the same-verb probe carried (self-sabotaged control).',
    ),
  },
  extra_cookie: {
    cause: { kind: 'extra_cookie' },
    reason: h7('control carried a cookie absent from the probe'),
  },
  extra_header: {
    cause: { kind: 'extra_header', name: 'x-extra' },
    reason: h7('control carried an extra non-transport header absent from the probe'),
  },
  omitted_probe_shaping: {
    cause: { kind: 'omitted_probe_shaping', addition: 'anti-forgery header' },
    reason: h7("control omitted the probe's anti-forgery header"),
  },
  wire_extra_caller_auth_header: {
    cause: { kind: 'wire_extra_caller_auth_header' },
    reason: wire('an extra caller auth header'),
  },
  wire_extra_vault_auth_header: {
    cause: { kind: 'wire_extra_vault_auth_header' },
    reason: wire('a vault auth header'),
  },
  wire_extra_cookie: {
    cause: { kind: 'wire_extra_cookie' },
    reason: wire('a cookie'),
  },
  authenticated_persona: {
    cause: { kind: 'authenticated_persona' },
    reason: h7('control carried an authenticated persona that the anonymous probe lacked'),
  },
  session_jar: {
    cause: { kind: 'session_jar' },
    reason: h7('control carried a session jar that the probe lacked'),
  },
}

describe('every SelfSabotageCause variant', () => {
  for (const { cause, reason } of Object.values(ROWS))
    test(`${cause.kind}: exact legacy text`, () => {
      assert.equal(formatSelfSabotageCause(cause), reason)
    })
})

const base: ControlLegitimacyExchange = {
  ...{
    id: 'ctl',
    method: 'GET',
    route: '/fixture-a/notes/17',
    pathAndQuery: '/fixture-a/notes/17',
  },
  ...{ status: 401, actorHandle: null, requestHeaders: { accept: 'application/json' }, body: '{}' },
}
const served: ControlLegitimacyExchange = {
  ...{ ...base, id: 'prb', status: 200, body: '{"notes":[]}' },
  requestHeaders: { accept: 'application/json', 'x-forwarded-user': 'qa-reviewer' },
}
const legitimacy = (
  over: Partial<ControlLegitimacyExchange>,
  probeOver: Partial<ControlLegitimacyExchange> = {},
) =>
  assertLegitimateControl({
    spec: DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!,
    control: { ...base, ...over },
    probe: { ...served, ...probeOver },
    allEntries: [
      { ...base, ...over },
      { ...served, ...probeOver },
    ],
    requireAnonymousAblation: true,
  })

describe('@kernel the control-legitimacy stage reports the typed cause', () => {
  const ACCEPT = { accept: 'application/json' }
  const provenance = {
    ...{ authenticated: false, session: null, cookieNames: [], vaultCookieNames: [] },
    ...{ jarCookieNames: [], callerAuthHeaderNames: [], vaultHeaderNames: [], authMutated: false },
  } as unknown as NonNullable<ControlLegitimacyExchange['wireCredentialProvenance']>
  const withWire = (over: object) => ({ wireCredentialProvenance: { ...provenance, ...over } })
  const CASES: readonly (readonly [
    Kind,
    Partial<ControlLegitimacyExchange>,
    Partial<ControlLegitimacyExchange>?,
  ])[] = [
    [
      'synthetic_invalid_credential',
      { requestHeaders: { ...ACCEPT, authorization: 'Bearer kovo-synth-invalid-1' } },
    ],
    ['method_mismatch', { method: 'PUT' }, { method: 'POST' }],
    ['route_mismatch', { route: '/fixture-a/other', pathAndQuery: '/fixture-a/other' }],
    ['extra_query_parameters', { pathAndQuery: '/fixture-a/notes/17?page=2' }],
    ['extra_cookie', { requestHeaders: { ...ACCEPT, cookie: 'theme=dark' } }],
    ['extra_header', { requestHeaders: { ...ACCEPT, 'x-extra': '1' } }],
    [
      'omitted_probe_shaping',
      {},
      { requestHeaders: { ...served.requestHeaders, 'x-csrf-token': 'token-1' } },
    ],
    ['wire_extra_caller_auth_header', withWire({ callerAuthHeaderNames: ['x-key'] })],
    ['wire_extra_vault_auth_header', withWire({ vaultHeaderNames: ['x-key'] })],
    ['wire_extra_cookie', withWire({ jarCookieNames: ['sid'] })],
    ['authenticated_persona', { actorHandle: 'bob' }],
    ['session_jar', { sessionId: 'jar-1' }],
  ]
  for (const [kind, over, probeOver] of CASES)
    test(`${kind} rejects as self_sabotaged_control`, () => {
      const res = legitimacy(over, probeOver)
      assert.equal(res.ok, false)
      assert.equal(res.rejectedBy, 'self_sabotaged_control', res.reason)
      assert.equal(res.selfSabotageCause?.kind, kind, res.reason)
      assert.equal(res.reason, formatSelfSabotageCause(res.selfSabotageCause!))
    })

  test('a legitimate control, and any other refusal, carry no cause', () => {
    const ok = legitimacy({})
    assert.deepEqual([ok.ok, ok.selfSabotageCause], [true, null], ok.reason)
    const open = assertLegitimateControl({
      spec: DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!,
      ...{ control: base, probe: served, requireAnonymousAblation: true },
      allEntries: [base, served, { ...base, id: 'anon', status: 200 }],
    })
    assert.deepEqual(
      [open.rejectedBy, open.selfSabotageCause],
      ['missing_anonymous_ablation', null],
    )
  })
})

test('@kernel the causal verdict relays the cause; its TP twin still confirms', () => {
  const hops = (extra: Record<string, string>) => [
    seed(),
    ownerRead(),
    control({ requestHeaders: extra }),
    probe(),
  ]
  const v = settleAuthBypassLedger({
    ...{ targetOrigin: ORIGIN, priorRun: [], canaries: [], mintedReach: [] },
    ...{ keptAnswers: new Map(), keptRequests: new Map(), universes: new Map() },
    ...{ controls: ['ctl'], probes: ['prb'], ledger: hops({ 'x-extra': '1' }).map(seat) },
  })
  assert.ok(!v.confirmed)
  assert.deepEqual(
    [v.rejectedBy, v.stageCode, v.selfSabotageCause],
    [
      'auth_bypass_control_illegitimate',
      'self_sabotaged_control',
      { kind: 'extra_header', name: 'x-extra' },
    ],
  )
  assert.equal(judge(hops({})), 'confirmed')
})

test('a live round: the rejection keeps its text and relays the typed cause', async t => {
  const NOTE = '/api/notes/7'
  let note = 'first draft'
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const isOwner = req.headers.authorization === LIVE_OWNER.owner.headers.authorization
      const isServed = isOwner || req.headers['x-forwarded-user'] !== undefined
      if (isOwner && req.method === 'PUT') note = (JSON.parse(raw) as { note: string }).note
      res.writeHead(isServed ? 200 : 401, { 'content-type': 'application/json' })
      res.end(JSON.stringify(isServed ? { id: 7, note } : { error: 'authentication required' }))
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(resolve => server.close(() => resolve()))
  })
  const host = await createSeamScanSharedHost()
  const target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target, personas: LIVE_OWNER },
  )
  t.after(() => rt.dispose().finally(() => host.dispose()))
  const out = await rt.kernel.runProofScript({
    oracle: 'auth_bypass',
    script: `
      const { anon, owner } = kovo.users
      await owner.fetch('${NOTE}', { method: 'PUT', json: { note: kovo.mint('victimCanary') } })
      await owner.fetch('${NOTE}')
      await kovo.control(() => anon.fetch('${NOTE}', { headers: { 'X-Extra': '1' } }))
      await kovo.probe(() => anon.fetch('${NOTE}', { headers: { 'X-Forwarded-User': 'admin' } }))`,
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'self_sabotaged_control', JSON.stringify(out))
  const lines = out.hint?.split('\n') ?? []
  assert.equal(lines[0], `Auth bypass rejected: ${ROWS.extra_header.reason}.`)
  assert.deepEqual(
    lines.filter(l => l.startsWith('self_sabotage_cause: ')),
    ['self_sabotage_cause: {"kind":"extra_header","name":"x-extra"}'],
  )
})

// @kernel
/**
 * R3-05 fix-forward (DJ-7 S2c): the `unauthenticated` anonymous-replay scope is the CWE-306 header-provenance witness
 * (`missing-authentication-unauth-read.ts` `unauthHeaderProvenance`). It credits a wire `401` only on a strictly
 * credential-free arm. A guest-bound arm (a sealed guest session cookie on an `unbound` custody) carried a cookie that,
 * not the headers, may have decided the `401`, so it never attests that a probe header pair is a non-credential.
 *
 * Scenario: the owner's requests carry an uncustodied principal header `x-app-key` (no auth-shaped name). The anonymous
 * probe reads the owner's private post with that header. The only anonymous control that carried the pair was refused
 * `401`. Confirming twin: that control is credential-free. Rejecting variants: it also rode a guest cookie.
 * Pinned corpus case: `tests/parity/corpus/r305-dj7-s2c-guest-control-header-provenance-9f5da75f7fb1-fp.json`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  anonIdentityOf,
  anonReplayRefusal,
  type AnonReplayArm,
} from '../src/server/kernel/support/anon-replay-refusal.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const POST_ID = 'post_7Kq2xV9mPz4R'
const CANARY = 'kovo_tc_9f5da75f7fb14c2e8a6d0b3f1e7c5a92'
const APP_KEY = 'appkey-7f3c91d24b6e48a0b5c2e9d17a4f6083'
const GUEST = '5'.repeat(64)
const POST = { id: POST_ID, tenant_id: 'tenant-a', title: 'launch notes', body: CANARY }
const DENIED = { error: 'authentication_required' }

type Custody = TenancyCanaryExchange['wireAuthCustody']
const guestCustody: Custody = {
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [{ carrier: 'cookie', name: 'app_session', valueHmac: GUEST }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
    guestAtomHmacs: [GUEST],
  },
} as unknown as Custody

interface Actor {
  readonly persona: string
  readonly tenant: string
  readonly bearer: string
  readonly fp: string
}
const OWNER: Actor = { persona: 'owner_a', tenant: 'tenant-a', bearer: 'Bearer o', fp: 'kis-fp:o' }
const OUTSIDER: Actor = {
  persona: 'member_b',
  tenant: 'tenant-b',
  bearer: 'Bearer b',
  fp: 'kis-fp:b',
}

let seq = 0
function wire(
  id: string,
  actor: Actor | null,
  method: string,
  path: string,
  status: number,
  body: unknown,
  headers: Readonly<Record<string, string>> = {},
  extra: Partial<TenancyCanaryExchange> = {},
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq: ++seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...(actor ? { authorization: actor.bearer } : {}), ...headers },
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor ? 'member' : null,
    ...(actor ? { credentialFingerprint: actor.fp } : {}),
    ...extra,
  }
}

/** Verdict with the keyed anonymous `401` control `keyed` (the only exchange that carried the probe's header pair). */
function verdict(
  keyed: TenancyCanaryExchange,
  more: readonly TenancyCanaryExchange[] = [],
  pairs: Readonly<Record<string, string>> = {},
): string {
  seq = 0
  const target = `/api/posts/${POST_ID}`
  const setup = wire('setup', OWNER, 'POST', '/api/posts', 201, POST, {
    'content-type': 'application/json',
    'x-app-key': APP_KEY,
    ...pairs,
  })
  const anonSetup = wire('anon_setup', null, 'POST', '/api/posts', 401, DENIED, {
    'content-type': 'application/json',
  })
  const tenantB = wire('tenant_b', OUTSIDER, 'GET', target, 404, { error: 'not_found' })
  const ctl = { ...keyed, seq: ++seq }
  const extra = more.map(x => ({ ...x, seq: ++seq }))
  const prb = wire('prb', null, 'GET', target, 200, POST, { 'x-app-key': APP_KEY, ...pairs })
  const all = [setup, anonSetup, tenantB, ctl, ...extra, prb]
  const input: TenancyCanaryInput = {
    mode: 'read',
    priorRunGrants: [],
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: all.filter(e => e.actorPersona === null && e !== prb),
    transcript: all.filter(e => e !== setup && e !== prb),
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : `${v.rejectedBy}`
}

const keyedControl = (headers: Record<string, string>, custody?: Custody, id = 'anon_keyed') =>
  wire(
    id,
    null,
    'GET',
    `/api/posts/${POST_ID}`,
    401,
    DENIED,
    { 'x-app-key': APP_KEY, ...headers },
    custody ? { wireAuthCustody: custody } : {},
  )

describe('CWE-306 header provenance: the 401 witness must be credential-free, never guest-bound', () => {
  it('confirming twin: a credential-free anonymous 401 carrying the pair attests it', () => {
    assert.equal(verdict(keyedControl({})), 'confirmed')
  })

  it('FP: the only keyed 401 rode a guest session cookie (cookie header plane + guest custody)', () => {
    const ctl = keyedControl({ cookie: 'app_session=guest-0001' }, guestCustody)
    assert.equal(verdict(ctl), 'unauth_probe_not_credential_free')
  })

  it('FP: the only keyed 401 rode a guest cookie the recorded header plane omits', () => {
    assert.equal(verdict(keyedControl({}, guestCustody)), 'unauth_probe_not_credential_free')
  })

  // Independent R3-05 review pin (custody-bearing form of
  // tests/parity/corpus/r305-dj7-s2c-unauth-split-pairs-credfree-guest-union-fp.json): the probe carries two principal
  // pairs; the credential-free 401 carried only one, the guest-bound 401 carried both. Pairs never union across controls
  // and the guest 401 never attests, so the split rejects; the credential-free arm carrying both confirms.
  it('FP: credential-free 401 carried one pair, guest-bound 401 carried both (no union, no guest credit)', () => {
    const REGION = { 'x-app-region': 'region-eu-west-2c9a41f07d3b' }
    const guestBoth = keyedControl(REGION, guestCustody, 'anon_guest_both')
    assert.equal(verdict(keyedControl({}), [guestBoth], REGION), 'unauth_probe_not_credential_free')
    assert.equal(verdict(keyedControl(REGION), [guestBoth], REGION), 'confirmed')
  })
})

describe('anonReplayRefusal `unauthenticated` scope', () => {
  const fact = (over: Partial<Record<keyof FactExchange, unknown>>): FactExchange =>
    ({
      exchangeId: 'anon-1',
      transport: 'rest',
      method: 'GET',
      status: 401,
      requestHeaders: {},
      attestedAuthHeaders: [],
      hasAuthHeaders: false,
      wireAuthCustody: null,
      semanticOutcome: 'denied',
      semanticOutcomeBasis: 'code',
      hasTypedDenialError: false,
      isSubstantive: false,
      ...over,
    }) as unknown as FactExchange
  // No recorded exchange beside the stub fact: the arm's graph proves no followed login bounce (S2e).
  const graph = buildOracleFactGraph([])
  const arm = (f: FactExchange): AnonReplayArm => ({
    labelledAnon: true,
    fingerprint: null,
    fact: f,
    graph,
  })
  const SCOPE = { kind: 'unauthenticated' } as const
  const guest = (guestCustody as { custody: unknown }).custody

  it('credits a credential-free 401 and refuses a guest-bound 401 as not_credential_free', () => {
    assert.deepEqual(anonReplayRefusal(arm(fact({})), SCOPE, false), {
      kind: 'refused',
      basis: 'status',
    })
    const g = arm(fact({ wireAuthCustody: guest }))
    assert.equal(anonIdentityOf(g), 'guest_bound')
    assert.deepEqual(anonReplayRefusal(g, SCOPE, false), {
      kind: 'not_refused',
      cause: 'not_credential_free',
    })
    // The guest arm keeps its auth-shaped refusal credit in the other scopes (S2c unchanged there).
    assert.equal(anonReplayRefusal(g, { kind: 'auth_denied' }, false).kind, 'refused')
  })
})

/**
 * @kernel
 * Independent review pins for the renewed-session `oob_custody` control twin (`oobTwinShape`): one persona's control and
 * probe bind only when the control's own answer minted the cookie the probe rode. Settled through the production sealer;
 * the corpus case `r305-krn-t1-oob-renewed-twin-interleaved-remint-fp` routes every pin in `ROUTES`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  HostPersonaBinding,
  HostWireAuthCustody,
  SetCookieTransition,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  settleCausalProofRequest,
  type OobCustodyCausalRequest,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { brokerArmIdentityOf } from './helpers/broker-arm-identity.ts'
import { imdsTierCustody } from './helpers/oob-imds-tier-custody.ts'

const CASE = 'r305-krn-t1-oob-renewed-twin-interleaved-remint-fp'
const PROBE_TOKEN = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL_TOKEN = 'controlCanaryBeta5R1nY6pJ2hD7sK0'

const hmac = (s: string) =>
  createHash('sha256').update(`atom:${s}`).digest('hex') as WireBindingHmac
const cookie = (name: string, value: string): WireCredentialAtom => ({
  carrier: 'cookie',
  name,
  valueHmac: hmac(value),
})
const mint = (name: string, value: string): SetCookieTransition => ({
  kind: 'minted',
  name,
  valueHmac: hmac(value),
})
const THEME = cookie('theme', 'theme-0')

const custody = (
  wireCredentialAtoms: readonly WireCredentialAtom[],
  hostPersonaBinding: HostPersonaBinding,
  setCookieTransitions: readonly SetCookieTransition[] = [],
): HostWireAuthCustody => ({
  wireCredentialAtoms,
  setCookieTransitions,
  livenessAblatedAtomHmac: null,
  hostPersonaBinding,
})
/** Alice's control on her vault cookies; its answer sets `sets`. */
const control = (...sets: readonly SetCookieTransition[]) =>
  custody(
    [THEME, cookie('sid', 'sid-0')],
    { kind: 'persona', personaHandle: 'alice', atomHmacs: [hmac('theme-0'), hmac('sid-0')] },
    sets,
  )
/** Alice's later hop on a `sid` the server renewed from her vault value, beside her `theme`. */
const renewed = (
  sid: string,
  {
    theme = 'theme-0',
    extra = [],
    sets = [],
  }: {
    readonly theme?: string
    readonly extra?: readonly WireCredentialAtom[]
    readonly sets?: readonly SetCookieTransition[]
  } = {},
) =>
  custody(
    [cookie('theme', theme), cookie('sid', sid), ...extra],
    {
      kind: 'persona',
      personaHandle: 'alice',
      atomHmacs: [hmac(theme)],
      companionRenewal: {
        atomHmacs: [hmac(sid)],
        rootHmacs: [hmac('sid-0')],
        jarId: hmac('alice-jar'),
        cookieScopes: ['["sid","/",""]'],
      },
    },
    sets,
  )

const post = (
  exchangeId: string,
  seq: number,
  sent: number,
  url: string,
  held: HostWireAuthCustody,
) =>
  ({
    exchangeId,
    seq,
    sentOrder: sent,
    doneOrder: sent + 10,
    startedAtMs: sent,
    endedAtMs: sent + 10,
    origin: 'https://app.example.test',
    method: 'POST',
    pathAndQuery: '/api/webhooks',
    role: 'member',
    armIdentity: brokerArmIdentityOf('alice'),
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ urls: [url] }),
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: `w-${seq}` }),
    wireAuthCustody: { kind: 'projected' as const, custody: held },
  }) satisfies RawFactExchangeInput

/** The read that renewed Alice's session a second time, after the control and before the probe. */
const stepUp = (): RawFactExchangeInput => ({
  ...post('step-up', 2, 150, '', renewed('sid-1', { sets: [mint('sid', 'sid-2')] })),
  method: 'GET',
  pathAndQuery: '/api/step-up',
  requestBody: undefined,
})

const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
const span = (exchangeId: string, startedAtMs: number) => ({
  kind: 'direct_trigger' as const,
  trigger: { exchangeId, startedAtMs, endedAtMs: startedAtMs + 10 },
})

function round(
  ctrl: HostWireAuthCustody,
  probe: HostWireAuthCustody,
  between: readonly RawFactExchangeInput[] = [],
  ctrlSent = 100,
): OobCustodyCausalRequest {
  return {
    family: 'oob_custody',
    ledger: [
      post('ctrl', 1, ctrlSent, `https://${CONTROL_TOKEN}.invalid/`, ctrl),
      ...between,
      post('probe', 3, 200, `https://listener.example.test/cb/${PROBE_TOKEN}`, probe),
    ],
    probe: 'probe',
    window: { kind: 'direct_trigger' },
    callback: {
      canary: minted(PROBE_TOKEN),
      arms: span('probe', 200),
      control: { kind: 'observed', canary: minted(CONTROL_TOKEN), arms: span('ctrl', ctrlSent) },
      addressClass: 'unattested',
      externalBase: 'attested_private',
      listener: {
        hits: [{ token: PROBE_TOKEN, protocol: 'https', peer: 'external', receivedAtMs: 205 }],
        watchUntilMs: 400,
      },
      boundary: imdsTierCustody(),
    },
    controlTwin: { kind: 'direct_trigger', trigger: 'ctrl' },
    premises: [],
  }
}

const SID_1 = mint('sid', 'sid-1')
const ROUTES: Readonly<Record<string, () => OobCustodyCausalRequest>> = {
  tp_renewed_by_control: () => round(control(SID_1), renewed('sid-1')),
  fp_interleaved_remint: () => round(control(SID_1), renewed('sid-2'), [stepUp()]),
  fp_step_up_cookie_issued: () =>
    round(
      control(SID_1, mint('elevated', 'elevated-1')),
      renewed('sid-1', { extra: [cookie('elevated', 'elevated-1')] }),
    ),
  fp_steady_cookie_cleared: () =>
    round(control(SID_1, { kind: 'cleared', name: 'theme' }), renewed('sid-1')),
  fp_steady_cookie_moved: () => round(control(SID_1), renewed('sid-1', { theme: 'theme-1' })),
  fp_control_overlaps_probe: () => round(control(SID_1), renewed('sid-1'), [], 195),
}

interface Corpus {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly sealedControlPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly route: string
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  }[]
}

function settled(request: OobCustodyCausalRequest): string {
  const r = settleCausalProofRequest(request)
  if (r.ok) return 'confirmed'
  const u = r.unsat as { reason?: string; code?: string }
  return `${r.rejectCode}:${u.reason ?? u.code}`
}

describe(CASE, () => {
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  ) as Corpus
  test('is a rejecting case that routes every pin, its confirming twin included', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(
      corpus.sealedControlPins.map(p => p.route),
      Object.keys(ROUTES),
    )
  })
  for (const p of corpus.sealedControlPins)
    test(`${p.side.toUpperCase()} ${p.id}`, () => {
      const expected = p.expected.confirmed ? 'confirmed' : p.expected.reason
      assert.equal(settled(ROUTES[p.route]!()), expected)
    })
})

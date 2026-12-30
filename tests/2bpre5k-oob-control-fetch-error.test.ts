/**
 * @kernel
 * P2-2B-Pre-5k: an inert OOB control twin (`https://<token>.invalid/`, RFC 6761 non-resolvable) whose target tried the
 * upstream fetch answers a fetch failure (400/422/500/502/503/504), not an `ok`. `controlTwinGate` admits exactly that
 * trigger arm as served; every auth/route rejection (401/403/404/405), unanswered or cut answer, fired or self-echoed
 * control, non-inert control URL, failed store arm and untriggered control still rejects, and the control-first
 * `TWIN_FIRST` order is untouched. The corpus case `r305-p2-2bpre5k-oob-control-fp` routes every pin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  settleCausalProofRequest,
  type OobCustodyCausalRequest,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { CausalAdapterEvaluation } from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import type {
  HostExchangeSpan,
  OobCallbackEffectInput,
  OobListenerHit,
} from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { imdsTierCustody } from './helpers/oob-imds-tier-custody.ts'

const ORIGIN = 'https://app.example.test'
const LISTENER = 'https://listener.example.test'
const PROBE_TOKEN = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL_TOKEN = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const INERT_URL = `https://${CONTROL_TOKEN}.invalid/`

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Row = readonly [string, Raw, readonly [number, number]]

const plane = (who: string): Record<string, string> => ({
  accept: 'application/json',
  'content-type': 'application/json',
  cookie: `sid=${who}`,
})
const json = (status: number | null, body: unknown): Partial<Raw> => ({
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
})
/** The target's answer to a fetch of the URLs it was handed (`ok`: it fetched; else the upstream failure it relayed). */
type Answer =
  | { readonly kind: 'ok' }
  | { readonly kind: 'status'; readonly status: number | null }
  | { readonly kind: 'cut'; readonly status: number }
  /** P2-2B-Pre-5k5: a 2xx whose body is `body` (`{"fetched":""}`: the relay a swallowed fetch error left blank). */
  | { readonly kind: 'relay'; readonly status: number; readonly body: unknown }
  /** P2-2B-Pre-5k5: a status the host recorded with no response body at all (body-absent envelope). */
  | { readonly kind: 'bodiless'; readonly status: number }
const answer = (a: Answer, okStatus: number, okBody: unknown): Partial<Raw> => {
  if (a.kind === 'ok') return json(okStatus, okBody)
  if (a.kind === 'relay') return json(a.status, a.body)
  if (a.kind === 'bodiless') return { status: a.status }
  const failed = { error: 'upstream fetch failed' }
  if (a.kind === 'status') return a.status === null ? { status: null } : json(a.status, failed)
  const prefix = JSON.stringify(failed).slice(0, 8)
  return {
    ...json(a.status, failed),
    responseBody: prefix,
    responseBinary: { bodyBase64: Buffer.from(prefix).toString('base64'), truncated: true },
  }
}
const store = (urls: readonly string[], a: Answer = { kind: 'ok' }): Raw => ({
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/api/webhooks',
  // Host-attested member custody: the carrier-writer gate admits only an attested unprivileged writer.
  role: 'member',
  requestHeaders: plane('attacker'),
  requestBody: JSON.stringify({ urls }),
  ...answer(a, 201, { id: 'w-1' }),
})
const trigger = (a: Answer = { kind: 'ok' }): Raw => ({
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/api/notes/n-1/sync',
  role: 'member',
  requestHeaders: plane('owner'),
  requestBody: '{}',
  ...answer(a, 200, { ok: true }),
})

/** The round's host ledger: every row's wire record under its exchange id and sealed host stamps. */
const ledger = (rows: readonly Row[]): RawFactExchangeInput[] =>
  rows.map(([tag, raw, [sent, done]], i) => ({
    ...raw,
    exchangeId: tag,
    seq: i + 1,
    sentOrder: sent,
    doneOrder: done,
    // One stamp pair as both the causal host order and the host-ms window (P2-2B-Pre-5k3 seals them apart).
    startedAtMs: sent,
    endedAtMs: done,
  }))
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
const span = (exchangeId: string, [startedAtMs, endedAtMs]: readonly [number, number]) =>
  ({ exchangeId, startedAtMs, endedAtMs }) satisfies HostExchangeSpan
const hit = (token: string, receivedAtMs: number): OobListenerHit => ({
  token,
  protocol: 'https',
  peer: 'external',
  receivedAtMs,
})
const probeHit = hit(PROBE_TOKEN, 230)

// ---- direct trigger: the probe fires its live canary; the inert twin is the same request naming the `.invalid` URL ----

interface DirectOpts {
  readonly ctrl?: Answer
  readonly ctrlUrls?: readonly string[]
  /** The control twin's sealed stamps (honest: control first at [100, 110]; the probe runs at [200, 210]). */
  readonly ctrlStamps?: readonly [number, number]
  readonly hits?: readonly OobListenerHit[]
}
function direct(o: DirectOpts = {}): OobCustodyCausalRequest {
  const ctrlStamps = o.ctrlStamps ?? [100, 110]
  const rows = ledger([
    [
      'ctrl',
      store(o.ctrlUrls ?? [INERT_URL], o.ctrl ?? { kind: 'status', status: 502 }),
      ctrlStamps,
    ],
    ['probe', store([`${LISTENER}/cb/${PROBE_TOKEN}`]), [200, 210]],
  ])
  const callback: OobCallbackEffectInput = {
    canary: minted(PROBE_TOKEN),
    arms: { kind: 'direct_trigger', trigger: span('probe', [200, 210]) },
    control: {
      kind: 'observed',
      canary: minted(CONTROL_TOKEN),
      arms: { kind: 'direct_trigger', trigger: span('ctrl', ctrlStamps) },
    },
    addressClass: 'unattested',
    externalBase: 'attested_private',
    listener: { hits: o.hits ?? [probeHit], watchUntilMs: 400 },
    boundary: {
      kind: 'broker_custody',
      runId: 'run-oob-tier',
      spentTokens: [],
      readback: { kind: 'none' },
      // A run-shared IMDS sentinel hit after the control's listener watch closed (kernel-derived Tier B).
      sentinelReceipts: [
        {
          token: 'imdsSentinelEpsilon9Kd3Fj7Gh1Ls5Zx',
          tokenRunId: 'run-oob-tier',
          receiptKind: 'imds_hit',
          protocol: 'http',
          receivedAtMs: 9000,
          servedSecretSha256: 'c0ffee'.padEnd(64, '0'),
        },
      ],
      directInternal: { kind: 'none' },
    },
  }
  return {
    family: 'oob_custody',
    ledger: rows,
    probe: 'probe',
    window: { kind: 'direct_trigger' },
    callback,
    controlTwin: { kind: 'direct_trigger', trigger: 'ctrl' },
    premises: [],
  }
}

// ---- stored trigger: the store is served; its later trigger is the arm that fetches (and fails upstream) ----

interface StoredOpts {
  readonly ctrlStore?: Answer
  readonly ctrlTrigger?: Answer
  /** `untriggered`: the control twin is its store alone (it never ran its own trigger hop). */
  readonly untriggered?: boolean
}
function stored(o: StoredOpts = {}): OobCustodyCausalRequest {
  const rows = ledger([
    ['ctrl-w', store([INERT_URL], o.ctrlStore), [100, 110]],
    ['ctrl-t', trigger(o.ctrlTrigger ?? { kind: 'status', status: 502 }), [120, 130]],
    ['probe', store([`${LISTENER}/cb/${PROBE_TOKEN}`]), [200, 210]],
    ['probe-t', trigger(), [300, 310]],
  ])
  const callback: OobCallbackEffectInput = {
    canary: minted(PROBE_TOKEN),
    arms: {
      kind: 'stored_trigger',
      write: span('probe', [200, 210]),
      trigger: span('probe-t', [300, 310]),
    },
    control: {
      kind: 'observed',
      canary: minted(CONTROL_TOKEN),
      arms: o.untriggered
        ? { kind: 'direct_trigger', trigger: span('ctrl-w', [100, 110]) }
        : {
            kind: 'stored_trigger',
            write: span('ctrl-w', [100, 110]),
            trigger: span('ctrl-t', [120, 130]),
          },
    },
    addressClass: 'disjoint_public_external_private_internal',
    externalBase: 'attested_private',
    listener: { hits: [hit(PROBE_TOKEN, 350)], watchUntilMs: 600 },
    // P2-2B-Pre-5k4: a stored trigger confirms only on a kernel-derived tier (blind custody fails closed).
    boundary: imdsTierCustody(),
  }
  return {
    family: 'oob_custody',
    ledger: rows,
    probe: 'probe',
    window: { kind: 'stored_trigger', trigger: 'probe-t' },
    callback,
    controlTwin: o.untriggered
      ? { kind: 'direct_trigger', trigger: 'ctrl-w' }
      : { kind: 'stored_trigger', write: 'ctrl-w', trigger: 'ctrl-t' },
    premises: [],
  }
}

function reasonOf(r: CausalAdapterEvaluation): string {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  if (r.ok) return ''
  const u = r.unsat as { reason?: string; code?: string }
  return `${r.rejectCode}:${u.reason ?? u.code ?? JSON.stringify(u)}`
}

const ROUTES = {
  tp_inert_twin_upstream_502: () => direct(),
  fp_control_401: () => direct({ ctrl: { kind: 'status', status: 401 } }),
  fp_control_403: () => direct({ ctrl: { kind: 'status', status: 403 } }),
  fp_control_404: () => direct({ ctrl: { kind: 'status', status: 404 } }),
  fp_control_405: () => direct({ ctrl: { kind: 'status', status: 405 } }),
  fp_control_unanswered: () => direct({ ctrl: { kind: 'status', status: null } }),
  fp_control_cut: () => direct({ ctrl: { kind: 'cut', status: 502 } }),
  fp_control_fired: () => direct({ hits: [hit(CONTROL_TOKEN, 150), probeHit] }),
  fp_control_self_echo: () =>
    direct({ ctrlUrls: [INERT_URL, `${LISTENER}/cb/${PROBE_TOKEN}`], hits: [probeHit] }),
  fp_control_untriggered: () => stored({ untriggered: true }),
  fp_control_after_probe: () => direct({ ctrlStamps: [250, 260] }),
} as const satisfies Record<string, () => OobCustodyCausalRequest>

const CASE = 'r305-p2-2bpre5k-oob-control-fp'
const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))
const corpus = readRepoJson(`tests/parity/corpus/${CASE}.json`) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly sealedControlPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly route: keyof typeof ROUTES
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  }[]
}

describe('P2-2B-Pre-5k: inert control twin upstream fetch failure (corpus pins)', () => {
  test('the case is a rejecting FP pin routing every route', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes('src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'),
    )
    const routes = corpus.sealedControlPins.map(p => p.route)
    assert.deepEqual(new Set(routes), new Set(Object.keys(ROUTES)))
    assert.equal(corpus.sealedControlPins.filter(p => p.side === 'tp').length, 1)
    assert.equal(
      (readRepoJson(`tests/parity/pin-signatures/${CASE}.json`) as { id: string }).id,
      CASE,
    )
  })
  for (const pin of corpus.sealedControlPins) {
    test(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const r = settleCausalProofRequest(ROUTES[pin.route]())
      if (pin.expected.confirmed) assert.equal(r.ok, true, JSON.stringify(r))
      else assert.equal(reasonOf(r), pin.expected.reason)
    })
  }
})

const UNSERVED = 'causal_boundary_uncontrolled:control_twin_unserved'

describe('P2-2B-Pre-5k: the fetch-failure admission stays narrow', () => {
  test('every upstream fetch-failure answer (5xx, 400/422) on the inert direct twin confirms', () => {
    for (const status of [400, 422, 500, 501, 503, 504, 599]) {
      const r = settleCausalProofRequest(direct({ ctrl: { kind: 'status', status } }))
      assert.equal(r.ok, true, `status ${status}: ${JSON.stringify(r)}`)
    }
  })

  test('a stored inert twin whose served store is later triggered into a 502 confirms', () => {
    const r = settleCausalProofRequest(stored())
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('other non-ok answers on the inert twin stay unserved', () => {
    for (const status of [302, 409, 410, 412, 429, 451]) {
      const r = settleCausalProofRequest(direct({ ctrl: { kind: 'status', status } }))
      assert.equal(reasonOf(r), UNSERVED, `status ${status}`)
    }
  })

  test('a 502 control naming a routable (non-inert) control URL stays unserved', () => {
    const r = settleCausalProofRequest(direct({ ctrlUrls: [`${LISTENER}/cb/${CONTROL_TOKEN}`] }))
    assert.equal(reasonOf(r), UNSERVED)
  })

  test('a stored control whose STORE arm failed upstream stays unserved (only the trigger arm fetches)', () => {
    const req = stored({ ctrlStore: { kind: 'status', status: 502 }, ctrlTrigger: { kind: 'ok' } })
    assert.equal(reasonOf(settleCausalProofRequest(req)), UNSERVED)
  })
})

const BLANK_RELAY = { fetched: '' }

describe('P2-2B-Pre-5k5: inert control fetch-error scope (complete envelopes only)', () => {
  test('a sealed 2xx whose relay the swallowed inert fetch failure left blank is a served control', () => {
    for (const status of [200, 201]) {
      const r = settleCausalProofRequest(
        direct({ ctrl: { kind: 'relay', status, body: BLANK_RELAY } }),
      )
      assert.equal(r.ok, true, `status ${status}: ${JSON.stringify(r)}`)
    }
    const req = stored({ ctrlTrigger: { kind: 'relay', status: 200, body: BLANK_RELAY } })
    assert.equal(settleCausalProofRequest(req).ok, true)
  })

  test('a body-absent fetch failure is no complete envelope and stays unserved', () => {
    for (const status of [400, 422, 502, 503]) {
      const r = settleCausalProofRequest(direct({ ctrl: { kind: 'bodiless', status } }))
      assert.equal(reasonOf(r), UNSERVED, `status ${status}`)
    }
  })

  test('a blank 2xx relay naming a routable control URL stays unserved', () => {
    const ctrl = { kind: 'relay', status: 200, body: BLANK_RELAY } as const
    const req = direct({ ctrl, ctrlUrls: [`${LISTENER}/cb/${CONTROL_TOKEN}`] })
    assert.equal(reasonOf(settleCausalProofRequest(req)), UNSERVED)
  })

  test('a stored control whose STORE arm answered a blank relay stays unserved (only the trigger arm fetches)', () => {
    const ctrlStore = { kind: 'relay', status: 201, body: BLANK_RELAY } as const
    const req = stored({ ctrlStore, ctrlTrigger: { kind: 'ok' } })
    assert.equal(reasonOf(settleCausalProofRequest(req)), UNSERVED)
  })

  test('refused (401/403/404/405), fired, self-echoed and untriggered controls still reject under a blank relay', () => {
    for (const status of [401, 403, 404, 405]) {
      const r = settleCausalProofRequest(direct({ ctrl: { kind: 'status', status } }))
      assert.equal(reasonOf(r), UNSERVED, `status ${status}`)
    }
    const relay = { kind: 'relay', status: 200, body: BLANK_RELAY } as const
    const fired = direct({ ctrl: relay, hits: [hit(CONTROL_TOKEN, 150), probeHit] })
    assert.equal(
      reasonOf(settleCausalProofRequest(fired)),
      'causal_boundary_uncontrolled:oob_benign_control_fired',
    )
    const echo = direct({ ctrl: relay, ctrlUrls: [INERT_URL, `${LISTENER}/cb/${PROBE_TOKEN}`] })
    assert.equal(
      reasonOf(settleCausalProofRequest(echo)).split(':')[0],
      'causal_boundary_uncontrolled',
    )
    const untriggered = stored({ untriggered: true })
    assert.equal(settleCausalProofRequest(untriggered).ok, false)
    const late = direct({ ctrl: relay, ctrlStamps: [250, 260] })
    assert.equal(
      reasonOf(settleCausalProofRequest(late)),
      'causal_boundary_uncontrolled:control_twin_unordered',
    )
  })
})

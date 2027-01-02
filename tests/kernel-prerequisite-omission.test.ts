/**
 * R3-05 `prerequisite_omission` `protocol_state` sub-oracle (@kernel): replays the
 * `tests/parity/corpus/r305-prereq-omission-fp.json` `prerequisiteOmissionPins` against the real kernel. The
 * restricted-transition base confirms through `evaluateProtocolStateOracle`; the cross-actor-gate and cost-bypass bases
 * pass every other check yet reject `effect_unattributed` (R3-05 P0: no host premise ties their reproduced leaf to the
 * gated step), and every clean-twin negative control (quick-publish, optional step, admin shortcut, 200 echo,
 * nondeterministic replay, 401/404/429 refusals) rejects with its pinned code. The pure core stays a `k2` module: it
 * imports no `k3` oracle code.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
  type ProtocolStateVerdict,
} from '../src/server/kernel/oracles/protocol-state.ts'

type Fields = Record<string, unknown>
type Input = Extract<ProtocolStateOracleRequest, { oracle: 'prerequisite_omission' }>['input']
interface Control {
  readonly id: string
  readonly side: 'fp'
  readonly base: string
  /** Dot-path shallow merges into the base input (`null` sets the value to `null`). */
  readonly patch: Readonly<Record<string, Fields | null>>
  readonly extraTranscript?: readonly Fields[]
  readonly expected: { readonly confirmed: false; readonly rejectedBy: string }
}
interface PrerequisiteCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly prerequisiteOmissionPins: {
    readonly confirming: Readonly<Record<string, Fields>>
    readonly clean_twin_negative_control: readonly Control[]
  }
}

const corpus = JSON.parse(
  readFileSync(new URL('./parity/corpus/r305-prereq-omission-fp.json', import.meta.url), 'utf8'),
) as PrerequisiteCase
const pins = corpus.prerequisiteOmissionPins

const isArm = (v: unknown): v is Fields & { seq: number } =>
  typeof v === 'object' && v !== null && 'exchangeId' in v && 'seq' in v

/** Every recorded arm reachable from the input (runs, setups and boundary arms). */
function armsOf(v: unknown): Fields[] {
  if (isArm(v)) return [v]
  if (typeof v !== 'object' || v === null) return []
  return Object.values(v).flatMap(armsOf)
}

/** The base input with each dot-path patch merged; the transcript is every present arm plus the extras. */
function inputOf(base: string, control?: Control): Input {
  const out = structuredClone(pins.confirming[base]!) as Fields
  for (const [path, patch] of Object.entries(control?.patch ?? {})) {
    const keys = path.split('.')
    const parent = keys.slice(0, -1).reduce((o, k) => o[k] as Fields, out)
    const last = keys.at(-1)!
    parent[last] = patch === null ? null : { ...(parent[last] as Fields), ...patch }
  }
  const arms = armsOf({ ...out, transcript: [] })
  out.transcript = [...arms, ...(control?.extraTranscript ?? [])].sort(
    (a, b) => (a.seq as number) - (b.seq as number),
  )
  return out as unknown as Input
}

const evaluate = (input: Input): ProtocolStateVerdict =>
  evaluateProtocolStateOracle({ oracle: 'prerequisite_omission', input })

describe('prerequisite_omission protocol_state sub-oracle (@kernel)', () => {
  it('corpus case is a rejecting FP pin with one confirming input per boundary kind', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(Object.keys(pins.confirming).sort(), [
      'cost_bypass',
      'cross_actor_gate',
      'restricted_transition_premise',
    ])
    const ids = pins.clean_twin_negative_control.map(c => c.id)
    assert.equal(new Set(ids).size, ids.length)
  })

  it('restricted_transition_premise: the base input confirms through the protocol_state dispatcher', () => {
    const verdict = evaluate(inputOf('restricted_transition_premise'))
    assert.equal(verdict.confirmed, true, JSON.stringify(verdict))
    assert.equal(verdict.oracleId, 'prerequisite_omission')
    assert.equal(verdict.evidence.boundary, 'restricted_transition_premise')
  })

  // The minted token witnesses the setup: a row its answer lists with an `error` is data, an exact failure is not.
  const setupsAnswer = (extra: Fields) => {
    const input = inputOf('restricted_transition_premise')
    for (const run of [input.control, input.refusal, input.omission]) {
      const x = run.setup.exchange as unknown as Fields
      const was = typeof x.responseBody === 'string' ? JSON.parse(x.responseBody) : x.responseJson
      const body = { ...was, ...extra }
      const answer = { responseJson: body, responseBody: JSON.stringify(body) }
      Object.assign(x, answer)
      for (const t of input.transcript as unknown as Fields[])
        if (t.exchangeId === x.exchangeId) Object.assign(t, answer)
    }
    return evaluate(input)
  }
  it('TP twin: setups whose answers list a failed row still confirm', () => {
    const v = setupsAnswer({ jobs: [{ id: 'j1' }, { id: 'j2', error: 'printer offline' }] })
    assert.equal(v.confirmed, true, v.reason)
  })
  it('clean twin: setups answered by an exact failure attest no fresh state', () => {
    const v = setupsAnswer({ ok: false })
    assert.equal(v.rejectedBy, 'prerequisite_omission_fresh_state_unattested', v.reason)
  })

  // R3-05 P0 kernel-r305-dj-cw-s1b-kernel-fe4a4f8c03ac-p0-b98d8fec7f: these bases clear every other check (so each
  // negative control below still isolates its own guard), but a write-side flag any write sets reproduces the same leaf.
  for (const base of ['cross_actor_gate', 'cost_bypass']) {
    it(`${base}: the base input fails closed as effect_unattributed (no host premise)`, () => {
      const verdict = evaluate(inputOf(base))
      assert.equal(verdict.confirmed, false)
      assert.equal(verdict.rejectedBy, 'prerequisite_omission_effect_unattributed', verdict.reason)
    })
  }

  for (const control of pins.clean_twin_negative_control) {
    it(`rejects clean twin ${control.id} (${control.base})`, () => {
      const verdict = evaluate(inputOf(control.base, control))
      assert.equal(verdict.confirmed, false)
      assert.equal(verdict.rejectedBy, control.expected.rejectedBy, verdict.reason)
    })
  }

  it('fails closed on a malformed request (missing run, unknown witness / boundary kind)', () => {
    const good = inputOf('cross_actor_gate') as unknown as Fields
    const bad = (patch: Fields) => evaluate({ ...good, ...patch } as unknown as Input).rejectedBy
    assert.equal(bad({ refusal: undefined }), 'prerequisite_omission_missing_arm')
    assert.equal(bad({ witness: { kind: 'guess' } }), 'prerequisite_omission_unknown_witness_kind')
    assert.equal(
      bad({ boundary: { kind: 'guess' } }),
      'prerequisite_omission_unknown_boundary_kind',
    )
    assert.equal(bad({ transcript: null }), 'prerequisite_omission_missing_transcript')
  })

  it('the k2 core imports only k0-k2 and rank-1 core / protocol modules (no k3 peer oracle code)', () => {
    const src = readFileSync(
      new URL('../src/server/kernel/support/protocol-state-prerequisite.ts', import.meta.url),
      'utf8',
    )
    const specifiers = [...src.matchAll(/from '([^']+)'/g)].map(m => m[1]!)
    assert.ok(specifiers.length > 0)
    const belowKernel = (s: string) =>
      s.startsWith('../../protocol/') || s.startsWith('../../core/')
    for (const s of specifiers)
      assert.ok(!s.includes('/oracles/') && (!s.startsWith('../../') || belowKernel(s)), s)
  })
})

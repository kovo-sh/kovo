/**
 * Rung-1 (<1s, $0, no network): the settlement boundaries relay the kernel's frozen typed obligation UNSAT diff onto
 * `RoundExecutionResult.obligationUnsat` verbatim (the same object the kernel froze, never re-derived from prose):
 *   - `withObligationUnsat` (`prove-terminal-evidence.ts`): the shared relay keeps every rejection field and adds the
 *     diff plus its own arm citations; a verdict without a diff keeps the rejection object unchanged;
 *   - `relayFileBoundary` / the `header_contract` builder (`oracles/file-boundary/relay.obligation.ts`,
 *     `projector/builders/header-contract.ts`): a reject resting on an
 *     unmet `Before` leg carries the diff with its typed `not_before` cause and cited arms;
 *     confirmations and rejects no obligation decided carry no `obligationUnsat` key, with unchanged codes.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import { evaluateFileBoundaryOracle } from '../src/server/kernel/index.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import { mintCanaryOrigin } from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { relayFileBoundary } from '../src/server/verify/coding-prove/oracles/file-boundary/relay.obligation.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  rejectedSettlement,
  withObligationUnsat,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

interface Pin {
  readonly id: string
  readonly expected: {
    readonly confirmed: boolean
    readonly reasonCode: string
    readonly obligation: { readonly code: string; readonly exchangeIds: readonly string[] } | null
  }
  readonly input: unknown
}
const PINS = (
  JSON.parse(
    readFileSync(join(ROOT, 'tests/parity/corpus/r305-c85-w1-k3a-unsat-fp.json'), 'utf8'),
  ) as { readonly kernelPins: readonly Pin[] }
).kernelPins

/** JSON `witness` handles -> host-sealed exchanges; `attested` records -> host-attested sentinels / snapshots. */
function hostObjects(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(hostObjects)
  if (!v || typeof v !== 'object') return v
  const { witness, attested, ...rest } = v as Record<string, unknown>
  if (typeof witness === 'string') {
    const hostWitness = createHostVerifiedExchangeWitness(witness)
    return sealWitnessedWireExchange({ ...rest, hostWitness } as never)
  }
  if (attested === true) {
    return 'entries' in rest
      ? attestFileBoundaryDirSnapshot(rest as never)
      : attestFileBoundarySentinel(rest as never)
  }
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, hostObjects(x)]))
}

describe('withObligationUnsat relays the kernel diff verbatim', () => {
  const diffPin = PINS.find(p => p.expected.obligation !== null)!
  const v = evaluateFileBoundaryOracle(
    hostObjects(structuredClone(diffPin.input)) as FileBoundaryInput,
  )

  it('adds the identical diff and its citations, keeping every rejection field', () => {
    assert.ok(v.obligation, 'kernel diff present')
    const base = rejectedSettlement(
      '/files/{id}',
      'file_boundary_rejected',
      'hint',
      'file_boundary',
    )
    const r = withObligationUnsat(base, v.obligation)
    assert.equal(r.obligationUnsat, v.obligation)
    assert.equal(r.citations, v.obligation.citations)
    for (const k of ['confirmed', 'pathTemplate', 'failedStage', 'reasonCode', 'hint'] as const)
      assert.equal(r[k], base[k], k)
  })

  it('a verdict without a diff keeps the rejection object as is', () => {
    const base = rejectedSettlement(undefined, 'header_contract_rejected', 'hint')
    assert.equal(withObligationUnsat(base, undefined), base)
  })
})

describe('relayFileBoundary relays the Before ObligationUnsat onto the round result', () => {
  const VARIANT = { path: '/files/download', seq: 3 } as RecordedProveExchange
  for (const p of PINS) {
    it(`${p.id}: ${p.expected.obligation ? 'carries' : 'carries no'} obligationUnsat`, () => {
      const v = evaluateFileBoundaryOracle(
        hostObjects(structuredClone(p.input)) as FileBoundaryInput,
      )
      const r = relayFileBoundary(v, VARIANT, ['x'], null)
      assert.equal(r.confirmed, p.expected.confirmed)
      if (!p.expected.confirmed) assert.equal(r.reasonCode, p.expected.reasonCode)
      if (p.expected.obligation === null) {
        assert.equal(Object.hasOwn(r, 'obligationUnsat'), false)
        return
      }
      assert.ok(v.obligation, 'kernel diff present')
      assert.equal(r.obligationUnsat, v.obligation)
      assert.equal(r.obligationUnsat.code, p.expected.obligation.code)
      assert.deepEqual(r.obligationUnsat.citations.exchangeIds, p.expected.obligation.exchangeIds)
      assert.equal(r.obligationUnsat.cause.kind, 'not_before')
      for (const id of p.expected.obligation.exchangeIds)
        assert.ok(r.citations?.exchangeIds.includes(id))
    })
  }
})

interface RedirectArm {
  readonly id: string
  readonly role: 'variant' | 'control'
  readonly seq: number
  readonly target: (canary: string) => string
}

async function settleRedirect(arms: readonly RedirectArm[], counters: string[] = []) {
  const origin = 'https://qa-host.invalid'
  const headers = { 'content-type': 'text/plain', origin: 'null', 'sec-fetch-site': 'cross-site' }
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    round: 1,
    exchanges: [] as unknown[],
    canaries: [],
    mints: new Map(),
    deferred: [] as (() => void)[],
    seq: 0,
  } as unknown as RoundState
  const canary = mintCanaryOrigin(state, 'redirectCanary')
  ;(state as unknown as { exchanges: unknown[] }).exchanges = arms.map(a => {
    const body = `next=${encodeURIComponent(a.target(canary))}`
    return {
      exchangeId: a.id,
      seq: a.seq,
      origin,
      method: 'POST',
      path: '/go',
      pathAndQuery: '/go',
      query: {},
      rawRequestUrl: `${origin}/go`,
      rawRequestHeaders: headers,
      rawRequestBody: body,
      requestHeaders: headers,
      requestBody: body,
      requestJson: null,
      status: 302,
      responseHeaders: { location: a.target(canary) },
      responseBody: '',
      responseJson: null,
      actorPersona: 'anonymous',
      actorTenant: '',
      actorRole: '',
      credentialFingerprint: '',
      roleTag: a.role,
      usedHandles: [] as string[],
    }
  })
  const core = testProveHostCore({
    runId: 'run-settlement-unsat-relay',
    targetOrigin: origin,
    onCounter: name => void counters.push(name),
  })
  return settlePrepared(core, state, {
    oracle: 'header_contract',
    mode: 'open_redirect',
    script: '',
  })
}

describe('header_contract relays the round Before ObligationUnsat onto the round result', () => {
  const variant: RedirectArm = {
    id: 'redir-variant',
    role: 'variant',
    seq: 1,
    target: c => `${c}/x`,
  }
  const control = (seq: number): RedirectArm => ({
    id: 'redir-control',
    role: 'control',
    seq,
    target: () => '/home',
  })

  it('a control completing before the variant carries the typed diff its citations come from', async () => {
    const r = await settleRedirect([control(0), variant])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'redirect_control_before_variant')
    assert.ok(r.obligationUnsat, 'diff relayed')
    assert.equal(r.citations, r.obligationUnsat.citations)
    assert.deepEqual(r.obligationUnsat.citations.exchangeIds, ['redir-variant', 'redir-control'])
    assert.equal(r.obligationUnsat.cause.kind, 'not_before')
  })

  it('a confirming round and a reject no order leg decided carry no obligationUnsat', async () => {
    const ok = await settleRedirect([variant, control(2)])
    assert.equal(ok.confirmed, true, ok.hint ?? ok.reasonCode)
    assert.equal(Object.hasOwn(ok, 'obligationUnsat'), false)
    const unordered = await settleRedirect([variant, { ...control(2), target: c => `${c}/x` }])
    assert.equal(unordered.confirmed, false)
    assert.notEqual(unordered.reasonCode, 'redirect_control_before_variant')
    assert.equal(Object.hasOwn(unordered, 'obligationUnsat'), false)
  })
  it('a redirect the wire already decides asks for no live browser', async () => {
    const counters: string[] = []
    assert.equal((await settleRedirect([variant, control(2)], counters)).confirmed, true)
    assert.deepEqual(
      counters.filter(c => c.startsWith('coding_prove.live_nav_witness.')),
      [],
    )
  })
})

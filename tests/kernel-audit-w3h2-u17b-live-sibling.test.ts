/**
 * @kernel
 * Kernel audit W3-H2, U-17a review: the sibling control of a write on a live target that can never fork. Whole rounds are
 * sealed and settled, so a pin shows the verdict and not the isolation core alone. Each `FP` differs from the first
 * `TP twin:` in its sibling pair only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { PermanentlyUnforkableWitness } from '../src/server/core/ports/target-forkability.ts'
import { settleAuthzEffect } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import { evaluateUniverseIsolation } from '../src/server/kernel/authz/universe-isolation.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'

interface Hop {
  readonly id: string
  readonly who: string | null
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly json: unknown
}
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: string
  readonly hops: readonly Hop[]
}
const file = './parity/corpus/r305-ka-w3h2-u17b-finish-live-sibling-fp.json'
const { authzEffectPins: pins } = JSON.parse(
  readFileSync(new URL(file, import.meta.url), 'utf8'),
) as { readonly authzEffectPins: readonly Pin[] }
const WRITTEN = 'kovo_tc_91be47d0c2a85f36724180ab40c97f53' as HostCanary
const COPIED = 'kovo_tc_c60d8f21b7e94a5538ac72f10e6db49a' as HostCanary

const headersOf = (h: Hop): Record<string, string> => ({
  accept: 'application/json',
  ...(h.who === null ? {} : { cookie: `sid=${h.who}` }),
  ...(h.body === null ? {} : { 'content-type': 'application/json; charset=utf-8' }),
})

function judge(hops: readonly Hop[]): { isolation: string; confirmed: boolean } {
  const sealed = sealLedger(
    hops.map((h, i) => ({
      ...{ exchangeId: h.id, seq: i + 1, sentOrder: i * 10 + 1, doneOrder: i * 10 + 5 },
      ...{ origin: 'https://app-a.example.test', method: h.method, pathAndQuery: h.target },
      ...{ actorPersona: h.who, tenant: h.who && `tenant-${h.who}`, role: h.who && 'member' },
      requestHeaders: headersOf(h),
      ...(h.body === null ? {} : { requestBody: h.body }),
      status: h.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: h.json === null ? '' : JSON.stringify(h.json),
    })),
  )
  assert.ok(sealed, 'the ledger seals')
  const { view } = sealed.p
  const r = (id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const ledger = hops.map(h => ({
    ref: r(h.id),
    principal: h.who,
    request: {
      ...{ method: h.method, target: h.target, body: h.body },
      headers: foldRequestHeaders(headersOf(h)),
      attestedAuthHeaders: ['cookie'],
    },
  }))
  const probeRef = r('probe')
  const born = (hops.find(h => h.id === 'plant')!.json as { readonly id: string }).id
  const effect = {
    kind: 'wire_readback_delta',
    ...{ beforeRef: r('before'), probeRef, afterRef: r('after') },
    churn: { kind: 'exact' },
  } as const
  const round = {
    ...{ view, ledger, ownerPlantRef: r('plant'), ownerLocatorRef: r('before'), probeRef },
    universe: {
      kind: 'canonical_live',
      unforkable: { kind: 'permanently_unforkable' } as PermanentlyUnforkableWitness,
      ownerReadsSiblingO0Ref: r('reads0'),
      preBirthSiblingDeniedRef: r('denied0'),
      exclusiveWindowQuiesce: {
        mutations: {
          kind: 'broker_origin_quiesced',
          ...{ epochStart: 0, epochEnd: 7 },
          ...{ ownMutatingExchanges: 7, foreignMutationsInWindow: 0 },
          uncertainEpoch: false,
        },
        dispatches: ledger.map(x => x.ref),
      },
    },
    template: {
      kind: 'g_template_address_only',
      proberOwnControlRef: r('control'),
      bornInRoundAddressAtoms: [born],
    },
    scope: {
      kind: 'same_operation_refusal',
      probeRef,
      framingDelta: 'path_normalization',
      ...{ deniedBeforeRef: r('d1'), deniedAfterRef: r('d2') },
      ...{ selfServedRef: r('self'), anonVariantRef: r('anon') },
    },
  } as const
  const isolation = evaluateUniverseIsolation({ ...round, effect })
  const out = settleAuthzEffect({
    round,
    claim: {
      ...{ kind: 'wire_readback_delta', effect, writeCanary: WRITTEN },
      anon: { canary: COPIED, replayRef: r('anon'), readbackRef: r('last') },
    },
    identity: { kind: 'attested', persona: 'alice', identities: new Set(['usr_alice']) },
  })
  return {
    isolation: isolation.kind === 'refused' ? isolation.code : isolation.kind,
    confirmed: out.kind === 'judged' && out.verdict.confirmed,
  }
}

for (const { id, side, expected, hops } of pins)
  test(`${side === 'tp' ? 'TP twin' : 'FP'}: ${id}`, () =>
    assert.deepEqual(judge(hops), { isolation: expected, confirmed: side === 'tp' }))

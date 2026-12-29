/**
 * @kernel
 * AuthZ scope proof, content-type framing: the anti-forgery field `_csrf` reads the same in a JSON and a form body, so it
 * must not hide a bypass. Any other underscore name stays open: a form decoder may act on it.
 * Every round is the confirming noisy round of the corpus pin below with its second body field renamed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { it, test } from 'node:test'
import { verifyScopeProof } from '../src/server/kernel/authz/scope-proof-core.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../src/shared/brands.ts'

interface Hop {
  readonly id: string
  readonly who: string | null
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly json: unknown
  readonly headers?: Readonly<Record<string, string>>
}
const PIN = 'r305-aks-w1b-scope-proof-form-key-reading-d2fa3995e2-fp'
const corpusCase = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${PIN}.json`, import.meta.url), 'utf8'),
) as { scopeProofPins: readonly { id: string; hops: readonly Hop[] }[] }
const NOISY = corpusCase.scopeProofPins.find(
  p => p.id === 'tp-noisy-form-edit-with-plain-field-names',
)!.hops
const WRITTEN = 'kovo_tc_91be47d0c2a85f3672de18ab40c97f53' as HostCanary
const ANON = 'kovo_tc_c60d8f21b7e94a5538ac72f10e6db49a' as HostCanary

/** The noisy round with `note_kind=memo` sent as `name=value` in every write of either framing. */
function renamed(name: string, value: string): readonly Hop[] {
  let count = 0
  const hops = NOISY.map(h => {
    if (!h.body?.includes('note_kind')) return h
    count += 1
    if (!h.body.startsWith('{')) {
      const fields = new URLSearchParams(h.body)
      fields.delete('note_kind')
      fields.append(name, value)
      return { ...h, body: fields.toString() }
    }
    const { note_kind: _dropped, ...rest } = JSON.parse(h.body) as Record<string, string>
    return {
      ...h,
      body: JSON.stringify(Object.fromEntries([...Object.entries(rest), [name, value]])),
    }
  })
  assert.equal(count, 6, 'control, self, both refusals, the probe and its anonymous copy')
  return hops
}

/** Seals `hops` as one closed fork round and returns the verdict kind, the open reason or the reject code. */
function judge(hops: readonly Hop[]): string {
  const raw = hops.map((h, i): RawFactExchangeInput => ({
    exchangeId: h.id,
    seq: i + 1,
    sentOrder: i * 10 + 1,
    doneOrder: i * 10 + 5,
    origin: 'https://app-a.example.test',
    method: h.method,
    pathAndQuery: h.target,
    ...(h.who === null ? {} : { actorPersona: h.who, tenant: `tenant-${h.who}`, role: 'member' }),
    requestHeaders: {
      accept: 'application/json',
      ...(h.who === null ? {} : { cookie: `sid=${h.who}` }),
      ...(h.body === null ? {} : { 'content-type': 'application/json' }),
      ...h.headers,
    },
    ...(h.body === null ? {} : { requestBody: h.body }),
    status: h.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(h.json),
  }))
  const sealed = sealLedger(raw)
  assert.ok(sealed, 'the ledger seals')
  const { view } = sealed.p
  const r = (id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const born = Object.values(hops.find(h => h.id === 'plant')!.json as Record<string, unknown>)
  const verdict = verifyScopeProof({
    round: {
      view,
      universe: {
        kind: 'hermetic_s0_fork',
        forkId: 'fk_9a2c' as ForkId,
        s0Epoch: 'ep_01' as S0EpochId,
        heapEpoch: 0,
        sessionCustody: 's0_immutable_vault',
        ledgerDispatches: raw.map(x => r(x.exchangeId)),
      },
      template: {
        kind: 'g_template_address_only',
        proberOwnControlRef: r('control'),
        bornInRoundAddressAtoms: born.map(String),
      },
      ledger: hops.map((h, i) => ({
        ref: r(h.id),
        principal: h.who,
        request: {
          method: h.method,
          target: h.target,
          headers: foldRequestHeaders(raw[i]!.requestHeaders as Record<string, string>),
          attestedAuthHeaders: ['cookie'],
          body: h.body,
        },
      })),
      ownerPlantRef: r('plant'),
      ownerLocatorRef: r('locator'),
      probeRef: r('probe'),
      scope: {
        kind: 'same_operation_refusal',
        probeRef: r('probe'),
        framingDelta: 'content_type_or_next_action_framing',
        deniedBeforeRef: r('d1'),
        deniedAfterRef: r('d2'),
        selfServedRef: r('self'),
        anonVariantRef: r('anon'),
      },
    },
    claim: {
      kind: 'wire_readback_delta',
      effect: {
        kind: 'wire_readback_delta',
        beforeRef: r('before'),
        probeRef: r('probe'),
        afterRef: r('after'),
        churn: { kind: 'exact' },
      },
      writeCanary: WRITTEN,
      anon: { canary: ANON, replayRef: r('anon'), readbackRef: r('last') },
    },
    identity: { kind: 'attested', persona: 'alice', identities: new Set(['usr_alice']) },
  })
  switch (verdict.kind) {
    case 'confirmed':
      return 'confirmed'
    case 'effect_policy_open':
      return verdict.reason
    case 'refused':
      return verdict.code
  }
}

for (const [name, value] of [
  ['note_kind', 'memo'],
  ['_csrf', 'q7Zt1mVx90'],
] as const)
  test(`TP twin: a form that also carries ${name} writes what the JSON body may not`, () => {
    assert.equal(judge(renamed(name, value)), 'confirmed')
  })

for (const [name, value] of [
  // The body names another verb, whatever its case and even when blank.
  ['_method', 'POST'],
  ['_METHOD', 'POST'],
  ['_method', ''],
  // The body names its own charset or media type, as a refused `content-type` parameter would.
  ['_charset_', 'utf-7'],
  ['_content_type', 'application/vnd.suggestion'],
  // A form binder may read `_x` as the marker that resets the field `x`.
  ['_direct', 'on'],
  ['_rev', '3'],
  ['_noteKind', 'memo'],
  ['_CSRF', 'q7Zt1mVx90'],
  // A path, or a name with no ordinary reading.
  ['_note[kind]', 'memo'],
  ['_note.kind', 'memo'],
  ['__proto__', 'memo'],
  ['_', 'memo'],
  ['_1', 'memo'],
] as const)
  it(`FP: a form decoder may act on ${name}=${value}, so the policy stays open`, () => {
    assert.equal(judge(renamed(name, value)), 'semantic_delta_requires_policy')
  })

it('FP: the same underscore field under another value is another request', () => {
  const hops = renamed('_csrf', 'q7Zt1mVx90').map(h =>
    h.headers?.['content-type'] === 'application/x-www-form-urlencoded'
      ? { ...h, body: h.body!.replace('q7Zt1mVx90', 'other') }
      : h,
  )
  assert.equal(judge(hops), 'semantic_delta_requires_policy')
})

/**
 * pmr-7f00fb72e9df: `SelectorProvenance` carries only the owner provenances production builds (`owner_wire_mint`,
 * `owner_record_readback`). The hollow `creation_bracket` arm (list-before / list-after, never built by any caller and
 * a second path beside `bindCreationBracket`) is deleted: a list bracket whose after-read shows the key and the canary in
 * DIFFERENT records never anchors the selector, whether smuggled in as the retired variant or cited as an owner readback.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedExchangeRef, AttestedObjectId } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import {
  wireSelectorCustody,
  type SelectorProvenance,
} from '../src/server/kernel/support/object-binding-selector-custody.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-binding-types.ts'

const ORIGIN = 'http://127.0.0.1:4612'
const CANARY = 'kovo_tc_3e8b1d7a9c4f26e0b5a1d9c3f7e2b840'
const JSON_CT = 'application/json'
const KEY = 'mem_4f8a2c91d7e3' as AttestedObjectId

interface Arm {
  readonly who: string
  readonly tenant: string
  readonly method: string
  readonly target: string
  readonly status: number
  readonly text: string
  readonly body: string | null
}

function seal(arms: readonly Arm[]) {
  const headersOf = (a: Arm): Record<string, string> => ({
    authorization: `Bearer ${a.who}-credential`,
    ...(a.body === null ? {} : { 'content-type': JSON_CT }),
  })
  const view = sealLiveEvidenceView(
    arms.map((a, i) => ({
      exchangeId: `p${i}`,
      epoch: { id: 'epoch-pmr-7f00fb72e9df' },
      seq: i + 1,
      sent: 100 * i + 1,
      done: 100 * i + 9,
      target: a.target,
      status: a.status,
      responseBody: {
        kind: 'raw_wire' as const,
        text: a.text,
        wireBytes: Buffer.byteLength(a.text),
        declaredBytes: null,
        captureTruncated: false,
      },
      request: {
        origin: ORIGIN,
        method: a.method,
        headers: headersOf(a),
        attestedAuthHeaders: ['authorization'],
        body: a.body,
      },
      wire: {
        requestHeaders: Object.entries(headersOf(a)),
        responseHeaders: [['content-type', JSON_CT] as const],
      },
    })),
  )
  const ledger: BindingExchange[] = arms.map((a, i) => {
    const ref = view.ref(`p${i}`)
    assert.ok(!('kind' in ref), `p${i} sealed`)
    return {
      ref: ref as AttestedExchangeRef,
      principal: a.who,
      credentialFingerprint: a.who,
      tenant: hostTenantHandle(a.tenant),
      roleTier: { kind: 'host_attested', tier: 'member' } as const,
      origin: ORIGIN,
      generation: 'current' as const,
      responseHeaderValues: [JSON_CT],
      request: {
        method: a.method,
        target: a.target,
        headers: foldRequestHeaders(headersOf(a)),
        attestedAuthHeaders: ['authorization'],
        body: a.body,
      },
    }
  })
  return { view, ledger }
}

const ownerList = (text: string): Arm => ({
  who: 'owner',
  tenant: 'tenant-a',
  method: 'GET',
  target: '/api/memos',
  status: 200,
  text,
  body: null,
})

// The owner's create echoes no id; the key first appears in the owner's after-list, beside (not inside) the canary record.
const ARMS: readonly Arm[] = [
  ownerList('{"results":[]}'),
  {
    who: 'owner',
    tenant: 'tenant-a',
    method: 'POST',
    target: '/api/memos',
    status: 201,
    text: '{"ok":true}',
    body: `{"title":"${CANARY}"}`,
  },
  ownerList(
    `{"results":[{"memoId":"${KEY}","title":"welcome"},{"memoId":"mem_9b0c","title":"${CANARY}"}]}`,
  ),
  {
    who: 'member',
    tenant: 'tenant-b',
    method: 'GET',
    target: `/api/memos/${KEY}`,
    status: 200,
    text: `{"memoId":"${KEY}","title":"welcome"}`,
    body: null,
  },
]

function custodyOf(provenance: (ledger: readonly BindingExchange[]) => SelectorProvenance) {
  const { view, ledger } = seal(ARMS)
  return wireSelectorCustody({
    view,
    ledger,
    probe: ledger.at(-1)!,
    owner: 'owner',
    node: KEY,
    provenance: provenance(ledger),
    canary: CANARY,
    effect: { kind: 'read' },
  })
}

test('the retired creation_bracket provenance never anchors a selector (pmr-7f00fb72e9df)', () => {
  const smuggled = custodyOf(
    ledger =>
      ({
        kind: 'creation_bracket',
        listBefore: ledger[0]!.ref,
        listAfter: ledger[2]!.ref,
      }) as unknown as SelectorProvenance,
  )
  assert.notEqual(smuggled.kind, 'bound', 'a list bracket is no owner provenance of the key')
})

test('the same list bracket stays unbound through the production provenances', () => {
  const readback = custodyOf(ledger => ({
    kind: 'owner_record_readback',
    readback: ledger[2]!.ref,
  }))
  assert.ok(readback.kind === 'rejected', 'the after-list holds no ONE record of key and canary')
  assert.equal(readback.code, 'victim_object_binding_missing')
  const mint = custodyOf(ledger => ({ kind: 'owner_wire_mint', mint: ledger[1]!.ref }))
  assert.ok(mint.kind === 'rejected', 'the create never minted the key on the wire')
})

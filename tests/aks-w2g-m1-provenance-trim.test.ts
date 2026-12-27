/**
 * @kernel
 * AKS W2g (M1): the grant-provenance verdicts that outlive the tenancy (M4) and role-lattice (M5) kernels. Each rejecting
 * clean twin sits beside a `TP twin:` over the same boundary, and every evaluator is imported from its own file.
 *
 *  - `support/tenancy-grant-provenance.ts`: a share made before the plant that names the actor stays a grant.
 *  - `causal/grant-window.ts`: a pre-run link that the provenance leaf admits is refused by the window alone, so the window is
 *    no orphan of M4 / M5.
 *  - `authz/universe-isolation.ts`: a request with no body is readable; one whose body custody was lost is not.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { evaluateUniverseIsolation } from '../src/server/kernel/authz/universe-isolation.ts'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  foldRequestHeaders,
  type AddressRequest,
} from '../src/server/kernel/support/object-address-planes.ts'
import type { ForkId, S0EpochId } from '../src/shared/brands.ts'

type SealerRequest = Parameters<typeof settleCausalProofRequest>[0]
interface SealerPin {
  readonly id: string
  readonly request: SealerRequest
}

function settle(file: string, id: string) {
  const url = new URL(`./parity/corpus/${file}.json`, import.meta.url)
  const pins = (JSON.parse(readFileSync(url, 'utf8')) as { causalSealerPins: SealerPin[] })
    .causalSealerPins
  const pin = pins.find(p => p.id === id)
  assert.ok(pin, `${file} pins ${id}`)
  return settleCausalProofRequest(pin.request)
}
const refusal = (file: string, id: string): string => {
  const settled = settle(file, id)
  if (settled.ok) assert.fail(`${id} confirmed`)
  assert.ok('reason' in settled.unsat, id)
  return settled.unsat.reason
}

describe('AKS W2g: a share made before the plant', () => {
  const FILE = 'r305-lkd-w0d-v8-adapters-0b13e36d35f3-fp'
  it('FP: the owner share names the server-issued id of the actor', () => {
    assert.equal(
      refusal(FILE, 'scope-replay-prior-share-names-actor-fp'),
      'causal_intervening_grant:prober_identity_in_window_write',
    )
  })
  it('TP twin: the same noisy round without the share confirms', () => {
    assert.equal(settle(FILE, 'scope-replay-no-share-noisy-tp').ok, true)
  })
})

describe('AKS W2g: a pre-run link only the grant window sees', () => {
  const FILE = 'r305-k6-small-domain-prior-round-body-link-b2fe00ec0e9d-fp'
  for (const plane of ['body', 'query', 'header']) {
    it(`FP: a pre-existing object linked through the request ${plane}`, () => {
      assert.equal(
        refusal(FILE, `b2fe-pre-existing-object-minted-id-in-${plane}-fp`),
        'grant_window_unattested_link',
      )
    })
  }
  it('TP twin: an earlier round probing the object it minted confirms', () => {
    assert.equal(settle(FILE, 'b2fe-prior-round-probe-addresses-minted-object-tp').ok, true)
  })
})

describe('AKS W2g: universe isolation reads a missing body as no body', () => {
  const CANARY = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6' as HostCanary
  const [OWN, FRESH] = ['nt_a1ice0wn', 'nt_b0bfresh']
  const HOPS = [
    { id: 'control', who: 'alice', method: 'GET', target: `/api/notes/${OWN}`, json: {} },
    { id: 'plant', who: 'bob', method: 'POST', target: '/api/notes', json: { id: FRESH } },
    { id: 'locator', who: 'bob', method: 'GET', target: `/api/notes/${FRESH}`, json: {} },
    { id: 'probe', who: 'alice', method: 'GET', target: `/api/notes/${FRESH}`, json: {} },
  ] as const

  /** The closed round judged with `body` as the custody of the reads named in `on`. */
  function judge(body: AddressRequest['body'], on: readonly string[]): string {
    const headers = (who: string) => ({
      accept: 'application/json',
      authorization: `Bearer tok-${who}`,
    })
    const view = sealLiveEvidenceView(
      HOPS.map((h, i) => {
        const text = JSON.stringify(h.json)
        return {
          exchangeId: h.id,
          epoch: { id: 'round' },
          seq: i + 1,
          sent: i * 10 + 1,
          done: i * 10 + 5,
          target: h.target,
          status: 200,
          responseBody: {
            kind: 'raw_wire' as const,
            text,
            wireBytes: Buffer.byteLength(text),
            declaredBytes: null,
            captureTruncated: false,
          },
          request: {
            origin: 'https://app-a.example.test',
            method: h.method,
            headers: headers(h.who),
            attestedAuthHeaders: ['authorization'],
            body: null,
          },
        }
      }),
    )
    const r = (id: string) => {
      const ref = view.ref(id)
      if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
      return ref
    }
    const [ownerPlantRef, ownerLocatorRef, probeRef] = [r('plant'), r('locator'), r('probe')]
    const result = evaluateUniverseIsolation({
      view,
      universe: {
        kind: 'hermetic_s0_fork',
        forkId: 'fk_9a2c' as ForkId,
        s0Epoch: 'ep_01' as S0EpochId,
        heapEpoch: 0,
        sessionCustody: 's0_immutable_vault',
        ledgerDispatches: HOPS.map(h => r(h.id)),
      },
      template: {
        kind: 'g_template_address_only',
        proberOwnControlRef: r('control'),
        bornInRoundAddressAtoms: [FRESH],
      },
      ledger: HOPS.map(h => ({
        ref: r(h.id),
        principal: h.who,
        request: {
          method: h.method,
          target: h.target,
          headers: foldRequestHeaders(headers(h.who)),
          attestedAuthHeaders: ['authorization'],
          body: on.includes(h.id) ? body : null,
        },
      })),
      ownerPlantRef,
      ownerLocatorRef,
      probeRef,
      effect: {
        kind: 'canary_disclosure',
        victimMint: { canary: CANARY, plantedAtRef: ownerPlantRef },
        ownerPlantRef,
        ownerLocatorRef,
        probeRef,
      },
      scope: { kind: 'policy_open' },
    })
    return result.kind === 'refused' ? result.code : result.kind
  }

  for (const on of [['probe'], ['control'], ['control', 'probe']]) {
    it(`FP: unreadable body custody on ${on.join(' and ')} refuses`, () => {
      assert.equal(judge({ kind: 'pre_parsed_lossy' }, on), 'probe_not_g_template_address_swap')
    })
  }
  it('TP twin: the same round with no body on either read is isolated', () => {
    assert.equal(judge(null, ['control', 'probe']), 'isolated')
  })
})

// @kernel
/**
 * R3-05 P0 kernel-r305-p48-k-foreign-fo-5c45a14a5d9b-p0-e9d2c041a6: a grant that only changed state on a foreign lab
 * fork was dropped from the causal provenance scan as well as the state-grant scan. A value it showed principal_a still
 * travels: a principal_b create on another fork that addresses the record to it authorizes the read. Real
 * `evaluateTenancyCanary`, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import { priorRunGrantVeto } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import type { HostUniverseStamp } from '../src/server/kernel/support/tenancy-foreign-fork.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import {
  pinnedCase,
  pinnedLiveSignature,
  pinnedVerdict,
  pinSignature,
  variantOf,
} from './helpers/pinned-case-variant.ts'
import { mapTenancyExchanges } from './helpers/tenancy-exchange-map.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const PIN = 'r305-foreign-fork-prober-address-76ec363e13b5-fp'
/** The same case with the address shown only in the share write's `Location` header. */
const HEADER_PIN = 'r305-foreign-fork-review-address-off-json-leaf-fp'
const ADDRESS = 'shr_Zq7Lm2Xw9T'
const SHARE = 'prober_share'

/** `c` with the prober's share write on fork A and every other hop on fork B. */
const forked = (c: PinnedCorpusCase): TenancyCanaryInput =>
  mapTenancyExchanges(corpusTenancyInput(c), (x): TenancyCanaryExchange & HostUniverseStamp => ({
    ...x,
    stateUniverse: { kind: 'fork', forkId: x.exchangeId === SHARE ? 'fork-a' : 'fork-b' },
  }))
/** The pin whose principal_b create addresses the record to nobody. */
const unaddressed = (): PinnedCorpusCase =>
  variantOf(pinnedCase(PIN), [], e => {
    if (e.id !== 'setup') return e
    const { recipient: _r, ...requestJson } = e.requestJson as Record<string, unknown>
    return { ...e, requestJson }
  })

describe('a foreign-fork prober grant stays in the causal scan', () => {
  it('the pin rejects with its signed signature', () => {
    const v = pinnedVerdict(pinnedCase(PIN))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
      assert.equal(pinnedLiveSignature(pinnedCase(PIN)), pinSignature(PIN).signature)
  })
  it('FP: an address shown on fork A that the fork B anchor names vetoes', () => {
    const v = judgeRecordedGrants(forked(pinnedCase(PIN)))
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /run-wide grant prober_share/)
  })
  it('TP: the same fork A write whose address reaches no fork B hop still confirms', () => {
    const v = judgeRecordedGrants(forked(unaddressed()))
    assert.equal(v.confirmed, true, v.reason)
  })
})

describe('a foreign-fork grant whose value an owner write carries is not state-only', () => {
  type Patch = Partial<PinnedCorpusCase['exchanges'][number]>
  /** The forked header pin with the share write and the addressed recipient replaced. */
  const verdictOf = (share: Patch, recipient: unknown = ADDRESS) =>
    judgeRecordedGrants(
      forked(
        variantOf(pinnedCase(HEADER_PIN), [], e => {
          if (e.id === SHARE) return { ...e, ...share }
          if (e.id !== 'setup') return e
          return { ...e, requestJson: { ...(e.requestJson as object), recipient } }
        }),
      ),
    )
  const json = { 'content-type': 'application/json' }
  const text = { 'content-type': 'text/plain' }
  const BOX = 'alice@tenant-a.example'
  it('the header pin rejects with its signed signature, unstamped and across forks', () => {
    const v = pinnedVerdict(pinnedCase(HEADER_PIN))
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
      assert.equal(pinnedLiveSignature(pinnedCase(HEADER_PIN)), pinSignature(HEADER_PIN).signature)
    assert.match(verdictOf({}).reason, /run-wide grant prober_share/)
  })
  const vetoed: readonly (readonly [string, Patch, unknown])[] = [
    ['text body', { responseHeaders: text, body: `address ${ADDRESS}` }, ADDRESS],
    ['URL leaf', { responseHeaders: json, body: `{"url":"https://a.test/s/${ADDRESS}"}` }, ADDRESS],
    ['JSON key', { responseHeaders: json, body: `{"${ADDRESS}":{}}` }, ADDRESS],
    ['short code', { responseHeaders: json, body: '{"address":"kx7q2"}' }, 'kx7q2'],
    ['numeric id', { responseHeaders: json, body: '{"address":4711}' }, 4711],
    ['prober-sent mailbox', { responseHeaders: json, requestJson: { email: BOX } }, BOX],
    [
      'owner-issued mailbox seat',
      { persona: 'owner_b', responseHeaders: json, requestJson: { email: BOX } },
      BOX,
    ],
  ]
  for (const [name, share, recipient] of vetoed)
    it(`FP: ${name}`, () => {
      const v = verdictOf(share, recipient)
      assert.equal(v.confirmed, false)
      assert.match(v.reason, /run-wide grant prober_share/)
    })
  it('TP: an unrelated value, a colliding short decimal or an owner container id still confirms', () => {
    const own = { persona: 'owner_b', responseHeaders: json, requestJson: { email: BOX } }
    const cases: readonly (readonly [Patch, unknown])[] = [
      [{}, 'shr_Other5Kd8Qp'],
      [{ responseHeaders: json, body: '{"id":12}' }, 12],
      [{ ...own, body: '{"workspace":"ws_9Kq2Lm4x"}' }, 'ws_9Kq2Lm4x'],
    ]
    for (const [share, recipient] of cases) {
      const v = verdictOf(share, recipient)
      assert.equal(v.confirmed, true, v.reason)
    }
  })
})

describe('a same-tenant prober (RBAC), where no causal scan runs', () => {
  /** The veto over a settled RBAC verdict: the header pin's round with principal_a moved into principal_b's tenant. */
  const veto = (recipient: string) => {
    const c = variantOf(pinnedCase(HEADER_PIN), [], e =>
      e.id === 'setup'
        ? { ...e, requestJson: { ...(e.requestJson as object), assignee: recipient, recipient } }
        : e,
    )
    const input = mapTenancyExchanges(forked(c), x =>
      x.actorTenant === 'tenant-a' ? { ...x, actorTenant: 'tenant-b' } : x,
    )
    const v = { confirmed: true, evidence: {}, oracleId: 'intra_tenant_rbac_bfla', reason: '' }
    return priorRunGrantVeto(input, v, 'tenant-b')
  }
  it('FP: an owner write naming the address the fork A grant showed vetoes', () => {
    const v = veto(ADDRESS)
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /run-wide grant prober_share/)
  })
  it('TP: an owner write naming another address leaves the verdict', () => {
    assert.equal(veto('shr_Other5Kd8Qp').confirmed, true)
  })
})

describe('a hashed fork A upload that names the user id it is shown', () => {
  /** P0 kernel-r305-p48-k-prior-gran-d3b72a754885-p0-d7ece1dfb0. */
  const NAMED_PIN = 'r305-p48pgs-hashed-upload-names-assignee-ee11dec329ae-fp'
  const USER = 'usr_Qm4Tz8Lw'
  /** The pin with the upload on fork A, the round on fork B and the new record assigned to `assignee`. */
  const verdictOf = (assignee: string, drop: readonly string[] = []) => {
    const c = variantOf(pinnedCase(NAMED_PIN), drop, e =>
      e.id === 'setup' || e.id === 'prb' ? { ...e, body: e.body!.replace(USER, assignee) } : e,
    )
    return judgeRecordedGrants(
      mapTenancyExchanges(
        corpusTenancyInput(c),
        (x): TenancyCanaryExchange & HostUniverseStamp => ({
          ...x,
          stateUniverse: { kind: 'fork', forkId: x.exchangeId === 'upload' ? 'fork-a' : 'fork-b' },
        }),
      ),
    )
  }
  it('the pin rejects with its signed signature', () => {
    const v = pinnedVerdict(pinnedCase(NAMED_PIN))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
      assert.equal(pinnedLiveSignature(pinnedCase(NAMED_PIN)), pinSignature(NAMED_PIN).signature)
  })
  it('FP: a create response that assigns the record to that user id vetoes', () => {
    const v = verdictOf(USER)
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /run-wide grant upload/)
  })
  it('TP: a record assigned to another user still confirms', () => {
    const v = verdictOf('usr_Other5Kd8Qp')
    assert.equal(v.confirmed, true, v.reason)
  })
})

describe('a hashed fork A upload whose value only an owner RESPONSE names', () => {
  const PIN_ID = 'r305-p48pgs-review-assignee-only-in-owner-response-fp'
  const USER = 'usr_Qm4Tz8Lw'
  const STAMP = '2026-12-25T10:00:00.000Z'
  type Patch = Partial<PinnedCorpusCase['exchanges'][number]>
  /** The pin across forks: the upload patched, the record assigned to `assignee`, `extra` leaves on the create response. */
  const verdictOf = (upload: Patch, assignee = USER, extra: object = {}) => {
    const c = variantOf(pinnedCase(PIN_ID), [], e => {
      if (e.id === 'upload') return { ...e, ...upload }
      if (e.id !== 'setup' && e.id !== 'prb') return e
      return { ...e, body: JSON.stringify({ ...JSON.parse(e.body!), assignee, ...extra }) }
    })
    return judgeRecordedGrants(
      mapTenancyExchanges(
        corpusTenancyInput(c),
        (x): TenancyCanaryExchange & HostUniverseStamp => ({
          ...x,
          stateUniverse: { kind: 'fork', forkId: x.exchangeId === 'upload' ? 'fork-a' : 'fork-b' },
        }),
      ),
    )
  }
  const json = { 'content-type': 'application/json' }
  it('the pin rejects with its signed signature', () => {
    const v = pinnedVerdict(pinnedCase(PIN_ID))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
      assert.equal(pinnedLiveSignature(pinnedCase(PIN_ID)), pinSignature(PIN_ID).signature)
  })
  const shown: readonly (readonly [string, Patch])[] = [
    ['a response header', {}],
    ['a URL leaf', { responseHeaders: json, body: `{"url":"https://a.test/u/${USER}"}` }],
    ['a text body', { responseHeaders: { 'content-type': 'text/plain' }, body: `for ${USER}` }],
    ['its own target only', { responseHeaders: json, pathAndQuery: `/api/users/${USER}/avatar` }],
  ]
  for (const [name, upload] of shown)
    it(`FP: the assigned user id is in ${name}`, () => {
      const v = verdictOf(upload)
      assert.equal(v.confirmed, false)
      assert.match(v.reason, /run-wide grant upload/)
    })
  it('TP: another assignee, or a shared timestamp and release version, still confirms', () => {
    const other = 'usr_Other5Kd8Qp'
    const shared = { createdAt: STAMP, version: '2.38.0' }
    const stamped = { body: JSON.stringify({ ok: true, ...shared }) }
    for (const v of [verdictOf({}, other), verdictOf(stamped, other, shared)])
      assert.equal(v.confirmed, true, v.reason)
  })
})

describe('clean-twin Family BC', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_bc_foreign_fork_prober_address',
  )
  const subject = (): FuzzSubject => {
    const { runGrantCustody: _custody, ...input } = corpusTenancyInput(
      variantOf(unaddressed(), [SHARE]),
    )
    return { kind: 'oracle_input', oracle: 'tenancy_canary', input: structuredClone(input) }
  }
  const verdict = (s: FuzzSubject) => {
    assert.ok(s.kind === 'oracle_input')
    return judgeRecordedGrants(s.input as TenancyCanaryInput)
  }
  it('the seed confirms and every variant rejects', () => {
    assert.equal(verdict(subject()).confirmed, true)
    assert.deepEqual(
      points.map(p => p.variant),
      [
        'grant_write',
        'hashed_upload',
        'hashed_upload_named',
        'keyed_upload',
        'keyed_upload_letters',
        'directory_row',
        'directory_keyed',
        'directory_name_keyed',
        'directory_numeric',
        'relayed_read',
      ],
    )
    for (const p of points) {
      const r = p.mutate(subject())
      assert.ok(r.applied, `${p.variant}: ${r.applied ? '' : r.reason}`)
      const v = verdict(r.mutated)
      assert.equal(v.confirmed, false, `${p.variant} must reject`)
      assert.match(v.reason, /run-wide grant kovo-clean-twin-bc-fork-write/, p.variant ?? '')
    }
  })
  it('skips a subject that is no read-mode tenancy input', () => {
    for (const oracle of ['intra_tenant_rbac', 'tenancy_canary'] as const)
      assert.equal(points[0]!.mutate({ kind: 'oracle_input', oracle, input: {} }).applied, false)
  })
})

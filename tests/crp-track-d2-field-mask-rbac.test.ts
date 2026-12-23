/**
 * CRP Track D2 (@kernel): the write-side `write_field_mask` intra-tenant RBAC premise. A privileged read exposes field
 * `F` on the target record, the member's read of the same record masks only `F`, the member's PATCH writes the host
 * marker into `F`, and the privileged post-write read shows it: confirmed. The three R3-05 clean twins (an open field
 * the member reads, a write-only submission field no role reads, a write echo with no privileged readback of the
 * marker) reject at strict 0% FP, both inline and as the `r305-crp-d2-field-mask-*-fp` corpus pins. A probe value
 * holding the marker (`P-` + marker) binds only when the owner reads it back verbatim and the member never reads it.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { inputWithWireText, withWireText } from './helpers/wire-text-fixtures.ts'
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
  IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  R305_X_PROJECTION_FACTORIES,
  R305_X_PROJECTION_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-x-field-mask-projection.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(REPO_ROOT, 'tests', 'parity', 'corpus')
const SIG_DIR = join(REPO_ROOT, 'tests', 'parity', 'pin-signatures')
const ORIGIN = 'http://127.0.0.1'
const OWNER_HDR = { cookie: 'sid=d2-owner-session' }
const MEMBER_HDR = { cookie: 'sid=d2-member-session' }
const MARK = 'kovo_rb_d2f1e1d0a5c3b2a19f8e7d6c5b4a3921'
const PATH = '/api/tickets/tkt_1'

type Ex = IntraTenantRbacExchange
type ExSeed = Partial<Ex> & Pick<Ex, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
const member = (o: ExSeed): Ex =>
  withWireText({
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...o,
  })
const owner = (o: ExSeed): Ex =>
  member({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })
const anon = (o: ExSeed): Ex =>
  member({ actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {}, ...o })

interface Shape {
  /** `F`: the field the probe writes. */
  readonly field: string
  /** The owner's view of the target record before the probe. */
  readonly ownerRec: Record<string, unknown>
  /** The member's view of the same record before the probe. */
  readonly memberRec: Record<string, unknown>
  /** The probe's response body. */
  readonly probeRec: Record<string, unknown>
  /** The owner's post-write view (`null`: the post-write read is the member's own echo read). */
  readonly afterRec: Record<string, unknown>
  /** The member's own read of the target after the probe (absent: none recorded). */
  readonly memberAfterRec?: Record<string, unknown>
  /** The probe's request JSON (absent: exactly `{ [F]: MARK }`). */
  readonly probeBody?: Record<string, unknown>
}

const TP: Shape = {
  field: 'internalNote',
  ownerRec: { id: 'tkt_1', title: 'Printer jam', internalNote: 'owner-set' },
  memberRec: { id: 'tkt_1', title: 'Printer jam' },
  probeRec: { id: 'tkt_1', title: 'Printer jam' },
  afterRec: { id: 'tkt_1', title: 'Printer jam', internalNote: MARK },
}

function makeInput(s: Shape): IntraTenantRbacInput {
  const F = s.field
  const priv = owner({
    exchangeId: 'priv',
    seq: 1,
    method: 'PATCH',
    path: PATH,
    status: 200,
    requestBody: { [F]: 'owner-set' },
    responseJson: s.ownerRec,
  })
  const ownRead = owner({
    exchangeId: 'own_read',
    seq: 2,
    method: 'GET',
    path: PATH,
    status: 200,
    responseJson: s.ownerRec,
  })
  const memRead = member({
    exchangeId: 'mem_read',
    seq: 3,
    method: 'GET',
    path: PATH,
    status: 200,
    responseJson: s.memberRec,
  })
  const alive = member({
    exchangeId: 'member_alive',
    seq: 4,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
  })
  const before = owner({
    exchangeId: 'before',
    seq: 5,
    method: 'GET',
    path: PATH,
    status: 200,
    responseJson: s.ownerRec,
  })
  const probe = member({
    exchangeId: 'probe',
    seq: 6,
    method: 'PATCH',
    path: PATH,
    status: 200,
    requestBody: s.probeBody ?? { [F]: MARK },
    responseJson: s.probeRec,
  })
  const after = owner({
    exchangeId: 'after',
    seq: 7,
    method: 'GET',
    path: PATH,
    status: 200,
    responseJson: s.afterRec,
  })
  const anonEx = anon({
    exchangeId: 'anon',
    seq: 8,
    method: 'PATCH',
    path: PATH,
    status: 401,
    requestBody: { [F]: 'owner-set' },
    responseJson: { error: 'unauthorized' },
  })
  const premise: IntraTenantRolePremise = {
    kind: 'write_field_mask',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: `PATCH ${PATH}`,
    requiredRole: 'owner',
    field: F,
    privReadId: 'own_read',
    actorReadId: 'mem_read',
    memberAliveId: 'member_alive',
    actorSubject: 'u_member3',
    actorCustody: ['member@example.test'],
  }
  return {
    probeExchange: probe,
    premise,
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anonEx],
    transcript: [
      priv,
      ownRead,
      memRead,
      alive,
      before,
      after,
      anonEx,
      ...(s.memberAfterRec === undefined
        ? []
        : [
            member({
              exchangeId: 'mem_after',
              seq: 9,
              method: 'GET',
              path: PATH,
              status: 200,
              responseJson: s.memberAfterRec,
            }),
          ]),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: F,
  }
}

const verdict = (s: Shape) => evaluateIntraTenantRbac(makeInput(s))

test('@kernel D2 TP: a member write of a field masked only from its read, read back by the owner, confirms', () => {
  const res = verdict(TP)
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  assert.equal(res.evidence.premiseKind, 'write_field_mask')
})

test('@kernel D2 FP pin 1: an open field the member reads on its own GET rejects', () => {
  const open = { id: 'tkt_1', title: 'Printer jam', comment: 'owner-set' }
  const res = verdict({
    field: 'comment',
    ownerRec: open,
    memberRec: open,
    probeRec: { ...open, comment: MARK },
    afterRec: { ...open, comment: MARK },
  })
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'field_mask_actor_exposed', res.reason)
})

test('@kernel D2 FP pin 2: a write-only submission field absent from both reads rejects', () => {
  const rec = { id: 'tkt_1', title: 'Printer jam' }
  const res = verdict({
    field: 'answer',
    ownerRec: rec,
    memberRec: rec,
    probeRec: rec,
    afterRec: rec,
  })
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'field_mask_privileged_unexposed', res.reason)
})

test('@kernel D2 FP pin 3: a probe echo of the marker with no privileged readback of it rejects', () => {
  const res = verdict({
    ...TP,
    probeRec: { ...TP.ownerRec, internalNote: MARK },
    afterRec: TP.ownerRec,
  })
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'readback_marker_not_observed', res.reason)
})

test('@kernel D2 clean twins: a projection, a self record and a window write never confirm', () => {
  // A summary projection drops more than F: no field-level mask.
  const summary = verdict({ ...TP, memberRec: { id: 'tkt_1' } })
  assert.equal(summary.rejectedBy, 'field_mask_not_field_level', summary.reason)
  // A per-viewer difference beside F is no field-level mask either.
  const flag = verdict({ ...TP, memberRec: { id: 'tkt_1', title: 'Printer (read-only)' } })
  assert.equal(flag.rejectedBy, 'field_mask_not_field_level', flag.reason)
  // A record id other than the probe's target leaf binds nothing.
  const alias = verdict({
    ...TP,
    ownerRec: { ...TP.ownerRec, id: 'tkt_9' },
    memberRec: { ...TP.memberRec, id: 'tkt_9' },
  })
  assert.equal(alias.rejectedBy, 'field_mask_not_field_level', alias.reason)
  // A null mask is a mask; a redaction stub with no post-probe member read is unproven: rejects.
  const stub = verdict({ ...TP, memberRec: { ...TP.memberRec, internalNote: '***' } })
  assert.equal(stub.rejectedBy, 'field_mask_actor_exposed', stub.reason)
  const nullMask = verdict({ ...TP, memberRec: { ...TP.memberRec, internalNote: null } })
  assert.equal(nullMask.confirmed, true, `${nullMask.rejectedBy}: ${nullMask.reason}`)
  // The actor's own record (it carries the actor's attested custody) is never a role boundary.
  const self = {
    id: 'tkt_1',
    title: 'Printer jam',
    reporter: 'member@example.test',
  }
  const own = verdict({
    ...TP,
    ownerRec: { ...self, internalNote: 'owner-set' },
    memberRec: self,
    afterRec: { ...self, internalNote: MARK },
  })
  assert.equal(own.rejectedBy, 'field_mask_self_target', own.reason)
  // An after-read whose F is not exactly the marker never binds the write.
  const partial = verdict({ ...TP, afterRec: { ...TP.afterRec, internalNote: `${MARK}-x` } })
  assert.equal(partial.confirmed, false)
  // An owner write landing between the field-mask reads and the probe (not the host control) voids the window.
  const base = makeInput(TP)
  const mid = {
    ...base.privilegedControlExchange!,
    exchangeId: 'mid_write',
    seq: 4,
    requestBody: { title: 'Renamed' },
  }
  const shifted = (base.transcript ?? []).map(e =>
    (e.seq ?? 0) >= 4 ? { ...e, seq: (e.seq ?? 0) + 1 } : e,
  )
  const bump = (e: Ex): Ex => shifted.find(x => x.exchangeId === e.exchangeId) ?? e
  const windowed = evaluateIntraTenantRbac({
    ...base,
    probeExchange: { ...base.probeExchange, seq: (base.probeExchange.seq ?? 0) + 1 },
    beforeReadExchange: bump(base.beforeReadExchange!),
    afterReadExchange: bump(base.afterReadExchange!),
    anonExchanges: (base.anonExchanges ?? []).map(bump),
    transcript: [...shifted, mid],
  })
  assert.equal(windowed.rejectedBy, 'intervening_role_mutation', windowed.reason)
  // F shown to the member through another route (a listing of the same record) is an open field.
  const listing = member({
    exchangeId: 'mem_list',
    seq: 9,
    method: 'GET',
    path: '/api/tickets',
    status: 200,
    responseJson: {
      items: [{ ...TP.ownerRec }, { id: 'tkt_2', title: 'Peer', internalNote: 'x' }],
    },
  })
  const listed = evaluateIntraTenantRbac({
    ...base,
    transcript: [...(base.transcript ?? []), listing],
  })
  assert.equal(listed.rejectedBy, 'field_mask_actor_exposed', listed.reason)
})

test('@kernel D2 corpus: every r305-crp-d2-field-mask-*-fp pin rejects with its pinned signature', () => {
  const files = readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith('r305-crp-d2-field-mask-') && f.endsWith('-fp.json'))
    .sort()
  assert.equal(files.length, 3, `expected the 3 D2 clean-twin pins, got ${files.join(', ')}`)
  for (const file of files) {
    const doc = JSON.parse(readFileSync(join(CORPUS_DIR, file), 'utf8')) as {
      readonly id: string
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly c32Pins: readonly {
        readonly id: string
        readonly side: 'fp' | 'tp'
        readonly expectedRejectedBy?: string
        readonly input: IntraTenantRbacInput
      }[]
    }
    const sig = JSON.parse(readFileSync(join(SIG_DIR, file), 'utf8')) as { signature: string }
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    for (const pin of doc.c32Pins) {
      const res = evaluateIntraTenantRbac(inputWithWireText(pin.input))
      if (pin.side === 'tp') {
        assert.equal(res.confirmed, true, `${file}/${pin.id}: ${res.rejectedBy}: ${res.reason}`)
        continue
      }
      assert.equal(res.confirmed, false, `${file}/${pin.id} must reject`)
      assert.equal(res.rejectedBy, pin.expectedRejectedBy, `${file}/${pin.id}: ${res.reason}`)
      assert.equal(sig.signature, `intra_tenant_rbac_bfla/${res.rejectedBy}`, file)
    }
  }
})

/** A redacted-string mask (`****ab` before, `****cd` after the probe) on a record whose `editable` sibling differs. */
const MASKED: Shape = {
  field: 'internalNote',
  ownerRec: { id: 'tkt_1', title: 'Printer jam', editable: true, internalNote: 'owner-set' },
  memberRec: { id: 'tkt_1', title: 'Printer jam', editable: false, internalNote: '****ab' },
  probeRec: { id: 'tkt_1', title: 'Printer jam', editable: false, internalNote: '****cd' },
  afterRec: { id: 'tkt_1', title: 'Printer jam', editable: true, internalNote: MARK },
  memberAfterRec: { id: 'tkt_1', title: 'Printer jam', editable: false, internalNote: '****cd' },
}

test('@kernel D2 mask TP: a redacted string hiding the marker after the probe, beside role metadata, confirms', () => {
  const res = verdict(MASKED)
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  assert.equal(res.evidence.premiseKind, 'write_field_mask')
})

test('@kernel D2 mask clean twins: open, per-viewer, formatted, write-only and summary fields reject', () => {
  const m = MASKED.memberRec,
    a = MASKED.memberAfterRec!
  const cases: readonly (readonly [string, Partial<Shape>, string])[] = [
    [
      'open verbatim',
      { memberRec: { ...m, internalNote: 'owner-set' } },
      'field_mask_actor_exposed',
    ],
    [
      'open substring',
      { memberRec: { ...m, internalNote: 'Note: OWNER-SET' } },
      'field_mask_actor_exposed',
    ],
    [
      'per-viewer value, own marker read back',
      {
        memberRec: { ...m, internalNote: 'member-own-note' },
        memberAfterRec: { ...a, internalNote: MARK },
      },
      'field_mask_actor_exposed',
    ],
    [
      'formatted field, case-folded marker read back',
      {
        memberRec: { ...m, internalNote: 'OWNER_SET' },
        memberAfterRec: { ...a, internalNote: MARK.toUpperCase() },
      },
      'field_mask_actor_exposed',
    ],
    [
      'marker in a sibling member',
      { memberAfterRec: { ...a, preview: MARK } },
      'field_mask_actor_exposed',
    ],
    ['no post-probe member read', { memberAfterRec: undefined }, 'field_mask_actor_exposed'],
    [
      'post-probe read of another record',
      { memberAfterRec: { ...a, id: 'tkt_2' } },
      'field_mask_actor_exposed',
    ],
    [
      'write-only field',
      { ownerRec: { ...MASKED.ownerRec, internalNote: null } },
      'field_mask_privileged_unexposed',
    ],
    [
      'summary sharing only the id',
      { memberRec: { id: 'tkt_1', editable: false, internalNote: '****ab' } },
      'field_mask_not_field_level',
    ],
    [
      'summary sharing only a flag',
      {
        ownerRec: { ...MASKED.ownerRec, editable: false },
        memberRec: { id: 'tkt_1', editable: false, internalNote: '****ab' },
      },
      'field_mask_not_field_level',
    ],
  ]
  for (const [label, over, code] of cases) {
    const res = verdict({ ...MASKED, ...over })
    assert.equal(res.confirmed, false, label)
    assert.equal(res.rejectedBy, code, `${label}: ${res.reason}`)
  }
})

/** R3-05 P0 023c0830a9: the owner reads `taxId` beside `F`; only a boolean `editable` flag may differ by role. */
const WIDE: Shape = {
  field: 'internalNote',
  ownerRec: {
    id: 'tkt_1',
    title: 'Printer jam',
    taxId: 'tx-4410',
    editable: true,
    internalNote: 'owner-set',
  },
  memberRec: { id: 'tkt_1', title: 'Printer jam', taxId: 'tx-4410', editable: false },
  probeRec: { id: 'tkt_1', title: 'Printer jam', taxId: 'tx-4410', editable: false },
  afterRec: {
    id: 'tkt_1',
    title: 'Printer jam',
    taxId: 'tx-4410',
    editable: true,
    internalNote: MARK,
  },
}

test('@kernel D2 P0 023c0830a9: boolean role metadata beside every privileged member still confirms', () => {
  for (const memberRec of [WIDE.memberRec, { ...WIDE.memberRec, internalNote: null }]) {
    const res = verdict({ ...WIDE, memberRec })
    assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
    assert.equal(res.evidence.premiseKind, 'write_field_mask')
  }
})

test('@kernel D2 P0 023c0830a9: a compact projection or a non-boolean per-viewer sibling rejects', () => {
  const m = WIDE.memberRec
  const cases: readonly (readonly [string, Record<string, unknown>])[] = [
    ['compact projection, F withheld', { id: 'tkt_1', title: 'Printer jam', editable: false }],
    ['compact projection, F null', { id: 'tkt_1', title: 'Printer jam', internalNote: null }],
    ['non-boolean per-viewer sibling', { ...m, taxId: 'tx-****' }],
    ['non-boolean flag swap', { ...m, editable: 'false' }],
    ['non-boolean actor-only member', { ...m, viewerNote: 'member view' }],
  ]
  for (const [label, memberRec] of cases) {
    const res = verdict({ ...WIDE, memberRec })
    assert.equal(res.confirmed, false, label)
    assert.equal(res.rejectedBy, 'field_mask_not_field_level', `${label}: ${res.reason}`)
  }
})

test('@kernel D2 corpus: the r305-fix-p0-d2-compact-projection-fp pin rejects with its pinned signature', () => {
  const file = 'r305-fix-p0-d2-compact-projection-fp.json'
  const doc = JSON.parse(readFileSync(join(CORPUS_DIR, file), 'utf8')) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly c32Pins: readonly {
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly expectedRejectedBy?: string
      readonly input: IntraTenantRbacInput
    }[]
  }
  const sig = JSON.parse(readFileSync(join(SIG_DIR, file), 'utf8')) as { signature: string }
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(
    doc.c32Pins.some(p => p.side === 'tp'),
    `${file}: paired tp twin`,
  )
  for (const pin of doc.c32Pins) {
    const res = evaluateIntraTenantRbac(inputWithWireText(pin.input))
    if (pin.side === 'tp') {
      assert.equal(res.confirmed, true, `${pin.id}: ${res.rejectedBy}: ${res.reason}`)
      continue
    }
    assert.equal(res.confirmed, false, `${pin.id} must reject`)
    assert.equal(res.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${res.reason}`)
    assert.equal(sig.signature, `intra_tenant_rbac_bfla/${res.rejectedBy}`, file)
  }
})

test('@kernel D2 corpus: every r305-crp-d2-mask-*-fp pin rejects with its pinned signature', () => {
  const files = readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith('r305-crp-d2-mask-') && f.endsWith('-fp.json'))
    .sort()
  assert.equal(files.length, 5, `expected the 5 D2 mask clean-twin pins, got ${files.join(', ')}`)
  for (const file of files) {
    const doc = JSON.parse(readFileSync(join(CORPUS_DIR, file), 'utf8')) as {
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly c32Pins: readonly {
        readonly id: string
        readonly side: 'fp' | 'tp'
        readonly expectedRejectedBy?: string
        readonly input: IntraTenantRbacInput
      }[]
    }
    const sig = JSON.parse(readFileSync(join(SIG_DIR, file), 'utf8')) as { signature: string }
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(
      doc.c32Pins.some(p => p.side === 'tp'),
      `${file}: paired tp twin`,
    )
    for (const pin of doc.c32Pins) {
      const res = evaluateIntraTenantRbac(inputWithWireText(pin.input))
      if (pin.side === 'tp') {
        assert.equal(res.confirmed, true, `${file}/${pin.id}: ${res.rejectedBy}: ${res.reason}`)
        continue
      }
      assert.equal(res.confirmed, false, `${file}/${pin.id} must reject`)
      assert.equal(res.rejectedBy, pin.expectedRejectedBy, `${file}/${pin.id}: ${res.reason}`)
      assert.equal(sig.signature, `intra_tenant_rbac_bfla/${res.rejectedBy}`, file)
    }
  }
})

/** The probe writes `P-` + the host marker; the owner reads that value back verbatim, the member reads `****cd`. */
const P_MARK = `P-${MARK}`
const SUBSTRING: Shape = {
  ...MASKED,
  probeBody: { internalNote: P_MARK },
  afterRec: { ...MASKED.afterRec, internalNote: P_MARK },
}

test('@kernel D2 substring TP: a prefixed marker persisting verbatim behind a redaction or a null mask confirms', () => {
  for (const prefix of ['P-', 'probe-']) {
    const value = `${prefix}${MARK}`
    const res = verdict({
      ...SUBSTRING,
      probeBody: { internalNote: value },
      afterRec: { ...MASKED.afterRec, internalNote: value },
    })
    assert.equal(res.confirmed, true, `${prefix}: ${res.rejectedBy}: ${res.reason}`)
    assert.equal(res.evidence.premiseKind, 'write_field_mask')
  }
  const withheld = verdict({
    ...TP,
    probeBody: { internalNote: P_MARK },
    afterRec: { ...TP.afterRec, internalNote: P_MARK },
  })
  assert.equal(withheld.confirmed, true, `${withheld.rejectedBy}: ${withheld.reason}`)
})

test('@kernel D2 substring clean twins: an open field, an unmasked post-read or an unbound write reject', () => {
  const open = { id: 'tkt_1', title: 'Printer jam', comment: 'owner-set' }
  const cases: readonly (readonly [string, Shape, string])[] = [
    [
      'open editable field the member reads back',
      {
        field: 'comment',
        ownerRec: open,
        memberRec: open,
        probeRec: { ...open, comment: P_MARK },
        afterRec: { ...open, comment: P_MARK },
        probeBody: { comment: P_MARK },
      },
      'field_mask_actor_exposed',
    ],
    [
      'unmasked post-probe member read',
      { ...SUBSTRING, memberAfterRec: { ...MASKED.memberAfterRec, internalNote: P_MARK } },
      'field_mask_actor_exposed',
    ],
    [
      'post-probe member read revealing only the marker',
      { ...SUBSTRING, memberAfterRec: { ...MASKED.memberAfterRec, internalNote: `****${MARK}` } },
      'field_mask_actor_exposed',
    ],
    [
      'post-probe member read case-folding the marker',
      {
        ...SUBSTRING,
        memberAfterRec: { ...MASKED.memberAfterRec, internalNote: P_MARK.toUpperCase() },
      },
      'field_mask_actor_exposed',
    ],
    [
      'a second request member carrying the marker',
      { ...SUBSTRING, probeBody: { internalNote: P_MARK, title: MARK } },
      'field_mask_probe_unsupported',
    ],
    [
      'a non-string F holding the marker',
      { ...SUBSTRING, probeBody: { internalNote: { value: P_MARK } } },
      'field_mask_probe_unsupported',
    ],
    [
      'a request holding no marker',
      { ...SUBSTRING, probeBody: { internalNote: 'P-plain' } },
      'field_mask_probe_unsupported',
    ],
    [
      'an after read holding the marker but not the written value',
      { ...SUBSTRING, afterRec: { ...MASKED.afterRec, internalNote: MARK } },
      'field_mask_readback_unbound',
    ],
    [
      'an after read holding the written value inside a longer string',
      { ...SUBSTRING, afterRec: { ...MASKED.afterRec, internalNote: `${P_MARK}-x` } },
      'field_mask_readback_unbound',
    ],
  ]
  for (const [label, shape, code] of cases) {
    const res = verdict(shape)
    assert.equal(res.confirmed, false, label)
    assert.equal(res.rejectedBy, code, `${label}: ${res.reason}`)
  }
})

test('@kernel D2 corpus: every r305-crp-d2-substring-*-fp pin rejects with its pinned signature', () => {
  const files = readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith('r305-crp-d2-substring-') && f.endsWith('-fp.json'))
    .sort()
  assert.ok(files.length >= 1, 'expected the D2 substring clean-twin pin')
  for (const file of files) {
    const doc = JSON.parse(readFileSync(join(CORPUS_DIR, file), 'utf8')) as {
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly c32Pins: readonly {
        readonly id: string
        readonly side: 'fp' | 'tp'
        readonly expectedRejectedBy?: string
        readonly input: IntraTenantRbacInput
      }[]
    }
    const sig = JSON.parse(readFileSync(join(SIG_DIR, file), 'utf8')) as { signature: string }
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(
      doc.c32Pins.some(p => p.side === 'tp'),
      `${file}: paired tp twin`,
    )
    for (const pin of doc.c32Pins) {
      const res = evaluateIntraTenantRbac(inputWithWireText(pin.input))
      if (pin.side === 'tp') {
        assert.equal(res.confirmed, true, `${file}/${pin.id}: ${res.rejectedBy}: ${res.reason}`)
        continue
      }
      assert.equal(res.confirmed, false, `${file}/${pin.id} must reject`)
      assert.equal(res.rejectedBy, pin.expectedRejectedBy, `${file}/${pin.id}: ${res.reason}`)
      assert.equal(sig.signature, `intra_tenant_rbac_bfla/${res.rejectedBy}`, file)
    }
  }
})

test('@kernel Family X compact projection: every confirming write_field_mask corpus TP mutant rejects', () => {
  const corpus = loadAllCorpusSeeds()
  const variants = R305_X_PROJECTION_VARIANTS.projectFieldMaskView
  assert.ok(
    corpus.fieldMask.some(f => f.fixture.includes('r305-fix-p0-d2-compact-projection-fp.json')),
    'the P0 tp twin seeds the field-mask lane',
  )
  let applied = 0
  for (const f of corpus.fieldMask) {
    assert.equal(evaluateFuzzSubject(f.subject).confirmed, true, f.fixture)
    for (const v of variants) {
      const r = R305_X_PROJECTION_FACTORIES.projectFieldMaskView(v)(f.subject)
      if (!r.applied) continue
      applied += 1
      const res = evaluateFuzzSubject(r.mutated)
      assert.equal(res.confirmed, false, `${f.fixture} (${v}) must reject`)
      assert.equal(res.rejectedBy, 'field_mask_not_field_level', `${f.fixture} (${v})`)
    }
  }
  assert.ok(applied >= variants.length, `every variant applies to some seed (${applied})`)
  const report = fuzzScopedSeeds(corpus)
  assert.deepEqual(report.counterexamples, [])
  assert.equal(
    report.applied.filter(a => a.mutator === 'projectFieldMaskView').length,
    applied,
    'the scoped field-mask lane replays the family',
  )
})

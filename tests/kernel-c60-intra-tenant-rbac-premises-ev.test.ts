/**
 * @kernel dynamic RBAC premises read host order through the sealed EvidenceView (C60-1FILE-INTRA-TENANT-RBAC-PREMISES):
 * the post-denial `memberAlive` read must be host-ordered strictly after the denial (QA P1 n8). A read sent before the
 * denial landed (a straddle) or a one-sided stamp never proves the session survived the denial; wholly unstamped
 * legacy transcripts keep the completion-seq fallback, so their TPs stay green.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'

/** Fixtures carry the raw wire text the live host records (a sealed EvidenceView reads pre-parsed-only bodies as lossy). */
const evaluate = (input: IntraTenantRbacInput) => evaluateIntraTenantRbac(inputWithWireText(input))

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-rbac-premises-resolve-alive-straddle-fp'
const SESSION_UNPROVEN = 'denial_witness_session_unproven'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
interface CorpusCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c32Pins: readonly Pin[]
}

const doc = JSON.parse(
  readFileSync(join(REPO_ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as CorpusCase
const pin = (side: 'fp' | 'tp'): Pin => {
  const p = doc.c32Pins.find(x => x.side === side)
  assert.ok(p, `${CASE_ID}: missing ${side} pin`)
  return p
}

/** Rewrites every exchange of an input (probe, controls, readbacks, anon, transcript). */
function mapExchanges(
  input: IntraTenantRbacInput,
  f: (ex: IntraTenantRbacExchange) => IntraTenantRbacExchange,
): IntraTenantRbacInput {
  const opt = (ex: IntraTenantRbacExchange | undefined) => (ex ? f(ex) : undefined)
  return {
    ...input,
    probeExchange: f(input.probeExchange),
    privilegedControlExchange: opt(input.privilegedControlExchange),
    beforeReadExchange: opt(input.beforeReadExchange),
    afterReadExchange: opt(input.afterReadExchange),
    anonExchanges: input.anonExchanges?.map(f),
    transcript: input.transcript?.map(f),
  }
}
const unstamp = (ex: IntraTenantRbacExchange): IntraTenantRbacExchange => {
  const { sentOrder: _s, doneOrder: _d, ...rest } = ex
  return rest
}

test('@kernel n8 corpus pin: straddling memberAlive rejects, the after-denial twin confirms', () => {
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.covers.files.includes('src/server/kernel/oracles/intra-tenant-rbac-premises.ts'))
  const fp = evaluate(pin('fp').input)
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, pin('fp').expectedRejectedBy)
  assert.equal(fp.rejectedBy, SESSION_UNPROVEN)
  const tp = evaluate(pin('tp').input)
  assert.equal(tp.confirmed, true, `twin must confirm: ${tp.rejectedBy ?? ''} ${tp.reason ?? ''}`)
})

test('@kernel n8: a one-sided alive stamp is unordered against a stamped denial and fails closed', () => {
  const input = mapExchanges(pin('tp').input, ex =>
    ex.exchangeId === 'member_alive' ? unstamp(ex) : ex,
  )
  const res = evaluate(input)
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, SESSION_UNPROVEN)
})

test('@kernel n8: wholly unstamped legacy transcripts keep the completion-seq order (TP stays green)', () => {
  for (const side of ['fp', 'tp'] as const) {
    const res = evaluate(mapExchanges(pin(side).input, unstamp))
    assert.equal(
      res.confirmed,
      true,
      `${side} unstamped: ${res.rejectedBy ?? ''} ${res.reason ?? ''}`,
    )
  }
})

test('@kernel n8: an alive read completing before the denial never proves the session', () => {
  // Swap completion order: the alive read lands (seq and stamps) before the member denial.
  const order: Record<string, readonly [number, number, number]> = {
    member_alive: [2, 3, 4],
    member_sib: [3, 5, 6],
  }
  const input = mapExchanges(pin('tp').input, ex => {
    const o = order[ex.exchangeId]
    return o ? { ...ex, seq: o[0], sentOrder: o[1], doneOrder: o[2] } : ex
  })
  const res = evaluate(input)
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, SESSION_UNPROVEN)
})

test('@kernel R3-05 review: an owner grant straddling the member denial contaminates the window', () => {
  // Completion seq puts the grant before both witnesses (the pre-C60 seq-only window skipped it), but its host order
  // overlaps the member denial: the sealed window must keep it. The twin with the grant wholly before both confirms.
  const reviewId = 'r305-c60-review-rbac-premises-window-mutation-straddle-fp'
  const review = JSON.parse(
    readFileSync(join(REPO_ROOT, 'tests', 'parity', 'corpus', `${reviewId}.json`), 'utf8'),
  ) as CorpusCase
  assert.equal(review.side, 'fp')
  assert.equal(review.expected.confirmed, false)
  assert.ok(review.covers.files.includes('src/server/kernel/oracles/intra-tenant-rbac-premises.ts'))
  for (const p of review.c32Pins) {
    const res = evaluate(p.input)
    if (p.side === 'fp') {
      assert.equal(res.confirmed, false, `${p.id} must reject`)
      assert.equal(res.rejectedBy, p.expectedRejectedBy)
      assert.equal(res.rejectedBy, 'intervening_role_mutation')
    } else {
      assert.equal(res.confirmed, true, `${p.id}: ${res.rejectedBy ?? ''} ${res.reason ?? ''}`)
    }
  }
  const fp = review.c32Pins.find(x => x.side === 'fp')
  assert.ok(fp)
  const oneSided = mapExchanges(fp.input, ex =>
    ex.exchangeId === 'owner_grant' ? unstamp(ex) : ex,
  )
  assert.equal(evaluate(oneSided).rejectedBy, 'intervening_role_mutation')
})

test('@kernel R3-05 review 2: a probe-principal create straddling the pre-existence read never proves E pre-existed', () => {
  // The owner listing completes (seq) before the member create naming E, but the create was sent before the listing:
  // the pre-existence read must be host-ordered before EVERY non-4xx probe-principal write. Twin: create after it.
  const reviewId = 'r305-c60-review2-rbac-premises-preexistence-create-straddle-fp'
  const review = JSON.parse(
    readFileSync(join(REPO_ROOT, 'tests', 'parity', 'corpus', `${reviewId}.json`), 'utf8'),
  ) as CorpusCase
  assert.equal(review.side, 'fp')
  assert.equal(review.expected.confirmed, false)
  assert.ok(review.covers.files.includes('src/server/kernel/oracles/intra-tenant-rbac-premises.ts'))
  for (const p of review.c32Pins) {
    const res = evaluate(p.input)
    if (p.side === 'fp') {
      assert.equal(res.confirmed, false, `${p.id} must reject`)
      assert.equal(res.rejectedBy, p.expectedRejectedBy)
      assert.equal(res.rejectedBy, 'sibling_entity_not_bound_by_probe')
    } else {
      assert.equal(res.confirmed, true, `${p.id}: ${res.rejectedBy ?? ''} ${res.reason ?? ''}`)
    }
  }
  const tp = review.c32Pins.find(x => x.side === 'tp')
  assert.ok(tp)
  // A one-sided create stamp is unordered against the stamped arms (the window scan already keeps it): never confirms.
  const oneSided = mapExchanges(tp.input, ex =>
    ex.exchangeId === 'member_create' ? unstamp(ex) : ex,
  )
  assert.equal(evaluate(oneSided).confirmed, false)
})

test('@kernel R3-05 review 3: pre-round witnesses sharing one host span never order the alive read after the denial', () => {
  // The old host merge stamped every pre-round ledger witness with one shared span: completion seq orders them, but
  // the kernel must not fall back to seq (n8 straddle). Twin: the host's per-witness ledger dispatch-order spans.
  const reviewId = 'r305-c60-review3-rbac-premises-shared-preround-span-fp'
  const review = JSON.parse(
    readFileSync(join(REPO_ROOT, 'tests', 'parity', 'corpus', `${reviewId}.json`), 'utf8'),
  ) as CorpusCase
  assert.equal(review.side, 'fp')
  assert.equal(review.expected.confirmed, false)
  assert.ok(review.covers.files.includes('src/server/kernel/oracles/intra-tenant-rbac-premises.ts'))
  for (const p of review.c32Pins) {
    const res = evaluate(p.input)
    if (p.side === 'fp') {
      assert.equal(res.confirmed, false, `${p.id} must reject`)
      assert.equal(res.rejectedBy, p.expectedRejectedBy)
      assert.equal(res.rejectedBy, 'denial_witness_session_unproven')
    } else {
      assert.equal(res.confirmed, true, `${p.id}: ${res.rejectedBy ?? ''} ${res.reason ?? ''}`)
    }
  }
})

test('@kernel R3-05 review 4: an owner write naming E straddled by a probe-principal create never attributes E', () => {
  // The owner write on E completes (seq) before the member create naming E, but the create was sent before it: another
  // actor's write settles E only when host-ordered before every probe-principal write naming E. Twin: create after it.
  const reviewId = 'r305-c60-review4-rbac-premises-owner-write-create-straddle-fp'
  const review = JSON.parse(
    readFileSync(join(REPO_ROOT, 'tests', 'parity', 'corpus', `${reviewId}.json`), 'utf8'),
  ) as CorpusCase
  assert.equal(review.side, 'fp')
  assert.equal(review.expected.confirmed, false)
  assert.ok(review.covers.files.includes('src/server/kernel/oracles/intra-tenant-rbac-premises.ts'))
  for (const p of review.c32Pins) {
    const res = evaluate(p.input)
    if (p.side === 'fp') {
      assert.equal(res.confirmed, false, `${p.id} must reject`)
      assert.equal(res.rejectedBy, p.expectedRejectedBy)
      assert.equal(res.rejectedBy, 'sibling_entity_not_bound_by_probe')
    } else {
      assert.equal(res.confirmed, true, `${p.id}: ${res.rejectedBy ?? ''} ${res.reason ?? ''}`)
    }
  }
  const tp = review.c32Pins.find(x => x.side === 'tp')
  assert.ok(tp)
  // A one-sided owner-write stamp is unordered against the stamped arms (the window scan already keeps it): never confirms.
  const oneSided = mapExchanges(tp.input, ex =>
    ex.exchangeId === 'owner_write' ? unstamp(ex) : ex,
  )
  assert.equal(evaluate(oneSided).confirmed, false)
  // Wholly unstamped transcripts keep the completion-seq order: the owner write (seq 1) settles E and the twin confirms.
  assert.equal(evaluate(mapExchanges(tp.input, unstamp)).confirmed, true)
})

test('@kernel R3-05 review (C60-1F-RBACP-4): foreign collection write straddled or preceded by opaque / Location probe create never attributes E', () => {
  const reviewId = 'r305-c60-1f-rbacp4-collection-write-opaque-create-straddle-fp'
  const review = JSON.parse(
    readFileSync(join(REPO_ROOT, 'tests', 'parity', 'corpus', `${reviewId}.json`), 'utf8'),
  ) as CorpusCase
  assert.equal(review.side, 'fp')
  assert.equal(review.expected.confirmed, false)
  assert.ok(review.covers.files.includes('src/server/kernel/oracles/intra-tenant-rbac-premises.ts'))
  for (const p of review.c32Pins) {
    const res = evaluate(p.input)
    if (p.side === 'fp') {
      assert.equal(res.confirmed, false, `${p.id} must reject`)
      assert.equal(res.rejectedBy, p.expectedRejectedBy)
      assert.equal(res.rejectedBy, 'sibling_entity_not_bound_by_probe')
    } else {
      assert.equal(res.confirmed, true, `${p.id}: ${res.rejectedBy ?? ''} ${res.reason ?? ''}`)
    }
  }
  const fpPatch = review.c32Pins.find(
    x => x.id === 'fp-c60-1f-collection-patch-opaque-create-straddle',
  )
  assert.ok(fpPatch)
  // Sequential (no straddle): opaque probe create completes strictly before owner collection PATCH -> must reject.
  const sequential = mapExchanges(fpPatch.input, ex =>
    ex.exchangeId === 'member_create'
      ? { ...ex, seq: 1, sentOrder: 1, doneOrder: 2 }
      : ex.exchangeId === 'owner_write'
        ? { ...ex, seq: 2, sentOrder: 3, doneOrder: 4 }
        : ex,
  )
  const seqSorted: IntraTenantRbacInput = {
    ...sequential,
    transcript: [...(sequential.transcript ?? [])].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)),
  }
  assert.equal(evaluate(seqSorted).confirmed, false)
  assert.equal(evaluate(seqSorted).rejectedBy, 'sibling_entity_not_bound_by_probe')
  // Wholly unstamped sequential: opaque probe create (seq 1) before owner collection PATCH (seq 2) still rejects.
  assert.equal(evaluate(mapExchanges(seqSorted, unstamp)).confirmed, false)
  // Clean twin with one-sided owner create stamp fails closed; wholly unstamped ordered twin keeps confirming.
  const tp = review.c32Pins.find(x => x.side === 'tp')
  assert.ok(tp)
  const oneSided = mapExchanges(tp.input, ex =>
    ex.exchangeId === 'owner_write' ? unstamp(ex) : ex,
  )
  assert.equal(evaluate(oneSided).confirmed, false)
  assert.equal(evaluate(mapExchanges(tp.input, unstamp)).confirmed, true)
})

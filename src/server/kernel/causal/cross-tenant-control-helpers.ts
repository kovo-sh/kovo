/**
 * The cross-tenant control classifier's pure read helpers (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex,
 * zero-wordlist), extracted from `cross-tenant-control.ts`: the item-internal owner slot's JSON item reads, the read
 * operation test and a 2-tenant partition's cited arms. Every caller is `cross-tenant-control.ts`.
 */
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'
import type { TwoTenantPartition } from './cross-tenant-control.ts'
import { readCodecPath, type CodecDocument, type CodecLeaf, type CodecPath } from './entity-binding.ts'
import { ownerRead } from './sealed-owner-read.ts'

/** The arm's sealed decoded operation is a read. */
export const isRead = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && op.value.isReadOperation
}

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** Same item shape: every object keeps its own keys and every array its length (only scalar leaves may differ). */
export function sameShape(x: unknown, y: unknown): boolean {
  const pending: (readonly [unknown, unknown])[] = [[x, y]]
  for (let pair = pending.pop(); pair !== undefined; pair = pending.pop()) {
    const [u, v] = pair
    if (Array.isArray(u) || Array.isArray(v)) {
      if (!Array.isArray(u) || !Array.isArray(v) || u.length !== v.length) return false
      u.forEach((e: unknown, i) => pending.push([e, v[i]]))
    } else if (isRecord(u) || isRecord(v)) {
      if (!isRecord(u) || !isRecord(v)) return false
      const keys = Object.keys(u)
      if (keys.length !== Object.keys(v).length) return false
      for (const k of keys) {
        if (!Object.prototype.hasOwnProperty.call(v, k)) return false
        pending.push([u[k], v[k]])
      }
    }
  }
  return true
}

export const sameLeaf = (a: CodecLeaf, b: CodecLeaf): boolean =>
  a.kind === 'null' || b.kind === 'null'
    ? a.kind === b.kind
    : a.kind === b.kind && a.value === b.value

export type JsonItem = Extract<CodecDocument, { readonly kind: 'json' }>

/** The arm's served whole JSON item (`null`: unserved, truncated, a form page or a top-level collection). */
export function itemRoot(p: FactEvidenceProjection, arm: CustodyArm): JsonItem | null {
  const r = ownerRead(p, arm)
  return r.kind === 'served' && r.document.kind === 'json' && isRecord(r.document.root)
    ? r.document
    : null
}

/** The non-null scalar at the slot (`null`: missing, a container, or JSON `null`: no partition). */
export function slotLeaf(doc: JsonItem, path: CodecPath): CodecLeaf | null {
  const r = readCodecPath(doc, path)
  return r.ok && r.leaf.kind !== 'null' ? r.leaf : null
}

/** Every arm a 2-tenant partition cites: its tier anchors, then its isolation and owner-slot completions. */
export function partitionArms(w: TwoTenantPartition): readonly CustodyArm[] {
  const iso =
    w.isolation.kind === 'read_isolated'
      ? [w.isolation.proberRead, w.isolation.ownerReverseRead]
      : []
  const slot =
    w.ownerSlot.kind === 'item_internal'
      ? [w.ownerSlot.ownerBefore, w.ownerSlot.ownerAfter, w.ownerSlot.proberItem]
      : []
  const tier =
    w.kind === 'scope_swap_denied'
      ? [w.swap, w.proberOwn]
      : [w.ownerBase, w.proberBase, w.proberCal]
  return [...tier, ...iso, ...slot]
}

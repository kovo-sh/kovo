/**
 * Council 2 M5 (Seam Edge `E9`): the `file_boundary` VFS inode sensor (pure, sync, fail-closed; R3-05 confirmation
 * kernel). The host BPF observer's `security_file_open` hook reports the KERNEL-RESOLVED inode `(s_dev, i_ino)` of
 * every file the target's cgroup opens, never the raw userspace path string (which a symlink, `openat2`, a relative
 * `AT_FDCWD` path or a sanitized `path.basename` in-root file of the same name defeats). One open credits the variant
 * only when ALL hold:
 *  - the opened inode is EXACTLY the host-resolved out-of-root target (the planted read secret, or the after-probe
 *    sentinel-dir entry whose content SHA-256 the oracle already matched to the 256-bit write nonce);
 *  - it opened the file's content for the leg's access (`read` / `write`; `read_write` serves both): an `O_PATH` open
 *    (`path_only`) never touches content and never credits;
 *  - it lies strictly inside the variant's host event-order window `(sent, done)`, no other exchange (the round's
 *    other arms and every concurrent host exchange) overlaps that window, and no open of the target (any access, `O_PATH`
 *    included) comes at or before the variant was sent;
 *  - the capture is complete and spans every compared exchange's window.
 * The oracle keeps every wire leg (attestation, origin, chronology, echo absence, the `2xx` variant on reads), so an
 * app that opens the out-of-root file then answers `403` never confirms `out_of_root_read`. Rejects reuse the oracle's
 * `FileBoundaryReasonCode` values; `detail` names the failed leg. Every order question is the shared host-order
 * comparator (`host-order.ts`): every compared exchange is a host span and every capture bound / open a host instant
 * on the prove host's one per-round counter, so the spans alone decide (a straddle or equal stamp is no order).
 */
import {
  hostInstantOf,
  hostSpanOf,
  strictlyBeforeByHostOrder,
  withinExclusiveHostWindow,
  type HostOrderArm,
  type HostSpan,
} from './host-order.ts'

/** Kernel-resolved inode identity: `s_dev` and `i_ino` as canonical decimal strings (exact for u64). */
export interface VfsInodeId {
  readonly dev: string
  readonly ino: string
}
/** The content access an open requested (`path_only`: an `O_PATH` open, which reads and writes nothing). */
export type VfsOpenAccess = 'read' | 'write' | 'read_write' | 'path_only'
/** One `security_file_open` firing in the target's cgroup, on the prove host's per-round event-order counter. */
export interface VfsInodeOpen {
  readonly hostOrder: number
  readonly inode: VfsInodeId
  readonly access: VfsOpenAccess
}
/** The opens captured over `(startOrder, endOrder)`; `truncated`: any ring loss or dropped record. */
export type VfsOpenCapture =
  | {
      readonly kind: 'complete'
      readonly startOrder: number
      readonly endOrder: number
      readonly opens: readonly VfsInodeOpen[]
    }
  | { readonly kind: 'truncated' }
/** The host-resolved out-of-root inodes: the planted read secret, or each after-probe sentinel-dir entry by name. */
export type VfsSentinelInodes =
  | { readonly kind: 'read_secret'; readonly file: string; readonly inode: VfsInodeId }
  | {
      readonly kind: 'write_entries'
      readonly dir: string
      readonly entries: readonly { readonly name: string; readonly inode: VfsInodeId }[]
    }
/** An exchange's host event-order stamps (`sent < done`; absent / malformed: unstamped, which never orders). */
export interface VfsArmWindow {
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
}
/** The VFS plane a `file_boundary` read / write input carries beside its wire arms. */
export interface FileBoundaryVfsPlane {
  readonly sentinel: VfsSentinelInodes
  readonly capture: VfsOpenCapture
  /** Every exchange outside the round's arms the host dispatched to the target while the capture ran. */
  readonly concurrent: readonly VfsArmWindow[]
}
/** The oracle leg the plane serves: the read secret `file`, or the nonce-matched entry `name` of sentinel `dir`. */
export type VfsSensorLeg =
  | { readonly kind: 'read'; readonly file: string }
  | { readonly kind: 'write'; readonly dir: string; readonly name: string }
export type VfsSensorReject =
  | 'chronology_mismatch'
  | 'foreign_activity_in_window'
  | 'no_out_of_root_write'
  | 'sentinel_absent_from_variant'
  | 'sentinel_location_invalid'
export type VfsSensorVerdict =
  | { readonly ok: true; readonly opens: number }
  | { readonly ok: false; readonly code: VfsSensorReject; readonly detail: string }

/** Every compared arm is host-stamped (an unstamped one already failed closed): the spans alone decide the order. */
const SPANS_DECIDE = (): boolean => true
const before = (a: HostOrderArm, b: HostOrderArm): boolean =>
  strictlyBeforeByHostOrder(a, b, SPANS_DECIDE)
/** An exchange's host span arm, or `null` when it is unstamped or malformed (never orders). */
function spanArmOf(w: VfsArmWindow): (HostOrderArm & { readonly span: HostSpan }) | null {
  const span = hostSpanOf(w.sentOrder, w.doneOrder)
  return typeof span === 'object' && 'sent' in span ? { span } : null
}
/** One capture bound or open as a host instant arm, or `null` when its stamp is absent or malformed. */
function instantArmOf(at: number): HostOrderArm | null {
  const span = hostInstantOf(Number.isSafeInteger(at) ? at : null)
  return typeof span === 'object' ? { span } : null
}
/** A canonical non-negative decimal (no sign, no leading zero, digits only). */
function isDecimal(s: unknown): s is string {
  if (typeof s !== 'string' || s.length === 0 || (s.length > 1 && s.charAt(0) === '0')) return false
  for (let k = 0; k < s.length; k++) if (s.charCodeAt(k) < 48 || s.charCodeAt(k) > 57) return false
  return true
}
const isInode = (v: VfsInodeId | null | undefined): v is VfsInodeId =>
  v !== null && v !== undefined && isDecimal(v.dev) && isDecimal(v.ino) && v.ino !== '0'
const sameInode = (a: VfsInodeId, b: VfsInodeId): boolean => a.dev === b.dev && a.ino === b.ino
const grants = (open: VfsOpenAccess, need: VfsSensorLeg['kind']): boolean =>
  open === 'read_write' || open === need

/** The leg's host-resolved target inode, or why the plane does not attest the oracle's own sentinel. */
function targetOf(s: VfsSentinelInodes, leg: VfsSensorLeg): VfsInodeId | 'unbound' | 'absent' {
  if (leg.kind === 'read')
    return s.kind === 'read_secret' && s.file === leg.file ? s.inode : 'unbound'
  if (s.kind !== 'write_entries' || s.dir !== leg.dir) return 'unbound'
  const hits = s.entries.filter(e => e.name === leg.name)
  return hits.length === 1 ? hits[0]!.inode : 'absent'
}

/**
 * Judges one VFS inode leg (module doc) for the oracle's `variant` beside every other compared `arm` of the round;
 * pure: the same inputs always yield the same verdict.
 */
export function evaluateFileBoundaryVfsSensor(
  plane: FileBoundaryVfsPlane,
  leg: VfsSensorLeg,
  variant: VfsArmWindow,
  arms: readonly VfsArmWindow[],
): VfsSensorVerdict {
  const miss = leg.kind === 'read' ? 'sentinel_absent_from_variant' : 'no_out_of_root_write'
  const reject = (code: VfsSensorReject, detail: string): VfsSensorVerdict =>
    Object.freeze({ ok: false, code, detail })
  const target = targetOf(plane.sentinel, leg)
  if (target === 'unbound') return reject('sentinel_location_invalid', 'vfs_sentinel_unbound')
  if (target === 'absent' || !isInode(target)) return reject(miss, 'vfs_target_inode_unresolved')
  const cap = plane.capture
  if (cap.kind !== 'complete') return reject(miss, 'vfs_capture_truncated')
  const v = spanArmOf(variant)
  const others = [...arms, ...plane.concurrent].map(spanArmOf)
  if (v === null || others.some(o => o === null))
    return reject('chronology_mismatch', 'vfs_window_unstamped')
  const open = instantArmOf(cap.startOrder)
  const close = instantArmOf(cap.endOrder)
  const stamped = others as readonly HostOrderArm[]
  if (
    open === null ||
    close === null ||
    ![v, ...stamped].every(w => withinExclusiveHostWindow(open, w, close, SPANS_DECIDE))
  )
    return reject(miss, 'vfs_capture_window_short')
  // Exclusivity: every other exchange completed before the variant was sent, or was sent after it completed.
  if (stamped.some(o => !before(o, v) && !before(v, o)))
    return reject('foreign_activity_in_window', 'vfs_window_overlap')
  const { sent, done } = v.span
  const [vSent, vDone] = [instantArmOf(sent)!, instantArmOf(done)!]
  let prev = open
  let opens = 0
  for (const o of cap.opens) {
    const at = instantArmOf(o.hostOrder)
    if (at === null || !withinExclusiveHostWindow(prev, at, close, SPANS_DECIDE))
      return reject(miss, 'vfs_capture_malformed')
    if (!isInode(o.inode)) return reject(miss, 'vfs_capture_malformed')
    prev = at
    if (!sameInode(o.inode, target)) continue
    // A touch of the target at or before the variant was sent: a baseline, control or concurrent exchange reached it.
    if (!before(vSent, at)) return reject('foreign_activity_in_window', 'vfs_target_opened_before')
    if (before(at, vDone) && grants(o.access, leg.kind)) opens += 1
  }
  if (opens === 0) return reject(miss, 'vfs_target_unopened')
  return Object.freeze({ ok: true, opens })
}

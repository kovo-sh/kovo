/**
 * The coord-backlog drainer's `--quiet` event filter.
 *
 * The drainer's systemd user units are owned by exactly one writer: the `kovo-coord-backlog-drainer` entry in
 * `scripts/host-control-plane.json`, reconciled by `scripts/sync-host-control-plane.mts` (the manifest owns
 * `ExecStart`). The drainer CLI never writes systemd units itself (pmr-64711646f091: a second installer rewrote the
 * same unit files as a `--once` oneshot, fighting the reconciler's `--daemon` unit).
 */

/** `--quiet` drops a tick's routine no-op events; launches, failures and feeds still print. */
const QUIET_STATUSES: ReadonlySet<string> = new Set([
  'blocked',
  'wave-held',
  'war-room-skipped',
  'war-room-lane-blocked',
  'recall-lane-blocked',
  'drum-lane-blocked',
  'backfill-yield',
])

export const quietDrops = (event: object): boolean =>
  QUIET_STATUSES.has(String((event as { status?: unknown }).status))

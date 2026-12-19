/**
 * remote-gate-warm-slot: warm, reusable remote gate worktree slots (TEST-10X C12) for pool-scheduler.mjs's remote
 * gate script (`buildRemoteGateScript`).
 *
 * The gate script already leases a slot with `flock` (`remoteGateSlotLines`). On an on-disk slot root the slot's
 * checkout now survives the gate (`KEEP_OUT=1`: the EXIT trap reaps the slot's processes but keeps the tree), and the
 * next gate on that slot re-enters it through remote-checkout-enter.sh `kovo_gate_slot_checkout`: `checkout --force
 * --detach <sha>` + `clean -fdx -e /.kovo`, then identity + common git dir + HEAD + empty `git status --porcelain`
 * verification. Only changed files are rewritten and the slot's `.kovo/` incremental tsc state survives. Any anomaly
 * evicts the slot checkout and fills it fresh; a failed eviction / fill gates in a scratch worktree
 * (`$REMOTE_TMP/wt`, removed after). Each outcome is one `pool_slot=reuse|evict|fresh` stderr line.
 *
 * A slot root on RAM-backed tmpfs (`/tmp`, `/dev/shm`) never keeps a checkout: `slot_warm=0`, the slot is disposed
 * at lease and at exit exactly as before.
 */
import { readFileSync } from 'node:fs'

/** The remote checkout primitive, shipped verbatim ahead of the gate script's checkout. */
const CHECKOUT_PRIMITIVE = readFileSync(
  new URL('./remote-checkout-enter.sh', import.meta.url),
  'utf8',
).trimEnd()

/**
 * Lines run right after the slot's flock is held (`$slot_root`, `$WT` set): pick warm vs cold, then reap the last
 * holder's strays (warm: keep the checkout) or dispose it (cold). `faultExit` on a reap / dispose failure.
 */
export function remoteGateSlotKeepLines(faultExit: number): string[] {
  return [
    'case "$slot_root/" in /tmp/* | /dev/shm/*) slot_warm=0 ;; *) slot_warm=1; KEEP_OUT=1 ;; esac',
    `remote_worktree_dispose "$WT" "$slot_warm" "$((1 - slot_warm))" || exit ${faultExit}`,
  ]
}

/**
 * The gate checkout of `$SHA` at `$WT`: a warm slot through `kovo_gate_slot_checkout` (falling back to a scratch
 * worktree when it fails closed), else a fresh `remote_worktree add`.
 */
export function remoteGateCheckoutLines(): string[] {
  return [
    CHECKOUT_PRIMITIVE,
    'if [ "$slot_warm" = 1 ] && ! kovo_gate_slot_checkout "$WT" "$SHA"; then',
    '  WT="$REMOTE_TMP/wt"; KEEP_OUT=0; slot_warm=0',
    'fi',
    'if [ "$slot_warm" != 1 ]; then',
    '  remote_worktree add ${SLOT_DIR:+--force} --quiet --detach "$WT" "$SHA"',
    '  echo "pool_slot=fresh dir=$WT sha=$SHA" >&2',
    'fi',
  ]
}

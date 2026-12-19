/**
 * Per-case host sandbox for suites that spawn real Kovo scripts (dispatcher, pre-enqueue check, nested fast-test
 * runner). Every host-shared path those children resolve from the environment lands under one case-owned `root`:
 *   - `HOME`, `XDG_{CONFIG,CACHE,STATE}_HOME` -> `<root>/home` (never the operator's `~/.config/kovo` / `~/.cache/kovo`);
 *   - `KOVO_CACHE_DIR` -> `<root>/cache`: the host test-slot pool (`run-fast-tests.mjs testSlotDir`), the burst gate and
 *     bundle caches. A runner nested in a test otherwise queues behind the very slots its parent gate runner holds;
 *   - `KOVO_TMPDIR` / `TMPDIR` -> `<root>/tmp`: the recycled `gate-slot-<n>` scratch worktrees
 *     (`with-scratch-worktree.mts`), shared with live merge gates on the same host;
 *   - `KOVO_STATE_DIR` -> `<root>/state` (merge-train queue, ledgers, drum state);
 *   - `KOVO_WORKER_MEM_CAP=0`: a spawned `dispatch-worker` never wraps its worker in a real `systemd-run --user
 *     --scope` under the host-shared `kovo-workers.slice`. Dropping `NODE_TEST_CONTEXT` (below) also drops
 *     worker-memcap's own node-test guard, so without this a test's worker would share the slice's MemoryMax /
 *     CPUQuota (and the user systemd manager) with every live gate worker on the host;
 *   - `KOVO_PRIORITIES_SYNC=0`: the worker registry's `sync-priorities` refresh (detached at worker start, a blocking
 *     5 s-timeout spawnSync at worker exit) defaults to this script's own checkout once `NODE_TEST_CONTEXT` is
 *     dropped, and from a gate/worker worktree that `git status`-es every real worktree on the host: ~20 s of system
 *     time per dispatched worker-exec. Registry rows themselves still land in the sandboxed `KOVO_STATE_DIR`.
 * The mise data dir stays the operator's (`MISE_DATA_DIR`): read-only toolchain installs the nested runner's Node pin
 * re-exec resolves (`node-runtime-pin.mts`), not mutable state.
 * Ambient `KOVO_*` (e.g. a gate's `KOVO_GATE_SHARD_CHILD`, a coordinator relay host) and `GIT_*` (e.g. a hook's
 * `GIT_DIR`) never leak in; callers pass the knobs they pin in `extra`. Git identity lives in the sandboxed
 * `~/.gitconfig`, so child commits / merges need no operator config.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

export function hermeticHostEnv(
  root: string,
  extra: Readonly<Record<string, string>> = {},
): Record<string, string> {
  const inherited: Record<string, string> = {}
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined || key.startsWith('KOVO_') || key.startsWith('GIT_')) continue
    if (key === 'NODE_TEST_CONTEXT') continue // a nested `node --test` must report as a top-level run
    inherited[key] = value
  }
  const home = join(root, 'home')
  const tmp = join(root, 'tmp')
  const dirs = { cache: join(root, 'cache'), state: join(root, 'state') }
  for (const dir of [home, tmp, dirs.cache, dirs.state]) mkdirSync(dir, { recursive: true })
  writeFileSync(
    join(home, '.gitconfig'),
    '[user]\n\tname = kovo-test\n\temail = kovo-test@test.local\n',
  )
  return {
    ...inherited,
    HOME: home,
    XDG_CONFIG_HOME: join(home, '.config'),
    XDG_CACHE_HOME: join(home, '.cache'),
    XDG_STATE_HOME: join(home, '.local', 'state'),
    MISE_DATA_DIR: process.env.MISE_DATA_DIR || join(homedir(), '.local', 'share', 'mise'),
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_CACHE_DIR: dirs.cache,
    KOVO_TMPDIR: tmp,
    TMPDIR: tmp,
    KOVO_STATE_DIR: dirs.state,
    KOVO_PSI_BURST_GATE: '0',
    KOVO_WORKER_MEM_CAP: '0',
    KOVO_PRIORITIES_SYNC: '0',
    ...extra,
  }
}

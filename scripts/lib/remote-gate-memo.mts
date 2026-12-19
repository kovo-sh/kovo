/**
 * remote-gate-memo: carry gate check memo PASSes (gate-memo.mts) across hosts with every typechecking remote gate
 * (scripts/pool-scheduler.mjs runRemoteGate), so a merge gate on node B hits the PASSes a pre-enqueue run recorded on
 * node A (or on the coordinator), and the coordinator learns every remote PASS.
 *
 *   ship:  the coordinator's fresh entries for the gated tree ride INSIDE the gate script (ssh stdin, no extra scp):
 *          `remoteGateMemoSeedLines` writes each into the node's memo dir (tmp + rename) before the gate runs, then
 *          stamps `$REMOTE_TMP/gate-memo.since`.
 *   pull:  after a green gate, `remoteGateMemoPullLines` prints every entry for the gated tree written after that
 *          stamp as one `__KOVO_GATE_MEMO__=<json>` stderr line; `takeRemoteGateMemoLine` installs it locally under
 *          its own content address (gate-memo.mts installMemoEntry).
 *
 * An entry only ever answers the exact key it carries (tree, [base], toolchain, check), and keys carry no host path,
 * so a shipped entry is the same PASS on every host. Best-effort for the gate: a lost / malformed entry is a fresh
 * check run, never a failed gate.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { installMemoEntry, memoEntriesForTree } from './gate-memo.mts'

type Env = NodeJS.ProcessEnv
/** stderr marker of one pulled-back memo entry line. */
export const REMOTE_GATE_MEMO_MARKER = '__KOVO_GATE_MEMO__='
const SINCE = '"$REMOTE_TMP/gate-memo.since"'
const SAFE_JSON_RE = /^\{[^'\n]*\}$/

/** POSIX single-quote; a line that already passed SAFE_JSON_RE holds no `'`. */
const quote = (s: string): string => `'${s}'`

/** The coordinator's fresh memo entry lines for `sha`'s tree in `repoDir` (none when the tree is unresolvable). */
export function remoteGateMemoEntries(repoDir: string, sha: string, env: Env): string[] {
  const r = spawnSync('git', ['-C', repoDir, 'rev-parse', '--verify', '--quiet', `${sha}^{tree}`], {
    encoding: 'utf8',
  })
  const tree = r.status === 0 ? String(r.stdout).trim() : ''
  return tree ? memoEntriesForTree(tree, env).filter(l => SAFE_JSON_RE.test(l)) : []
}

/** POSIX sh lines (gate script, before the gate runs): install `entries` into the node's memo dir, stamp the start. */
export function remoteGateMemoSeedLines(entries: readonly string[]): string[] {
  const lines = [
    'GATE_MEMO_DIR="${KOVO_GATE_MEMO_DIR:-$HOME/.cache/kovo-gate-memo}"',
    'mkdir -p "$GATE_MEMO_DIR" 2>/dev/null || true',
  ]
  for (const entry of entries) {
    if (!SAFE_JSON_RE.test(entry)) continue
    const name = `${createHash('sha256')
      .update(JSON.stringify((JSON.parse(entry) as { key: unknown }).key))
      .digest('hex')}.json`
    const tmp = `"$GATE_MEMO_DIR/.${name}.$$"`
    lines.push(
      `printf '%s\\n' ${quote(entry)} > ${tmp} && mv -f ${tmp} "$GATE_MEMO_DIR/${name}" 2>/dev/null || rm -f ${tmp}`,
    )
  }
  lines.push(`: > ${SINCE}`)
  return lines
}

/** POSIX sh lines (after a green gate): print each entry for the gated tree written since the stamp, one per line. */
export function remoteGateMemoPullLines(): string[] {
  return [
    'GATE_MEMO_TREE="$(git -C "$WT" rev-parse --verify --quiet "HEAD^{tree}" 2>/dev/null || true)"',
    `if [ -n "$GATE_MEMO_TREE" ] && [ -f ${SINCE} ]; then`,
    `  find "$GATE_MEMO_DIR" -maxdepth 1 -name '*.json' -newer ${SINCE} 2>/dev/null | while read -r f; do`,
    '    if grep -q -F "\\"tree\\":\\"$GATE_MEMO_TREE\\"" "$f" 2>/dev/null; then',
    `      printf '%s%s\\n' '${REMOTE_GATE_MEMO_MARKER}' "$(cat "$f")" >&2`,
    '    fi',
    '  done',
    'fi',
  ]
}

/**
 * runRemoteGate's stderr line hook: install a pulled-back entry line (returns 'installed' / the rejection reason), or
 * null for any other line.
 */
export function takeRemoteGateMemoLine(line: string, env: Env): string | null {
  if (!line.startsWith(REMOTE_GATE_MEMO_MARKER)) return null
  return installMemoEntry(line.slice(REMOTE_GATE_MEMO_MARKER.length), env) ?? 'installed'
}

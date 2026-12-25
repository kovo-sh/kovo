/**
 * stale-sweep-beacon: the one-line beacons scripts/stale-script-sweep.mts plants and removes.
 *
 * JS/TS imports the shared helper (`script-beacon.mts`); shell and Python carry a self-contained line with the repo and
 * path baked in. Every form contains `BEACON_TAG`, which is what the git clock and the removal look for.
 */
import { spawnSync } from 'node:child_process'
import { dirname, posix } from 'node:path'
import ts from 'typescript-v6'
import { CANONICAL_LAYOUT } from './pool-registry.mts'

export const BEACON_TAG = '[stale-watch]'
export const BEACON_HELPER = 'scripts/lib/script-beacon.mts'
export const LEDGER_FILENAME = 'script-usage.jsonl'
/** Ledger path of a run the helper could not pin on one script. */
export const UNATTRIBUTED = '*'

const STATE_REL = CANONICAL_LAYOUT.state.replace(/^~\//, '')
const shellQuote = (v: string): string => `'${v.replaceAll("'", `'\\''`)}'`
const notice = (path: string, comment: string): string =>
  `${BEACON_TAG} ${path} has no caller and is due for deletion; ` +
  `add a caller or "${comment} @keep-rare: <reason>" to keep it`

const jsBeacon = (path: string): string => {
  const rel = posix.relative(dirname(path), BEACON_HELPER)
  return `import '${rel.startsWith('.') ? rel : `./${rel}`}' // ${BEACON_TAG}`
}

/** Runs in a subshell whose failure is discarded, so `set -eu`, `$?` and stdout of the script are untouched. */
export function shellBeacon(repo: string, path: string): string {
  const row = `${JSON.stringify({ path, repo }).slice(0, -1)},`
  return (
    `( [ -z "\${NODE_TEST_CONTEXT:-}" ] || exit 0; d="\${KOVO_STATE_DIR:-\${HOME:-}/${STATE_REL}}"; ` +
    `{ mkdir -p "$d" && printf '%s"ts":"%s","host":"%s"}\\n' ${shellQuote(row)} ` +
    `"$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(uname -n)" >>"$d/${LEDGER_FILENAME}"; } 2>/dev/null; ` +
    `printf '%s\\n' ${shellQuote(notice(path, '#'))} >&2 ) || :`
  )
}

function pythonBeacon(repo: string, path: string): string {
  const q = JSON.stringify
  const program = [
    'import datetime, json, os',
    'try:',
    '    if not os.environ.get("NODE_TEST_CONTEXT"):',
    '        try:',
    `            d = os.environ.get("KOVO_STATE_DIR") or os.path.join(os.path.expanduser("~"), ${q(STATE_REL)})`,
    '            os.makedirs(d, mode=0o700, exist_ok=True)',
    '            ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")',
    `            row = {"path": ${q(path)}, "repo": ${q(repo)}, "ts": ts, "host": os.uname().nodename}`,
    `            with open(os.path.join(d, ${q(LEDGER_FILENAME)}), "a") as f: f.write(json.dumps(row) + "\\n")`,
    '        except Exception: pass',
    `        os.write(2, ${q(`${notice(path, '#')}\n`)}.encode())`,
    'except Exception: pass',
  ].join('\n')
  return `exec(${q(program)}, {})`
}

const isBeaconLine = (line: string): boolean =>
  line.includes(BEACON_TAG) && /^(?:import '|\( \[ -z |exec\(")/.test(line)

export const hasBeacon = (text: string): boolean => text.split('\n').some(isBeaconLine)
export const withoutBeacon = (text: string): string =>
  text
    .split('\n')
    .filter(line => !isBeaconLine(line))
    .join('\n')

/** Lines of the leading `#!` / `#` / blank header. */
function hashHeaderLines(lines: readonly string[]): number {
  const first = lines.findIndex(line => line.trim() !== '' && !line.startsWith('#'))
  return first < 0 ? lines.length : first
}

/** Last line of a Python docstring / `from __future__` preamble (0 = none), or null when it does not parse. */
function pythonPreambleEnd(text: string): number | null {
  const program = [
    'import ast, sys',
    'end = 0',
    'for i, n in enumerate(ast.parse(sys.stdin.buffer.read()).body):',
    '    doc = i == 0 and isinstance(n, ast.Expr) and isinstance(getattr(n.value, "value", None), str)',
    '    if not (doc or (isinstance(n, ast.ImportFrom) and n.module == "__future__")): break',
    '    end = n.end_lineno',
    'print(end)',
  ].join('\n')
  const r = spawnSync('python3', ['-I', '-c', program], { input: text, encoding: 'utf8' })
  return r.status === 0 ? Number(r.stdout) : null
}

const isEsm = (path: string, text: string, sf: ts.SourceFile): boolean =>
  /\.m[jt]s$/.test(path) ||
  (ts.isExternalModule(sf) && !/\bmodule\.exports\b/.test(text)) ||
  /\bimport\.meta\b/.test(text)

/** `text` with its beacon line, or null when the file has no safe place for one (CommonJS, unparsable Python). */
export function withBeacon(repo: string, path: string, text: string): string | null {
  const lines = text.split('\n')
  if (path.endsWith('.sh'))
    return lines.toSpliced(hashHeaderLines(lines), 0, shellBeacon(repo, path)).join('\n')
  if (path.endsWith('.py')) {
    const end = pythonPreambleEnd(text)
    if (end === null) return null
    return lines.toSpliced(end || hashHeaderLines(lines), 0, pythonBeacon(repo, path)).join('\n')
  }
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, false)
  if (!isEsm(path, text, sf)) return null
  const lineOf = (pos: number): number => sf.getLineAndCharacterOfPosition(pos).line
  const lastImport = sf.statements.findLast(ts.isImportDeclaration)
  const first = sf.statements[0]
  const at = lastImport
    ? lineOf(lastImport.end) + 1
    : first
      ? lineOf(first.getStart(sf))
      : lines.length
  return lines.toSpliced(at, 0, jsBeacon(path)).join('\n')
}

/** A planted shell beacon, byte for byte (`check-state-dir-reads` exempts exactly these lines). */
export function isShellBeacon(line: string): boolean {
  const row = /printf '%s"ts":"%s","host":"%s"\}\\n' '(\{.*?),' "\$\(date /.exec(line)?.[1]
  if (row === undefined) return false
  try {
    const { path, repo } = JSON.parse(`${row}}`) as { path: string; repo: string }
    return shellBeacon(repo, path) === line
  } catch {
    return false
  }
}

/**
 * Static guard (failure class: an automated main-red.lock writer or clearer acts on a lock it does not own).
 * merge-stream.sh step 0 once stamped its CI lock with `--mode replace`, taking over an operator hold or a
 * merge_batch_main_red lock (fresh lockId, pending `--clear-red-lock-if <id>` orphaned); ci-auto-heal once landed
 * with a bare `--clear-red-lock`, waiving whatever lock was on disk at landing time instead of the one it read.
 *
 * Every script under scripts/ (JS/TS and shell) must therefore
 *   - stamp only `create` / `refresh-own` (`stampRedLock(…, 'replace')`, a non-literal mode, or a CLI
 *     `stamp --mode replace` is a takeover; the operator hold is the primitive's own `hold` command), and
 *   - land with `--clear-red-lock-if <lockId|none>`, never a bare `--clear-red-lock` argv element / command.
 * Only scripts/lib/main-red-lock-ownership.mts (the primitive) is allowlisted. Parser-only; no processes.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { scriptFiles } from './helpers/merge-infra-verdict-scan.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PRIMITIVE = 'scripts/lib/main-red-lock-ownership.mts'
const OWNED_MODES = new Set(['create', 'refresh-own'])
const BARE_CLEAR = '--clear-red-lock'
const CLI_REPLACE_RE = /\bstamp\b[^\n]*--mode[\s'"=,]+replace\b/
const MERGE_CLI_RE = /merge-(?:stream\.sh|batch\.mjs)\b/
const BARE_CLEAR_RE = /(?:^|[\s'"(=])--clear-red-lock(?![-\w])/
const EXEC_CALLEE_RE = /^(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)$/

const read = (rel: string) => readFileSync(join(ROOT, rel), 'utf8')

const calleeName = (call: ts.CallExpression): string => {
  const e = call.expression
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  return ''
}

const stringText = (n: ts.Node): string | null => {
  if (ts.isStringLiteralLike(n)) return n.text
  if (ts.isTemplateExpression(n))
    return [n.head.text, ...n.templateSpans.map(s => s.literal.text)].join(' ')
  return null
}

/** JS/TS takeover stamps and bare-clear argv / commands in `src` (`line:reason`). */
function jsTakeovers(src: string, file = 'x.mts'): string[] {
  const sf = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true)
  const hits: string[] = []
  const at = (n: ts.Node, why: string) =>
    hits.push(`${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}:${why}`)
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && calleeName(n) === 'stampRedLock') {
      const mode = n.arguments[2]
      if (!mode || !ts.isStringLiteralLike(mode) || !OWNED_MODES.has(mode.text))
        at(n, `stampRedLock mode ${mode ? mode.getText(sf) : '(none)'}`)
    }
    const text = stringText(n)
    if (text !== null) {
      const parent = n.parent
      const argvElement =
        ts.isArrayLiteralExpression(parent) ||
        (ts.isCallExpression(parent) && parent.arguments.includes(n as ts.Expression))
      if (text === BARE_CLEAR && argvElement) at(n, 'bare --clear-red-lock argv')
      if (CLI_REPLACE_RE.test(text)) at(n, 'stamp --mode replace command')
      const execArg = ts.isCallExpression(parent) && EXEC_CALLEE_RE.test(calleeName(parent))
      if (execArg && MERGE_CLI_RE.test(text) && BARE_CLEAR_RE.test(text))
        at(n, 'bare --clear-red-lock command')
      if (text === 'replace' && ts.isArrayLiteralExpression(parent)) {
        const prev = parent.elements[parent.elements.indexOf(n as ts.Expression) - 1]
        if (prev && ts.isStringLiteralLike(prev) && prev.text === '--mode')
          at(n, 'stamp --mode replace argv')
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return hits
}

/** Shell takeover stamps and bare-clear invocations / argv arrays in `src` (`line:reason`). */
function shellTakeovers(src: string): string[] {
  const hits: string[] = []
  src.split('\n').forEach((raw, i) => {
    const line = raw.trimStart()
    if (line.startsWith('#') || /^--clear-red-lock\)/.test(line)) return
    if (CLI_REPLACE_RE.test(line)) hits.push(`${i + 1}:stamp --mode replace`)
    const argv = MERGE_CLI_RE.test(line) || /\w\+?=\(/.test(line)
    if (argv && BARE_CLEAR_RE.test(line)) hits.push(`${i + 1}:bare --clear-red-lock`)
  })
  return hits
}

function shellScripts(rel = 'scripts'): string[] {
  const out: string[] = []
  for (const e of readdirSync(join(ROOT, rel), { withFileTypes: true })) {
    const path = `${rel}/${e.name}`
    if (e.isDirectory()) {
      if (e.name !== 'node_modules') out.push(...shellScripts(path))
    } else if (/\.(sh|bash)$/.test(e.name)) out.push(path)
  }
  return out.sort()
}

test('no script under scripts/ takes over a red lock it does not own (stamp replace / bare clear)', () => {
  const js = scriptFiles(ROOT).filter(f => f !== PRIMITIVE)
  const sh = shellScripts()
  assert.ok(js.includes('scripts/ci-auto-heal.mjs') && sh.includes('scripts/merge-stream.sh'))
  const offenders = [
    ...js.flatMap(f => jsTakeovers(read(f), f).map(h => `${f}:${h}`)),
    ...sh.flatMap(f => shellTakeovers(read(f)).map(h => `${f}:${h}`)),
  ]
  assert.deepEqual(
    offenders,
    [],
    'stamp with create / refresh-own (operator hold: `hold`) and land with --clear-red-lock-if <lockId|none>',
  )
  const ms = read('scripts/merge-stream.sh')
  assert.ok(ms.includes('red_lock_cli stamp --file "$LOCK_FILE" --mode refresh-own'))
  assert.ok(ms.includes('red_lock_cli hold --file "$LOCK_FILE"'))
  assert.ok(read('scripts/ci-auto-heal.mjs').includes("'--clear-red-lock-if', waiveLock"))
})

test('detector: takeover stamps and bare clears are flagged in every shape', () => {
  const jsFlagged = [
    `stampRedLock(lockFile, body, 'replace')`,
    `stampRedLock(lockFile, body, mode)`,
    `const argv = ['scripts/merge-stream.sh', b, '--base', 'main', '--clear-red-lock', '--json']`,
    `exec('bash', ['scripts/merge-stream.sh', b, '--clear-red-lock'])`,
    `spawnSync(process.execPath, [CLI, 'stamp', '--file', f, '--mode', 'replace'])`,
    'execSync(`node scripts/lib/main-red-lock-ownership.mts stamp --file ${f} --mode replace`)',
    'execSync(`bash scripts/merge-stream.sh ${b} --clear-red-lock --json`)',
  ]
  for (const src of jsFlagged) assert.equal(jsTakeovers(src).length, 1, src)
  const jsClean = [
    `stampRedLock(lockFile, body, 'create')`,
    `stampRedLock(lockFile, body, 'refresh-own')`,
    `const argv = ['scripts/merge-stream.sh', b, '--clear-red-lock-if', lock?.token ?? 'none']`,
    `if (a === '--clear-red-lock') o.clearRedLock = true`,
    'log(`BLOCKED_RED_LOCK — fix main, then merge-stream.sh --clear-red-lock`)',
    `const modes = ['create', 'replace']`,
  ]
  for (const src of jsClean) assert.deepEqual(jsTakeovers(src), [], src)
  const shFlagged = [
    '  } | red_lock_cli stamp --file "$LOCK_FILE" --mode replace >/dev/null',
    'bash scripts/merge-stream.sh "$b" --base main --clear-red-lock --json',
    'args+=(--clear-red-lock)',
    'node scripts/merge-batch.mjs "$b" --clear-red-lock --push',
  ]
  for (const line of shFlagged) assert.equal(shellTakeovers(line).length, 1, line)
  const shClean = [
    '  } | red_lock_cli stamp --file "$LOCK_FILE" --mode refresh-own >/dev/null',
    '  | red_lock_cli hold --file "$LOCK_FILE" >/dev/null',
    'bash scripts/merge-stream.sh "$b" --clear-red-lock-if "$id" --json',
    '    --clear-red-lock)',
    '#   scripts/merge-stream.sh --clear-red-lock [--base <ref>]',
    'emit_result "BLOCKED" "false" "main is locked red; fix base and re-run with --clear-red-lock"',
  ]
  for (const line of shClean) assert.deepEqual(shellTakeovers(line), [], line)
})

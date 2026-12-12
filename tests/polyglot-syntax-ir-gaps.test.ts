/**
 * Polyglot syntax IR gaps (hermetic, <5s): PHP `switch` / PHP 8 `match` lower to real if-chains (guards inside arms
 * reach the CFG, never `Opaque`), PHP `require` / `include` (`_once`) operands fold into `imports` (`__DIR__` and
 * `dirname(__FILE__)` concatenations included, nested includes too), and a C# constructor `: base(...)` initializer
 * survives as the leading call of the constructor body. A process that never loaded the runtime pool parses through the
 * client's own bounded standalone isolate (never stalling a call deadline per file), and exits without closing it.
 */
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { createPolyglotSyntaxIndex } from '../src/server/discovery/syntax/index.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
} from '../src/server/discovery/syntax/polyglot-client.ts'
import type {
  Decl,
  Expr,
  ParsedSyntaxFile,
  Stmt,
} from '../src/server/discovery/syntax/polyglot-ir.ts'
import { closeSharedUntrustedComputePool } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

after(async () => {
  await closePolyglotParseClient()
  await closeSharedUntrustedComputePool()
})

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const index = createPolyglotSyntaxIndex(
  createPolyglotLowerFn({ deadlineAtMs: Date.now() + 30_000 }),
)

function parse(rel: string, lines: readonly string[]): ParsedSyntaxFile {
  const file = index.syntaxOf({ rel, realpath: `/repo/${rel}`, text: `${lines.join('\n')}\n` })
  assert.equal(file.kind, 'parsed', JSON.stringify(file))
  assert.ok(file.kind === 'parsed')
  assert.deepEqual(file.errorSpans, [], rel)
  return file
}

function bodyOf(sf: ParsedSyntaxFile, name: string): readonly Stmt[] {
  const find = (decls: readonly Decl[]): Decl | undefined =>
    decls
      .flatMap(d => (d.kind === 'type' ? [d, ...d.members] : [d]))
      .find(d => d.kind === 'function' && d.name === name)
  const fn = find(sf.decls)
  assert.ok(fn?.kind === 'function' && fn.body !== null, `function ${name}`)
  return fn.body
}

const callee = (e: Expr | null): string | null =>
  e?.kind === 'call' && e.callee.kind === 'ident' ? e.callee.name : null
const called = (stmts: readonly Stmt[]): (string | null)[] =>
  stmts.map(s => (s.kind === 'expr' ? callee(s.expr) : s.kind))
/** `left op right` labels of an arm test, `||` alternatives flattened in source order. */
function labels(test: Expr, op: string): string[] {
  if (test.kind === 'binary' && test.op === '||')
    return [...labels(test.left, op), ...labels(test.right, op)]
  assert.ok(test.kind === 'binary' && test.op === op, JSON.stringify(test))
  return [test.right.kind === 'string' ? test.right.value : test.right.kind]
}

test('PHP switch lowers to an if-chain: fallthrough labels joined, break stripped, default is the else', () => {
  const sf = parse('web/admin.php', [
    '<?php',
    'function act() {',
    "  switch ($_GET['action']) {",
    "    case 'purge':",
    "    case 'delete':",
    '      require_admin();',
    '      delete_row();',
    '      break;',
    "    case 'view':",
    '      return show();',
    '    default:',
    '      deny();',
    '  }',
    '}',
  ])
  const [chain, ...rest] = bodyOf(sf, 'act')
  assert.equal(rest.length, 0)
  assert.ok(chain?.kind === 'if', JSON.stringify(chain))
  assert.deepEqual(labels(chain.test, '=='), ['purge', 'delete'])
  const subject = chain.test.kind === 'binary' ? chain.test.left : null
  assert.ok(subject?.kind === 'binary' && subject.left.kind === 'index', JSON.stringify(subject))
  assert.deepEqual(called(chain.then), ['require_admin', 'delete_row'])
  const [view] = chain.otherwise
  assert.ok(view?.kind === 'if')
  assert.deepEqual(labels(view.test, '=='), ['view'])
  assert.deepEqual(called(view.then), ['return'])
  assert.deepEqual(called(view.otherwise), ['deny'])
})

test('PHP 8 match lowers per placement (assign / return / statement); unmatched arms throw', () => {
  const sf = parse('web/op.php', [
    '<?php',
    'function op() {',
    "  $r = match($_POST['op']) {",
    "    'x', 'y' => require_admin(),",
    "    default => throw new Exception('no'),",
    '  };',
    '  match(true) { is_admin() => go(), };',
    "  return match($_GET['k']) { 'a' => 1 };",
    '}',
  ])
  const [assigned, statement, returned] = bodyOf(sf, 'op')
  assert.ok(assigned?.kind === 'if')
  assert.deepEqual(labels(assigned.test, '==='), ['x', 'y'])
  const [assign] = assigned.then
  assert.ok(assign?.kind === 'assign' && callee(assign.value) === 'require_admin')
  assert.deepEqual(called(assigned.otherwise), ['throw'])
  assert.ok(statement?.kind === 'if' && statement.test.kind === 'binary')
  assert.equal(callee(statement.test.right), 'is_admin')
  assert.deepEqual(called(statement.then), ['go'])
  assert.deepEqual(called(statement.otherwise), ['throw'], 'no default arm: UnhandledMatchError')
  assert.ok(returned?.kind === 'if')
  assert.deepEqual(called(returned.then), ['return'])
})

test('PHP switch arms the chain cannot express without duplication stay Opaque (fail closed)', () => {
  const sf = parse('web/fall.php', [
    '<?php',
    'function f($x) {',
    '  switch ($x) {',
    "    case 'a':",
    '      audit();',
    "    case 'b':",
    '      run();',
    '      break;',
    '  }',
    '}',
  ])
  const [only] = bodyOf(sf, 'f')
  assert.ok(
    only?.kind === 'opaque' && only.grammarType === 'switch_statement',
    JSON.stringify(only),
  )
})

test('PHP require / include operands fold into imports (__DIR__, dirname(__FILE__), nested)', () => {
  const sf = parse('web/pages/admin.php', [
    '<?php',
    "require_once(__DIR__ . '/../system/common.php');",
    "include dirname(__FILE__) . '/nav.php';",
    "require 'lib/plain.php';",
    'function page() {',
    "  if (!defined('BOOT')) { include_once dirname(__DIR__) . '/boot.php'; }",
    "  $cfg = require __DIR__ . '/config.php';",
    "  require $dynamic . '/x.php';",
    '}',
  ])
  assert.deepEqual(
    sf.imports.map(i => [i.source, i.alias, i.names.length, i.wildcard]),
    [
      ['__DIR__/../system/common.php', null, 0, false],
      ['__DIR__/nav.php', null, 0, false],
      ['lib/plain.php', null, 0, false],
      ['__DIR__/../boot.php', null, 0, false],
      ['__DIR__/config.php', null, 0, false],
      ["$dynamic.'/x.php'", null, 0, false],
    ],
  )
  assert.equal(sf.imports[0]?.span.startLine, 2)
  assert.equal(sf.imports[3]?.span.startLine, 6)
})

test('C# constructor `: base(...)` / `: this(...)` initializers lead the constructor body', () => {
  const sf = parse('Api/AdminOnlyAttribute.cs', [
    'public class AdminOnlyAttribute : AuthorizeAttribute {',
    '  public AdminOnlyAttribute() : base("Policy") { Order = 1; }',
    '  public AdminOnlyAttribute(int x) : this() { }',
    '  public void Plain() { Run(); }',
    '}',
  ])
  const type = sf.decls[0]
  assert.ok(type?.kind === 'type')
  const ctors = type.members.filter(m => m.kind === 'function' && m.name === 'AdminOnlyAttribute')
  const [first, second] = ctors.map(c => (c.kind === 'function' ? c.body : null))
  const head = first?.[0]
  assert.ok(head?.kind === 'expr' && head.expr.kind === 'call', JSON.stringify(first))
  assert.equal(callee(head.expr), 'base')
  assert.deepEqual(
    head.expr.args.map(a => (a.value.kind === 'string' ? a.value.value : a.value.kind)),
    ['Policy'],
  )
  assert.equal(first?.[1]?.kind, 'assign')
  assert.deepEqual(called(second ?? []), ['this'])
  assert.deepEqual(called(bodyOf(sf, 'Plain')), ['Run'])
})

test('without the runtime pool: calls parse through the standalone isolate; process exits', async t => {
  const url = (rel: string) => JSON.stringify(pathToFileURL(join(repoRoot, rel)).href)
  const script = [
    `const { createPolyglotSyntaxIndex } = await import(${url('src/server/discovery/syntax/index.ts')})`,
    `const { createPolyglotLowerFn, polyglotParseClientStats } = await import(${url('src/server/discovery/syntax/polyglot-client.ts')})`,
    `const index = createPolyglotSyntaxIndex(createPolyglotLowerFn({ deadlineAtMs: Date.now() + 60000 }))`,
    `const text = '<?php switch ($x) { default: f(); }\\n'`,
    `const first = index.syntaxOf({ rel: 'a.php', realpath: '/a.php', text })`,
    `await new Promise(r => setImmediate(r))`,
    `const second = index.syntaxOf({ rel: 'b.php', realpath: '/b.php', text })`,
    `console.log(JSON.stringify({ first, second, stats: polyglotParseClientStats() }))`,
  ].join('\n')
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  // Structural assertions only: a cold wasm start on a loaded host can take seconds, so no wall-clock deadlines. The
  // generous spawn timeout only bounds a hang; exit status 0 proves the unclosed client never pinned process exit.
  const child = await spawnAsync(
    t,
    process.execPath,
    ['--disable-proto=delete', '--input-type=module', '-e', script],
    { cwd: repoRoot, env, timeout: 60_000 },
  )
  assert.equal(child.status, 0, `exits without closing the client: ${child.stderr}`)
  const out = JSON.parse(child.stdout.trim().split('\n').at(-1) ?? '{}') as {
    first: { kind: string }
    second: { kind: string }
    stats: { spawns: number; calls: number; faults: number }
  }
  assert.equal(out.first.kind, 'parsed', JSON.stringify(out.first))
  assert.equal(out.second.kind, 'parsed', JSON.stringify(out.second))
  assert.deepEqual(
    { spawns: out.stats.spawns, calls: out.stats.calls, faults: out.stats.faults },
    { spawns: 1, calls: 2, faults: 0 },
    'the second call reused the attached isolate',
  )
})

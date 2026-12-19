/**
 * Syntax-IR arm exits before an inline guard fail closed (hermetic, <5s; QA cycle 64359e0e9 n2, `inlineGuardDenies`).
 *
 *   (a) Lowering never drops a clause beside a `try` body: a Python `try .. else:` clause runs after the body, `with`
 *       items and Java try-with-resources lower before it (previously the IR silently held none of them).
 *   (b) A non-denying `return` in a loop or `try .. else:` arm before the guard (no conditional-head line, so the deleted
 *       text bypass scan never saw it) means the handler may leave before the guard: it never gates. Recall twins: a
 *       deny-only exit in the loop, an exit-free `else`, a `with` block and a try-with-resources still verify.
 *   (c) Differential: over the fixture guards, every bypass the text scan (`bypassedBefore`) reports is also reported by
 *       the IR primitive (`exitsBefore`) that replaced it in `inlineGuardDenies`: the IR never drops a text-seen exit.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'

import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { bypassedBefore } from '../src/server/discovery/audit/cam-guard-param-bound.ts'
import { exitsBefore, stmtsOf } from '../src/server/discovery/audit/cam-guard-param-bound-ir.ts'
import { repoPolicyContextOf } from '../src/server/discovery/audit/cam-guard-polyglot-linkage.ts'
import { blockLines } from '../src/server/discovery/audit/cam-guard-polyglot-grammar.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
import type { ParsedSyntaxFile } from '../src/server/discovery/syntax/polyglot-ir.ts'

const DENY_PY = ["    if request.user.role != 'admin':", '        abort(403)']
const pyRoute = (name: string, marker: string, pre: readonly string[]): string[] => [
  '',
  `@app.route('/${name}', methods=['POST'])`,
  `def ${name}():`,
  ...pre,
  `${DENY_PY[0]}  # @${marker}`,
  DENY_PY[1]!,
  "    return {'ok': True}",
]
const tryElse = (arm: readonly string[]): string[] => [
  '    try:',
  "        mode = request.args['mode']",
  '    except KeyError:',
  "        mode = 'full'",
  '    else:',
  ...arm,
]
const PY: readonly string[] = [
  'from flask import Flask, request, abort',
  'app = Flask(__name__)',
  ...pyRoute('try_else_exit', 'py-try-else', tryElse(["        return {'preview': True}"])),
  ...pyRoute('loop_exit', 'py-loop', [
    "    for item in request.args.getlist('ids'):",
    "        return {'first': item}",
  ]),
  ...pyRoute('if_exit', 'py-if', [
    "    if request.args.get('mode') == 'preview':",
    "        return {'preview': True}",
  ]),
  ...pyRoute('try_else_plain', 'py-try-else-plain', tryElse(['        mode = mode.lower()'])),
  ...pyRoute('loop_deny', 'py-loop-deny', [
    "    for item in request.args.getlist('ids'):",
    '        if not item:',
    '            abort(403)',
  ]),
  ...pyRoute('with_block', 'py-with', ['    with open(request.path) as fh:', '        fh.read()']),
]

const GO_DENY = [
  '\tif CurrentUser(r).Role != "admin" {',
  '\t\thttp.Error(w, "forbidden", 403)',
  '\t\treturn',
  '\t}',
]
const goHandler = (name: string, marker: string, pre: readonly string[]): string[] => [
  `func ${name}(w http.ResponseWriter, r *http.Request) {`,
  ...pre,
  `${GO_DENY[0]} // @${marker}`,
  ...GO_DENY.slice(1),
  '\tw.WriteHeader(200)',
  '}',
]
const GO: readonly string[] = [
  'package api',
  '',
  ...goHandler('LoopExit', 'go-loop', [
    '\tfor _, id := range r.URL.Query()["id"] {',
    '\t\tw.Write([]byte(id))',
    '\t\treturn',
    '\t}',
  ]),
  ...goHandler('LoopDeny', 'go-loop-deny', [
    '\tfor _, id := range r.URL.Query()["id"] {',
    '\t\tif id == "" {',
    '\t\t\thttp.Error(w, "forbidden", 403)',
    '\t\t\treturn',
    '\t\t}',
    '\t}',
  ]),
]

const JAVA: readonly string[] = [
  'package app;',
  'public class PostController {',
  '  @PostMapping("/posts/{id}")',
  '  public ResponseEntity<?> update(@PathVariable String id, HttpServletRequest req) {',
  '    try (var in = req.getInputStream(); Reader rd = open(in)) {',
  '      rd.read();',
  '    }',
  '    if (!currentUser(req).getRole().equals("admin")) { // @java-resources',
  '      throw new ResponseStatusException(HttpStatus.FORBIDDEN);',
  '    }',
  '    return ResponseEntity.ok().build();',
  '  }',
  '}',
]

const CORPUS: Readonly<Record<string, readonly string[]>> = {
  'app/views.py': PY,
  'api/handlers.go': GO,
  'src/main/java/app/PostController.java': JAVA,
}

const root = mkdtempSync(join(tmpdir(), 'kovo-ir-arm-exit-'))
for (const [rel, lines] of Object.entries(CORPUS)) {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
}
const phase = openPolicySyntaxPhase(root, policySyntaxDeadlineAtMs())
const ctx = repoPolicyContextOf(root, phase.source)
after(() => {
  phase.close()
  rmSync(root, { recursive: true, force: true })
})

const siteOf = (marker: string): { rel: string; lines: readonly string[]; line: number } => {
  for (const [rel, lines] of Object.entries(CORPUS)) {
    const at = lines.findIndex(l => l.endsWith(`@${marker}`))
    if (at >= 0) return { rel, lines, line: at + 1 }
  }
  throw new Error(`no marker ${marker}`)
}
const irOf = (rel: string): ParsedSyntaxFile => {
  const sf = ctx.irOf(rel, CORPUS[rel]!)
  assert.ok(sf, `${rel} must parse`)
  return sf
}
const verify = (marker: string) => {
  const { rel, line } = siteOf(marker)
  return verifyCamGuardAnchor(
    root,
    { anchor: `${rel}:${line}`, operationKey: 'GET /api/lists', scope: 'sibling' },
    { policyContext: () => ctx },
  )
}
const rejects = (marker: string): void => {
  const v = verify(marker)
  assert.equal(v.verified, false, `${marker}: ${JSON.stringify(v)}`)
}
const verifies = (marker: string): void => {
  const v = verify(marker)
  assert.ok(v.verified, `${marker}: ${JSON.stringify(v)}`)
  assert.equal(v.requiredRole, 'admin', marker)
}

describe('(a) lowering keeps every clause beside a try / with body', () => {
  it('a Python `try .. else:` clause lowers into the IR (its return is visible)', () => {
    const sf = irOf('app/views.py')
    const { line } = siteOf('py-try-else')
    const ret = stmtsOf(sf).filter(s => s.kind === 'return' && s.span.startLine === line - 1)
    assert.equal(ret.length, 1, 'the `else:` return must be an IR statement')
  })

  it('`with` items and Java try-with-resources lower to plain statements, not dropped or Opaque', () => {
    const py = stmtsOf(irOf('app/views.py'))
    const withLine = siteOf('py-with').line - 2
    assert.ok(py.some(s => s.kind === 'expr' && s.span.startLine === withLine))
    const java = stmtsOf(irOf('src/main/java/app/PostController.java'))
    const resources = java.filter(s => s.span.startLine === 5 && s.kind !== 'try')
    assert.deepEqual(
      resources.map(s => s.kind),
      ['assign', 'assign'],
    )
  })
})

describe('(b) a non-denying arm exit before the inline guard never gates', () => {
  it('a loop or `try .. else:` return before the guard rejects (Python / Go)', () => {
    for (const m of ['py-try-else', 'py-loop', 'py-if', 'go-loop']) rejects(m)
  })

  it('recall twins: deny-only loop exits, an exit-free else, with and try-with-resources verify', () => {
    for (const m of [
      'py-try-else-plain',
      'py-loop-deny',
      'py-with',
      'go-loop-deny',
      'java-resources',
    ])
      verifies(m)
  })
})

describe('(c) differential: the IR exit scan covers every text-detected bypass', () => {
  const markers = [
    'py-try-else',
    'py-loop',
    'py-if',
    'py-try-else-plain',
    'py-loop-deny',
    'py-with',
    'go-loop',
    'go-loop-deny',
  ]
  const textBypass = (marker: string): boolean => {
    const { lines, line } = siteOf(marker)
    const decl = lines.slice(0, line).findLastIndex(l => /^(?:def|func) /.test(l)) + 1
    return bypassedBefore(lines, blockLines(lines, decl), line)
  }
  const irBypass = (marker: string): boolean => {
    const { rel, line } = siteOf(marker)
    return exitsBefore(irOf(rel), line)
  }

  it('the text scan is non-vacuous (sees the `if` bypass) and the IR scan sees strictly more', () => {
    assert.equal(textBypass('py-if'), true)
    assert.equal(irBypass('py-if'), true)
    for (const m of ['py-try-else', 'py-loop', 'go-loop']) {
      assert.equal(textBypass(m), false, `${m}: the deleted text scan misses this exit`)
      assert.equal(irBypass(m), true, `${m}: the IR scan must see it`)
    }
  })

  it('every text bypass is an IR bypass; the deny-only and exit-free twins are neither', () => {
    for (const m of markers)
      if (textBypass(m)) assert.equal(irBypass(m), true, `${m}: IR dropped a text bypass`)
    for (const m of ['py-try-else-plain', 'py-loop-deny', 'py-with', 'go-loop-deny'])
      assert.equal(irBypass(m), false, m)
  })
})

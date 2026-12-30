/**
 * `LEXICAL_SPAN_LIVENESS` (the AST-free Tier 2 citation liveness grammar): per-line flags over full-line comments,
 * `"""` / `'''` docstrings, backtick templates, mid-line comments, every grammar's comment opener and prose documents.
 * `GOLDEN` pins those flags (`1` = live line). A line is live only when a letter or digit of code survives the masking:
 * comment and docstring delimiters are blanked with their body, a statement-level string literal is a docstring, and a
 * punctuation-only line is never evidence. Its module graph is parser-free.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { join } from 'node:path'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'

const CASES: ReadonlyArray<readonly [string, string]> = [
  [
    'src/a.ts',
    '// header\nexport function guard(user) {\n  /* inline */ return user.role === "admin"\n}\n',
  ],
  ['src/b.ts', '/*\n * block\n */\nconst x = 1 // trailing\n\n  // indented\n'],
  [
    'src/c.ts',
    'const t = `\n// not a comment\n# nor this\n`\nconst s = "// str" + \'/* str */\'\n',
  ],
  [
    'app/views.py',
    '"""\nModule docstring\nwith lines\n"""\ndef view(request):\n    # comment\n    return ok\n',
  ],
  ['app/models.py', "x = '''\ninner\n'''\ny = 2\n#bare\n#\n#!shebang\n"],
  ['lib/guard.rb', '# frozen\nclass G\n  def call; end\nend\n'],
  ['src/Main.java', '@PreAuthorize("hasRole(\'ADMIN\')")\npublic void del() {}\n// c\n'],
  ['db/grants.sql', '-- grant\nGRANT SELECT ON t TO r;\n'],
  ['web/page.html', '<!-- note -->\n<div></div>\n'],
  ['src/lib.rs', '#[derive(Debug)]\nstruct S;\n#include\n'],
  ['src/unterminated.ts', 'const a = 1\n/* never closed\nconst b = 2\n'],
  ['src/escapes.py', 'a = """x\\"""\n"""\nb = 1\n'],
  ['src/crlf.ts', '// c\r\nconst a = 1\r\n\r\n'],
  ['src/empty.ts', ''],
  ['README.md', '# Title\n\n```ts\nconst x = 1\n```\n'],
  ['docs/NOTES.TXT', 'plain prose\n'],
  ['docs/guide.rst', 'Guide\n=====\n'],
  ['docs/spec.adoc', '= Spec\n'],
  ['docs/page.mdx', 'export const meta = {}\n'],
  ['src/surrogate.ts', 'const e = "\uD83D"\n// \uDE00 lone\nconst f = 1\n'],
]

/** The liveness flags per case (same order as `CASES`). */
const GOLDEN: ReadonlyArray<readonly [string, string]> = [
  ['src/a.ts', '01100'],
  ['src/b.ts', '0001000'],
  ['src/c.ts', '100010'],
  ['app/views.py', '00001010'],
  ['app/models.py', '10010000'],
  ['lib/guard.rb', '01110'],
  ['src/Main.java', '1100'],
  ['db/grants.sql', '010'],
  ['web/page.html', '010'],
  ['src/lib.rs', '1100'],
  ['src/unterminated.ts', '1000'],
  ['src/escapes.py', '1010'],
  ['src/crlf.ts', '0100'],
  ['src/empty.ts', '0'],
  ['README.md', '000000'],
  ['docs/NOTES.TXT', '00'],
  ['docs/guide.rst', '000'],
  ['docs/spec.adoc', '00'],
  ['docs/page.mdx', '00'],
  ['src/surrogate.ts', '1010'],
]

describe('LEXICAL_SPAN_LIVENESS goldens', () => {
  it('pins one golden per case', () => {
    assert.deepEqual(
      GOLDEN.map(([path]) => path),
      CASES.map(([path]) => path),
    )
  })

  CASES.forEach(([path, text], i) => {
    it(`pins the live lines of ${path}`, () => {
      const flags = LEXICAL_SPAN_LIVENESS.liveLines(path, text).map(live => (live ? '1' : '0'))
      assert.equal(flags.join(''), GOLDEN[i]![1])
    })
  })

  it('masks comments and docstring interiors, delimiters included, and keeps live code', () => {
    const flags = LEXICAL_SPAN_LIVENESS.liveLines('app/views.py', CASES[3]![1])
    assert.deepEqual(flags, [false, false, false, false, true, false, true, false])
  })

  const live = (path: string, text: string) =>
    LEXICAL_SPAN_LIVENESS.liveLines(path, text).map(Number).join('')

  it('reads a Rust attribute as code; every other `#` line keeps its reading', () => {
    const rust = [
      '#![allow(dead_code)]',
      '  #[protect("ROLE_ADMIN")]',
      'fn f() {}',
      '// #[protect("X")]',
      '/*',
      '#[protect("Y")]',
      '*/',
      '# note',
    ].join('\n')
    assert.equal(live('src/lib.rs', rust), '11100000')
    assert.equal(live('src/LIB.RS', '#[protect("ROLE_ADMIN")]'), '1')
    assert.equal(live('app/a.py', '#[note]\nx = 1'), '01')
    assert.equal(live('src/a.php', "# comment\n#[IsGranted('A')]\n// #[attr]\nf();"), '0001')
    for (const path of ['a.rb', 'a.sh', 'a.yml'])
      assert.equal(live(path, '#[note]\n#![note]'), '00')
  })

  it('reads a wrapped string operand as code and a standalone string as prose', () => {
    assert.equal(live('src/a.ts', "authorize(\n  user,\n  'project:delete'\n)"), '1110')
    assert.equal(live('src/a.ts', "authorize(\n  user, // who\n  'project:delete'\n)"), '1110')
    assert.equal(live('src/a.ts', "const action =\n  'project:delete';"), '11')
    assert.equal(
      live('src/a.ts', "'use strict'\nfunction f() {\n  'use strict';\n  g()\n}"),
      '01010',
    )
    const py = `def f(user):\n    "Only owners may call this."\n    return 1\n'One line.'\n"""Block."""`
    assert.equal(live('app/a.py', py), '10100')
  })

  it('imports no parser, AST, or audit module', () => {
    const src = readFileSync(
      join(import.meta.dirname, '..', 'src/server/verify/policy-corroboration/lexical-liveness.ts'),
      'utf8',
    )
    const specifiers = [...src.matchAll(/^import[^'"]*['"]([^'"]+)['"]/gm)].map(m => m[1])
    assert.deepEqual(specifiers, ['node:path', './span-attestor.ts'])
    assert.ok(!src.includes('discovery/audit') && !src.includes('typescript-v6'))
  })
})

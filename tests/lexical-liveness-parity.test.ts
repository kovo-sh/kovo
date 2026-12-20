/**
 * `LEXICAL_SPAN_LIVENESS` (the AST-free Tier 2 citation liveness grammar) is byte-for-byte the retired
 * `discovery/audit/dead-code-liveness.ts` `DEAD_CODE_LIVENESS`, whose scan was the shared mask's lexical branch
 * (`maskDeadCode(text, 'lexical')`): same per-line flags over full-line comments, `"""` / `'''` docstrings, backtick
 * templates, mid-line comments, every grammar's comment opener and prose documents. Its module graph is parser-free.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { extname, join } from 'node:path'
import { maskDeadCode } from '../src/server/discovery/audit/dead-code-mask.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'

/** The retired `DEAD_CODE_LIVENESS` verbatim: prose extensions all-dead, the shared lexical mask, any comment opener. */
const PROSE = new Set(['.md', '.markdown', '.mdx', '.txt', '.rst', '.adoc', '.asciidoc'])
const opensAnyGrammarComment = (body: string): boolean => {
  const [a, b] = [body[0], body[1]]
  return (
    a === '#' ||
    (a === '-' && b === '-') ||
    (a === '/' && (b === '/' || b === '*')) ||
    body.startsWith('<!--')
  )
}
const DEAD_CODE_LIVENESS = {
  liveLines: (path: string, text: string): readonly boolean[] => {
    const lines = text.split('\n')
    if (PROSE.has(extname(path).toLowerCase())) return lines.map(() => false)
    const masked = maskDeadCode(text, 'lexical').split('\n')
    return lines.map(
      (line, i) => (masked[i] ?? '').trim() !== '' && !opensAnyGrammarComment(line.trimStart()),
    )
  },
}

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

describe('LEXICAL_SPAN_LIVENESS parity', () => {
  for (const [path, text] of CASES) {
    it(`matches DEAD_CODE_LIVENESS on ${path}`, () => {
      assert.deepEqual(
        LEXICAL_SPAN_LIVENESS.liveLines(path, text),
        DEAD_CODE_LIVENESS.liveLines(path, text),
      )
    })
  }

  it('masks comments and docstring interiors, keeps live code and quote lines', () => {
    const flags = LEXICAL_SPAN_LIVENESS.liveLines('app/views.py', CASES[3]![1])
    assert.deepEqual(flags, [true, false, false, true, true, false, true, false])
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

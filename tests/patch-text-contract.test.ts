/**
 * `PatchText` is the one remediation line model (council c76 M7): CRLF / LF / no-final-newline variants of the same
 * text agree across diff building, focused-context rendering and Gate-1 validation, while the raw `fixBefore`
 * admission check and the exported diff bytes stay exactly as before.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { lineAtOffset, patchText } from '../src/server/remediation/patch-text.ts'
import {
  buildUnifiedDiffFromSnippet,
  isFixAfterInChangedHunks,
} from '../src/server/remediation/patch-workflow-git.ts'
import { extractFocusedFileContext } from '../src/server/remediation/patch-workflow.ts'
import { verifyPatchApplicability } from '../src/server/remediation/patch-workflow-validate.ts'
import { hostParsedRepoRelPath } from '../src/server/remediation/patch-workflow-types.ts'
import { parseUnifiedDiff } from '../src/server/unified-diff.ts'

const crlf = (s: string): string => s.replaceAll('\n', '\r\n')

function tempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-patch-text-${prefix}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('patchText folds CRLF once and drops the terminal LF structurally', () => {
  const cases: ReadonlyArray<readonly [string, readonly string[], boolean]> = [
    ['', [], false],
    ['a', ['a'], false],
    ['a\n', ['a'], true],
    ['a\r\n', ['a'], true],
    ['\n', [''], true],
    ['a\n\n', ['a', ''], true],
    ['a\r\nb', ['a', 'b'], false],
    ['a\rb\n', ['a\rb'], true],
  ]
  for (const [raw, lines, endsWithLf] of cases) {
    const text = patchText(raw)
    assert.equal(text.raw, raw)
    assert.equal(text.lf, raw.replaceAll('\r\n', '\n'))
    assert.deepEqual(text.lines, lines, JSON.stringify(raw))
    assert.equal(text.endsWithLf, endsWithLf, JSON.stringify(raw))
  }
})

test('lineAtOffset counts line feeds strictly before the offset', () => {
  const text = patchText('ab\r\n\ncd\nef')
  for (let off = 0; off <= text.lf.length; off += 1)
    assert.equal(lineAtOffset(text, off), text.lf.slice(0, off).split('\n').length, `offset ${off}`)
})

const ORIGINAL = 'const a = 1\nfunction f() {\n  return a\n}\nconst b = 2\n'

test('diff building: CRLF and LF originals and snippets produce byte-identical diffs', () => {
  const lf = buildUnifiedDiffFromSnippet('src/f.ts', ORIGINAL, '  return a\n', '  return a + 1\n')
  assert.deepEqual(lf, {
    diff: [
      '--- a/src/f.ts',
      '+++ b/src/f.ts',
      '@@ -1,5 +1,5 @@',
      ' const a = 1',
      ' function f() {',
      '-  return a',
      '+  return a + 1',
      ' }',
      ' const b = 2',
      '',
    ].join('\n'),
    startLine: 3,
    endLine: 3,
  })
  const variants = [
    buildUnifiedDiffFromSnippet('src/f.ts', crlf(ORIGINAL), '  return a\n', '  return a + 1\n'),
    buildUnifiedDiffFromSnippet(
      'src/f.ts',
      crlf(ORIGINAL),
      crlf('  return a\n'),
      crlf('  return a + 1\n'),
    ),
    buildUnifiedDiffFromSnippet(
      'src/f.ts',
      ORIGINAL,
      crlf('  return a\n'),
      crlf('  return a + 1\n'),
    ),
  ]
  for (const v of variants) assert.deepEqual(v, lf)
})

test('diff building: no-final-newline originals (LF or CRLF) build the same hunk', () => {
  const noFinal = ORIGINAL.slice(0, -1)
  for (const original of [noFinal, crlf(noFinal)]) {
    const built = buildUnifiedDiffFromSnippet('src/f.ts', original, 'const b = 2', 'const b = 3')
    assert.equal(built.startLine, 5)
    assert.equal(built.endLine, 5)
    assert.ok(built.diff.endsWith('@@ -3,3 +3,3 @@\n   return a\n }\n-const b = 2\n+const b = 3\n'))
  }
})

test('diff building: hintStartLine disambiguates repeated snippets identically under CRLF', () => {
  const repeated = 'x()\ny()\nx()\ny()\n'
  for (const original of [repeated, crlf(repeated)]) {
    const built = buildUnifiedDiffFromSnippet('src/r.ts', original, 'x()', 'z()', 3)
    assert.equal(built.startLine, 3)
    assert.equal(built.endLine, 3)
    assert.match(built.diff, /\n-x\(\)\n\+z\(\)\n/)
  }
})

test('changed-hunk check agrees for CRLF and LF snippet variants', () => {
  const built = buildUnifiedDiffFromSnippet(
    'src/f.ts',
    ORIGINAL,
    '  return a\n',
    '  return a + 1\n',
  )
  const parsed = parseUnifiedDiff(built.diff)
  const rel = hostParsedRepoRelPath('src/f.ts')
  const patched = ORIGINAL.replace('  return a\n', '  return a + 1\n')
  for (const conv of [(s: string) => s, crlf]) {
    assert.equal(
      isFixAfterInChangedHunks(
        parsed,
        rel,
        patchText(conv(patched)),
        patchText(conv('  return a\n')),
        patchText(conv('  return a + 1\n')),
      ),
      true,
    )
    assert.equal(
      isFixAfterInChangedHunks(
        parsed,
        rel,
        patchText(conv(patched)),
        patchText(conv('  return a\n')),
        patchText(conv('  return b\n')),
      ),
      false,
    )
  }
})

test('context rendering: CRLF and LF files render the same rows; the LF-terminated row stays addressable', t => {
  const dir = tempDir(t, 'ctx')
  const body = Array.from({ length: 40 }, (_, i) => `const v${i + 1} = ${i + 1}`).join('\n')
  const files: ReadonlyArray<readonly [string, string, number]> = [
    ['lf.ts', `${body}\n`, 41],
    ['crlf.ts', crlf(`${body}\n`), 41],
    ['nofinal.ts', body, 40],
    ['nofinal-crlf.ts', crlf(body), 40],
    ['empty.ts', '', 1],
  ]
  for (const [name, content, totalLines] of files) {
    writeFileSync(join(dir, name), content)
    const whole = extractFocusedFileContext(dir, name, [])
    assert.equal(whole.totalLines, totalLines, name)
    assert.equal(whole.content, content, `${name}: a fitting file is returned verbatim`)
    assert.deepEqual(whole.includedRanges, [[1, totalLines]], name)
  }
  const render = (name: string) =>
    extractFocusedFileContext(dir, name, [{ startLine: 20 }], 400).content
  assert.equal(render('crlf.ts'), render('lf.ts'))
  assert.equal(render('nofinal-crlf.ts'), render('nofinal.ts'))
  assert.ok(!(render('lf.ts') ?? '').includes('\r'), 'rendered rows never carry a CR')
})

async function gate1(t: { after: (fn: () => void) => void }, original: string, fixBefore: string) {
  const repoRoot = tempDir(t, 'repo')
  writeFileSync(join(repoRoot, 'a.json'), original)
  return verifyPatchApplicability({
    registryPolicy: 'offline_only',
    repoRoot,
    repo: 'svc',
    diff: buildUnifiedDiffFromSnippet('a.json', original, '"a": 1', '"a": 2').diff,
    fixBefore,
    fixAfter: '"a": 2',
    codeLocations: [{ repo: 'svc', file: 'a.json', startLine: 2, endLine: 2 }],
  })
}

test('validation: CRLF and LF citations agree; the fixBefore admission check stays raw', async t => {
  const json = '{\n"a": 1\n}\n'
  const lf = await gate1(t, json, '"a": 1')
  assert.equal(lf.applicable, true)
  assert.equal(lf.fixAppliedToCitedFile, true)
  const crlfRes = await gate1(t, crlf(json), '"a": 1')
  assert.equal(crlfRes.fixAppliedToCitedFile, lf.fixAppliedToCitedFile)
  assert.equal(crlfRes.applicable, lf.applicable)
  // A multi-line LF snippet is not verbatim in a CRLF file: the admission check never reads the LF view.
  const raw = await gate1(t, crlf(json), '{\n"a": 1')
  assert.equal(raw.applicable, false)
  assert.equal(raw.error, 'fixBefore does not match a.json verbatim.')
})

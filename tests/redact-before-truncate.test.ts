/**
 * Redact-before-truncate invariant for the GitHub repo sync pipeline: slicing text before exact-value
 * redaction can split a secret so the matcher no longer recognizes the partial and it leaks.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript'
import { redact, redactExactValues } from '../src/server/redact.ts'
import {
  redactCappedText,
  redactThenTruncate,
} from '../src/server/remediation/github-repo-sync-git.ts'

const SECRET = 'ghp_Zq7Lm3Xv9Rt2Wk8Np4Hs6Jd1Fc5Yb0Ga2Ue'
const SECRETS = [{ value: SECRET, placeholder: '[redacted]' }]
const TEXT = `{"name":"app","registry":"https://npm.example","authToken":"${SECRET}","tail":"${'x'.repeat(24)}"}`

function leakedFragment(out: string): string | null {
  for (let len = 4; len <= SECRET.length; len += 1) {
    for (let i = 0; i + len <= SECRET.length; i += 1) {
      const frag = SECRET.slice(i, i + len)
      if (out.includes(frag)) return frag
    }
  }
  return null
}

test('redact-then-truncate never emits a partial secret at any cut position', () => {
  for (const redactFn of [redact, redactExactValues]) {
    for (let cut = 0; cut <= TEXT.length; cut += 1) {
      const { content, truncated } = redactThenTruncate(TEXT, SECRETS, cut, redactFn)
      assert.equal(leakedFragment(content), null, `cut=${cut}`)
      assert.ok(content.length <= cut)
      assert.equal(truncated, redactFn(TEXT, SECRETS).length > cut)
    }
  }
})

test('memory-capped text drops a split secret prefix after redaction at any cut position', () => {
  for (const redactFn of [redact, redactExactValues]) {
    for (let cut = 0; cut <= TEXT.length; cut += 1) {
      const capped = TEXT.slice(0, cut)
      const out = redactCappedText(capped, SECRETS, cut < TEXT.length, redactFn)
      assert.equal(leakedFragment(out), null, `cut=${cut}`)
    }
  }
  // Secret-free text and uncapped text keep their content.
  assert.equal(redactCappedText('plain stderr line', SECRETS, true), 'plain stderr line')
  assert.equal(
    redactCappedText(TEXT, SECRETS, false, redactExactValues),
    redactExactValues(TEXT, SECRETS),
  )
})

test('memory-capped text drops a split secret prefix followed by a split multi-byte char', () => {
  const multi = Buffer.from(`prefix ${SECRET.slice(0, 12)}é`, 'utf8')
  const capped = multi.subarray(0, multi.length - 1).toString('utf8')
  assert.equal(redactCappedText(capped, SECRETS, true, redactExactValues), 'prefix ')
})

test('repo sync sources never redact an already-sliced argument', () => {
  const files = [
    'src/server/remediation/github-repo-sync-git.ts',
    'src/server/remediation/github-repo-sync-clone.ts',
    'src/server/remediation/github-repo-sync-workspace.ts',
    'src/server/remediation/github-repo-sync-walk.ts',
  ]
  const redactors = new Set(['redact', 'redactExactValues'])
  const truncators = new Set(['slice', 'substring', 'subarray'])
  const offenders: string[] = []
  for (const file of files) {
    const sf = ts.createSourceFile(
      file,
      readFileSync(new URL(`../${file}`, import.meta.url), 'utf8'),
      ts.ScriptTarget.Latest,
      true,
    )
    const containsTruncation = (node: ts.Node): boolean =>
      (ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        truncators.has(node.expression.name.text)) ||
      (!ts.isFunctionLike(node) && ts.forEachChild(node, containsTruncation) === true)
    const visit = (node: ts.Node): void => {
      const arg =
        ts.isCallExpression(node) &&
        ts.isIdentifier(node.expression) &&
        redactors.has(node.expression.text)
          ? node.arguments[0]
          : undefined
      if (arg && containsTruncation(arg)) {
        offenders.push(`${file}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}`)
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }
  assert.deepEqual(offenders, [], 'redaction input must never be an already-truncated slice')
})

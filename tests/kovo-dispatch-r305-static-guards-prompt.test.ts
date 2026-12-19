import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const repoRoot = fileURLToPath(new URL('../', import.meta.url))
const reviewScript = new URL('../scripts/lib/kovo-dispatch-kernel-review.mjs', import.meta.url)
const { buildKernelReviewPrompt } = await import(reviewScript.href)
const inputs = {
  stream: 'contract-review',
  branch: 'agents/contract-review',
  kernelFiles: [
    'src/server/kernel/oracles/example.ts',
    'src/server/kernel/support/example-port.ts',
  ],
  fixesTrailers: ['R3-05'],
}

test('review brief lists CI guards and focuses the reviewer on semantic false positives', t => {
  const worktree = mkdtempSync(join(tmpdir(), 'kovo-static-guards-'))
  t.after(() => rmSync(worktree, { recursive: true, force: true }))
  const prompt = buildKernelReviewPrompt({ ...inputs, worktree })
  assert.equal(buildKernelReviewPrompt(inputs), prompt)
  const heading = '## Verified static guards'
  assert.equal(prompt.split(heading).length, 2)
  assert.deepEqual(prompt.slice(prompt.indexOf(heading)).split('\n').slice(0, 5), [
    heading,
    '- `tsc --noEmit`',
    '- `scripts/check-kernel-evidence-firewall.ts`',
    '- `scripts/check-layer-boundaries.ts`',
    '- `scripts/check-unwired.ts`',
  ])
  assert.doesNotMatch(prompt, /check-lossless-binding-firewall/)
  assert.match(prompt, /CI already machine-checks these syntactic and firewall invariants/)
  assert.match(
    prompt,
    /0%-FP bypasses, cross-arm causality and ordering, and clean-twin counterexamples/,
  )
  assert.match(prompt, /All requirements below apply\.\n\n## Required/)

  mkdirSync(join(worktree, 'scripts'))
  writeFileSync(join(worktree, 'scripts/check-lossless-binding-firewall.ts'), '')
  const withLosslessBinding = buildKernelReviewPrompt({ ...inputs, worktree })
  assert.equal(
    withLosslessBinding.replace('- `scripts/check-lossless-binding-firewall.ts`\n', ''),
    prompt,
  )
  assert.match(withLosslessBinding, /^- `scripts\/check-lossless-binding-firewall\.ts`$/m)
})

test('review brief still requires the complete audit, a rejecting FP pin, and a validated verdict', () => {
  const prompt = buildKernelReviewPrompt(inputs)
  assert.match(prompt, /INDEPENDENT fresh-session reviewer \(`claude-opus-5-5`\)/)
  assert.match(prompt, /git diff main\.\.\.HEAD` \(read it in full/)
  assert.match(prompt, /Binding oracle spec: `src\/server\/oracle-spec\.ts`/)
  assert.match(
    prompt,
    /Audit ALL 2 numbered files above against the oracle spec, implementation AND interface\/type-only/,
  )
  assert.match(
    prompt,
    /Author >= 1 rejecting bypass-variant case `tests\/parity\/corpus\/<case-id>\.json`/,
  )
  assert.match(prompt, /`"side": "fp"` and `"expected": \{ "confirmed": false \}`/)
  assert.match(
    prompt,
    /Pin its rejecter signature in `tests\/parity\/pin-signatures\/<case-id>\.json`/,
  )
  assert.match(prompt, /`node scripts\/check-kernel-review\.ts --base main` must pass/)
  assert.match(prompt, /tests for the touched oracle\(s\) and `npx tsc --noEmit --incremental/)
  assert.match(
    prompt,
    /End your final message with ONE single-line verdict: `KERNEL_REVIEW_VERDICT/,
  )
  assert.match(prompt, /the host validates your committed pin/)
  assert.match(prompt, /`Reviewed-by: claude-opus-5-5 <case-id>`/)
  assert.match(prompt, /`Author-model: claude-opus-5-5`/)
  assert.match(prompt, /`Fixes: R3-05`/)
  assert.match(prompt, /commit NO `Reviewed-by:` trailer, end with a `"reject"`/)
  assert.match(prompt, /make the FIRST line of your final message exactly `KERNEL_REVIEW_REJECT`/)
  assert.match(prompt, /fails the job closed and never merges it/)
})

test('train-parity CLI still checks the range end to end', () => {
  const result = spawnSync(
    process.execPath,
    [
      fileURLToPath(reviewScript),
      'train-parity',
      '--root',
      repoRoot,
      '--base',
      'HEAD',
      '--special',
      '',
    ],
    { encoding: 'utf8' },
  )
  assert.ifError(result.error)
  assert.equal(result.status, 0, result.stdout + result.stderr)
  assert.deepEqual(JSON.parse(result.stdout), { ok: true, note: '', special: [] })
})

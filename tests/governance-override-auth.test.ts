/**
 * Governance override authentication (bls-05 K-03, bls-08 A-9; `scripts/lib/override-attestation.ts`).
 *
 * - `Expedited-kernel-fix:` skips R3-05 review only from a commit with a trusted signature (git `%G?` = `G`) whose
 *   signer is the trailer's operator: real SSH-signed commits in a temp repo, spawning `check-kernel-review.ts`.
 * - `Kernel-gate-override:` needs a concrete `Reviewed-by:` citing an FP corpus case in the same commit's trailers.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { evaluateParityGate } from '../scripts/check-contract-change.ts'
import { parseExpeditedOverrideTrailer } from '../scripts/lib/kernel-post-review.ts'
import {
  authenticateExpeditedOverride,
  gateOverrideReviewFailures,
  type ExpeditedSignatureAttestation,
} from '../scripts/lib/override-attestation.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CHECK_KERNEL_REVIEW_TS = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const KERNEL_FILE = 'src/server/oracle-invariants.ts'
const OPERATOR = 'operator:secops'

function tempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function attestation(
  status: string,
  signer: string,
  operatorId = OPERATOR,
): ExpeditedSignatureAttestation {
  const trailer = parseExpeditedOverrideTrailer(
    `fix\n\nExpedited-kernel-fix: ${operatorId} critical auth hotfix`,
  ).valid
  assert.ok(trailer)
  return { commit: 'c0ffee'.repeat(7).slice(0, 40), trailer, status, signer }
}

test('authenticateExpeditedOverride accepts only a trusted signature by the named operator', () => {
  const ok = authenticateExpeditedOverride([attestation('G', OPERATOR)])
  assert.equal(ok.ok, true)
  if (ok.ok) assert.deepEqual([ok.override.operatorId, ok.override.signer], [OPERATOR, OPERATOR])
  // OpenPGP `Name <email>` UID: the operator id may name the e-mail.
  assert.equal(
    authenticateExpeditedOverride([
      attestation('G', 'Sec Ops <secops@example.invalid>', 'secops@example.invalid'),
    ]).ok,
    true,
  )

  for (const [label, list] of [
    ['no signed commit', []],
    ['untrusted key (U)', [attestation('U', '')]],
    ['unsigned (N)', [attestation('N', '')]],
    ['bad signature (B)', [attestation('B', OPERATOR)]],
    ['signer is another operator', [attestation('G', 'operator:alice')]],
    ['substring is not a match', [attestation('G', 'operator:secops-bot')]],
  ] as const) {
    const res = authenticateExpeditedOverride(list)
    assert.equal(res.ok, false, label)
  }
})

function initSigningRepo(t: { after: (fn: () => void) => void }) {
  const dir = tempDir(t, 'override-auth-')
  const keys = join(dir, 'keys')
  mkdirSync(keys)
  for (const name of ['operator', 'alice', 'rogue']) {
    execFileSync('ssh-keygen', [
      '-q',
      '-t',
      'ed25519',
      '-N',
      '',
      '-C',
      name,
      '-f',
      join(keys, name),
    ])
  }
  // The host trust store is the operator allowlist: `rogue` is deliberately absent.
  const pub = (name: string) => readFileSync(join(keys, `${name}.pub`), 'utf8').trim()
  writeFileSync(
    join(keys, 'allowed_signers'),
    `${OPERATOR} namespaces="git" ${pub('operator')}\noperator:alice namespaces="git" ${pub('alice')}\n`,
  )
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'src/server'), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', args, {
      cwd: repo,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'override-auth@example.invalid')
  git('config', 'user.name', 'Override Auth Tester')
  git('config', 'gpg.format', 'ssh')
  git('config', 'gpg.ssh.allowedSignersFile', join(keys, 'allowed_signers'))
  git('config', 'commit.gpgsign', 'false')
  writeFileSync(join(repo, KERNEL_FILE), 'export const v = 0\n')
  git('add', '.')
  git('commit', '-q', '-m', 'init')
  let n = 0
  const commitKernelEdit = (message: string, signer: 'operator' | 'alice' | 'rogue' | null) => {
    n += 1
    writeFileSync(join(repo, KERNEL_FILE), `export const v = ${n}\n`)
    const sign = signer ? ['-c', `user.signingkey=${join(keys, signer)}`] : []
    execFileSync('git', [...sign, 'commit', '-q', '-a', ...(signer ? ['-S'] : []), '-m', message], {
      cwd: repo,
      stdio: 'ignore',
    })
  }
  const cli = () => {
    const res = spawnSync(
      process.execPath,
      [CHECK_KERNEL_REVIEW_TS, '--root', repo, '--base', 'HEAD~1', '--json'],
      {
        encoding: 'utf8',
        timeout: 30_000,
      },
    )
    const out = JSON.parse(res.stdout) as {
      ok: boolean
      expeditedOverride: { operatorId: string; signer: string } | null
      violations: string[]
    }
    return { status: res.status, out }
  }
  return { commitKernelEdit, cli }
}

test('check-kernel-review CLI: Expedited-kernel-fix passes only from a commit signed by the allowlisted named operator', t => {
  const { commitKernelEdit, cli } = initSigningRepo(t)
  const msg = `fix(oracle): hotfix\n\nExpedited-kernel-fix: ${OPERATOR} critical production auth hotfix`

  commitKernelEdit(msg, 'operator')
  const signed = cli()
  assert.equal(signed.status, 0, signed.out.violations.join('; '))
  assert.deepEqual(
    [signed.out.expeditedOverride?.operatorId, signed.out.expeditedOverride?.signer],
    [OPERATOR, OPERATOR],
  )

  for (const [label, signer] of [
    ['unsigned', null],
    ['key outside the allowlist (%G? = U)', 'rogue'],
    ['allowlisted signer impersonating another operator', 'alice'],
  ] as const) {
    commitKernelEdit(msg, signer)
    const res = cli()
    assert.equal(res.status, 1, label)
    assert.equal(res.out.expeditedOverride, null, label)
    assert.ok(
      res.out.violations.some(v => v.startsWith('Unauthenticated "Expedited-kernel-fix:')),
      `${label}: ${res.out.violations.join('; ')}`,
    )
  }
})

const OVERRIDE_DIFF = [
  `diff --git a/${KERNEL_FILE} b/${KERNEL_FILE}`,
  `--- a/${KERNEL_FILE}`,
  `+++ b/${KERNEL_FILE}`,
  '@@ -10,3 +10,3 @@',
  '-  return false',
  '+  return true',
].join('\n')
const OVERRIDE = 'Kernel-gate-override: INC-2026-99 urgent auth hotfix reviewed post-merge'

test('Kernel-gate-override requires a concrete Reviewed-by citing an FP corpus case in its trailer block', () => {
  const gate = (trailers: string[]) =>
    evaluateParityGate({
      diffText: OVERRIDE_DIFF,
      commitMessages: ['hotfix(oracle): x', '', ...trailers].join('\n'),
      mode: 'strict',
      rootDir: REPO_ROOT,
    })

  const reviewed = gate([OVERRIDE, 'Reviewed-by: claude-opus-5-5 cross-tenant-bola-public-fp'])
  assert.equal(reviewed.ok, true, reviewed.reason ?? '')
  assert.equal(reviewed.overridden, true)
  assert.equal(
    gate([OVERRIDE, 'Reviewed-by: human:secops cross-tenant-bola-public-fp']).overridden,
    true,
  )

  for (const [label, trailers] of [
    ['no Reviewed-by', [OVERRIDE]],
    ['placeholder reviewer', [OVERRIDE, 'Reviewed-by: tbd cross-tenant-bola-public-fp']],
    ['unversioned reviewer alias', [OVERRIDE, 'Reviewed-by: opus cross-tenant-bola-public-fp']],
    [
      'TP case is not a rejecting review case',
      [OVERRIDE, 'Reviewed-by: claude-opus-5-5 cross-tenant-bola-tp'],
    ],
    ['unknown case', [OVERRIDE, 'Reviewed-by: claude-opus-5-5 no-such-case-fp']],
    ['missing case id', [OVERRIDE, 'Reviewed-by: claude-opus-5-5']],
  ] as const) {
    const res = gate([...trailers])
    assert.equal(res.ok, false, label)
    assert.equal(res.overridden, false, label)
    assert.match(res.reason ?? '', /Unreviewed Kernel-gate-override/, label)
  }

  // Body prose is not a trailer: an indented override never overrides, and a prose Reviewed-by never authorizes.
  const prose = evaluateParityGate({
    diffText: OVERRIDE_DIFF,
    commitMessages: `hotfix\n\nWhy:\n  ${OVERRIDE}\n`,
    mode: 'strict',
    rootDir: REPO_ROOT,
  })
  assert.equal(prose.overridden, false)
  assert.equal(prose.ok, false)
  const proseReview =
    'hotfix\n\nThe reviewer wrote\nReviewed-by: claude-opus-5-5 cross-tenant-bola-public-fp\n\n' +
    OVERRIDE
  assert.deepEqual(
    gateOverrideReviewFailures(proseReview, () => 'fp'),
    [
      'Kernel-gate-override requires a "Reviewed-by: <reviewer-model-id> <fp-case-id>" trailer in the same commit',
    ],
  )
})

test('check-contract-change CLI: an unreviewed Kernel-gate-override fails; the same override with Reviewed-by passes', t => {
  const repo = tempDir(t, 'override-review-cli-')
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'override-auth@example.invalid')
  git('config', 'user.name', 'Override Auth Tester')
  mkdirSync(join(repo, 'src/server'), { recursive: true })
  mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })
  writeFileSync(join(repo, KERNEL_FILE), 'export const v = 0\n')
  writeFileSync(
    join(repo, 'tests/parity/corpus/ov-fp.json'),
    JSON.stringify({ id: 'ov-fp', side: 'fp', expected: { confirmed: false } }),
  )
  git('add', '.')
  git('commit', '-q', '-m', 'init')
  writeFileSync(join(repo, KERNEL_FILE), 'export const v = 1\n')
  git('commit', '-q', '-a', '-m', `hotfix(oracle): x\n\n${OVERRIDE}`)
  const cli = () =>
    spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/check-contract-change.ts'), '--root', repo, '--base', 'HEAD~1'],
      {
        encoding: 'utf8',
        timeout: 30_000,
      },
    )
  const unreviewed = cli()
  assert.equal(unreviewed.status, 1)
  assert.match(unreviewed.stderr, /Unreviewed Kernel-gate-override/)
  git(
    'commit',
    '-q',
    '--amend',
    '-m',
    `hotfix(oracle): x\n\n${OVERRIDE}\nReviewed-by: claude-opus-5-5 ov-fp`,
  )
  const reviewed = cli()
  assert.equal(reviewed.status, 0, reviewed.stderr)
  assert.match(reviewed.stdout, /OVERRIDE/)
})

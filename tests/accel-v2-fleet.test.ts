/**
 * verify-flip-gates.sh BuildKit image-input sha.
 * Hermetic and fast: no ssh, no Docker, no network.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const FLIP = join(REPO_ROOT, 'scripts', 'verify-flip-gates.sh')
const TMP = mkdtempSync(join(tmpdir(), 'accel-v2-fleet-'))
after(() => rmSync(TMP, { recursive: true, force: true }))

describe('verify-flip-gates.sh: syntax + BuildKit image input sha', () => {
  it('parses under bash -n', () => {
    assert.equal(spawnSync('bash', ['-n', FLIP]).status, 0)
  })

  it('content-keys the image: .dockerignore paths do not change the sha, build-context files do', () => {
    const repo = join(TMP, 'repo')
    mkdirSync(join(repo, 'scripts', 'lib'), { recursive: true })
    mkdirSync(join(repo, 'tests'), { recursive: true })
    mkdirSync(join(repo, 'src'), { recursive: true })
    copyFileSync(FLIP, join(repo, 'scripts', 'verify-flip-gates.sh'))
    // verify-flip-gates.sh startup sources the shared node selection, which reads the mise.toml pin.
    for (const rel of [
      'scripts/lib/prefer-mise-node.sh',
      'scripts/lib/node-runtime-pin.mts',
      'mise.toml',
    ])
      copyFileSync(join(REPO_ROOT, rel), join(repo, rel))
    writeFileSync(join(repo, '.dockerignore'), 'tests\n*.log\n')
    writeFileSync(join(repo, 'Dockerfile'), 'FROM scratch\n')
    writeFileSync(join(repo, 'src', 'a.ts'), 'export const a = 1\n')
    execFileSync('git', ['init', '-q', repo])
    const sha = () =>
      execFileSync('bash', [join(repo, 'scripts', 'verify-flip-gates.sh'), '--print-input-sha'], {
        encoding: 'utf8',
      }).trim()
    const base = sha()
    assert.match(base, /^[0-9a-f]{64}$/)
    assert.equal(sha(), base, 'deterministic')
    writeFileSync(join(repo, 'tests', 'x.test.ts'), 'x\n')
    writeFileSync(join(repo, 'run.log'), 'noise\n')
    assert.equal(sha(), base, 'dockerignored paths are outside the build context')
    writeFileSync(join(repo, 'src', 'a.ts'), 'export const a = 2\n')
    assert.notEqual(sha(), base, 'a build-context content change invalidates the image')
  })
})

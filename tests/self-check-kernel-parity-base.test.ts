/**
 * scripts/self-check-kernel-parity.sh resolves its `--base` to a commit before handing it to the two checkers: an
 * unresolvable base fails closed (never the checker's soft fallback to HEAD~1 / local main), and a resolvable one is
 * passed as its sha. Real process in a temp git checkout; both checkers are stubs that echo their argv.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function checkout(t: { after(fn: () => void): void }): { dir: string; head: string } {
  const dir = mkdtempSync(join(tmpdir(), 'parity-base-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  copyFileSync(
    join(ROOT, 'scripts/self-check-kernel-parity.sh'),
    join(dir, 'scripts/self-check-kernel-parity.sh'),
  )
  writeFileSync(
    join(dir, 'scripts/check-contract-change.ts'),
    'console.log("checker argv: " + process.argv.slice(2).join(" "))\n',
  )
  writeFileSync(
    join(dir, 'scripts/check-kernel-review.ts'),
    'console.log("twin argv: " + process.argv.slice(2).join(" "))\n',
  )
  writeFileSync(join(dir, 'scripts/kernel-manifest.json'), JSON.stringify({ files: [] }))
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: dir, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  git(
    '-c',
    'user.email=t@example.test',
    '-c',
    'user.name=t',
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'base',
  )
  return { dir, head: git('rev-parse', 'HEAD') }
}

const parity = (dir: string, base: string) => {
  const env: NodeJS.ProcessEnv = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  return spawnSync('bash', ['scripts/self-check-kernel-parity.sh', '--base', base], {
    cwd: dir,
    env,
    encoding: 'utf8',
    input: 'src/server/kernel/x.ts\n',
  })
}

test('real process: an unresolvable base on a kernel diff fails closed before the checker runs', t => {
  const { dir } = checkout(t)
  const r = parity(dir, 'no-such-ref')
  assert.equal(r.status, 1, r.stdout + r.stderr)
  assert.match(r.stderr, /base ref 'no-such-ref' does not resolve to a commit/)
  assert.doesNotMatch(r.stdout, /argv/)
})

test('real process: a resolvable base is passed to the checker as its commit sha', t => {
  const { dir, head } = checkout(t)
  const r = parity(dir, 'main')
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(r.stdout, new RegExp(`^trailer lint base: main \\(${head}\\)$`, 'm'))
  assert.match(r.stdout, new RegExp(`^checker argv: --root .+ --base ${head}$`, 'm'))
  assert.match(r.stdout, new RegExp(`^twin argv: --tp-twins-only --root .+ --base ${head}$`, 'm'))
})

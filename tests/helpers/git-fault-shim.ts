/**
 * Real-git fixture + PATH shim for git infra-fault tests: a temp repo whose `main` and `feature` branches either merge
 * cleanly or conflict on `a.txt`, and a `git` shim that SIGKILLs itself (no exit status) or exits with a chosen code on
 * one subcommand while every other call runs the real binary.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'

export const REAL_GIT = spawnSync('sh', ['-c', 'command -v git'], {
  encoding: 'utf8',
}).stdout.trim()

/** `kill`: SIGKILL (no exit status); a number: exit with that code. */
export type ShimFault = 'kill' | number

export function gitFaultRepo(t: TestContext, opts: { readonly conflict: boolean }) {
  const dir = mkdtempSync(join(tmpdir(), 'git-fault-shim-'))
  const repo = join(dir, 'repo')
  mkdirSync(repo, { recursive: true })
  const saved = { PATH: process.env.PATH, KOVO_STATE_DIR: process.env.KOVO_STATE_DIR }
  process.env.KOVO_STATE_DIR = join(dir, 'state') // post-job locks stay inside the fixture
  t.after(() => {
    for (const [k, v] of Object.entries(saved))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    rmSync(dir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync(REAL_GIT, args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', file)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 't')
  git('config', 'user.email', 't@t')
  commit('a.txt', 'base\n')
  git('checkout', '-qb', 'feature')
  if (opts.conflict) commit('a.txt', 'feature side\n')
  else commit('b.txt', 'feature only\n')
  git('checkout', '-q', 'main')
  commit('a.txt', 'main moved\n')
  const sha = (ref: string) => git('rev-parse', ref)
  /** Install the shim on PATH: `sub` (a git subcommand) ends with `fault`; everything else is the real git. */
  const shim = (sub: string, fault: ShimFault) => {
    const bin = join(dir, 'bin')
    mkdirSync(bin, { recursive: true })
    const act = fault === 'kill' ? 'kill -9 $$' : `exit ${fault}`
    const body = [
      '#!/bin/sh',
      `for a in "$@"; do [ "$a" = ${sub} ] && ${act}; done`,
      `exec ${REAL_GIT} "$@"`,
    ]
    writeFileSync(join(bin, 'git'), `${body.join('\n')}\n`)
    chmodSync(join(bin, 'git'), 0o755)
    process.env.PATH = `${bin}:${saved.PATH ?? ''}`
  }
  return { dir, repo, sha, git, shim }
}

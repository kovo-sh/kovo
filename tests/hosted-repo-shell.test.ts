/**
 * Hosted worker shell: `sandbox.execBash` has ONE backing path (a worker session's `shell_exec`); the hosted runner
 * binds it lazily for every cell (`--repo-dir` adds the `/repos` mount; no container until the first call) and never
 * grants a host-side shell.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { createHostedRepoShell } from '../scripts/lib/hosted-repo-shell.ts'

describe('hosted repo shell (single worker shell_exec path)', () => {
  it('black-box cells (no --repo-dir) bind the same lazy worker toolchain with no /repos mount', async () => {
    const shell = createHostedRepoShell({ repoDir: null, runId: 'cell-bb' })
    assert.ok(shell.shellSession, 'black-box cells bind a worker shell session')
    assert.ok(shell.workspaceSessions, 'black-box cells bind worker workspace sessions')
    const rt = createKovoScanRuntime({
      target: 'http://127.0.0.1:9',
      shellSession: shell.shellSession,
      workspaceSessions: shell.workspaceSessions,
    })
    try {
      assert.ok(
        rt.sandbox,
        'black-box hosted runtime exposes sandbox.execBash via the worker shell',
      )
      assert.equal(typeof rt.openWorkspace, 'function', 'black-box cells bind sticky workspaces')
      assert.equal(rt.repo, null, 'black-box cells expose no repo port')
    } finally {
      rt.dispose()
      await shell.close()
    }
    await shell.close() // idempotent
    await assert.rejects(
      shell.shellSession.shellExec!({ command: 'ls' }, new AbortController().signal),
      /closed/,
    )
  })

  it('white-box cells bind a lazy worker session: building and closing start no container; closed fails closed', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'kovo-hosted-shell-'))
    const shell = createHostedRepoShell({ repoDir: repo, runId: 'cell-wb' })
    const rt = createKovoScanRuntime({
      target: 'http://127.0.0.1:9',
      repoDir: repo,
      shellSession: shell.shellSession,
      workspaceSessions: shell.workspaceSessions,
    })
    try {
      assert.ok(
        rt.sandbox,
        'white-box hosted runtime exposes sandbox.execBash via the worker shell',
      )
      assert.equal(typeof rt.openWorkspace, 'function', 'white-box cells bind sticky workspaces')
      await shell.close()
      await shell.close() // idempotent
      await assert.rejects(
        shell.shellSession.shellExec!({ command: 'ls' }, new AbortController().signal),
        /closed/,
      )
      await assert.rejects(
        shell.workspaceSessions.open(
          { scratchDir: repo, sharedDir: repo },
          new AbortController().signal,
        ),
        /closed/,
      )
    } finally {
      rt.dispose()
      rmSync(repo, { recursive: true, force: true })
    }
  })

  it('an aborted cell signal closes the shell before any container opens', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'kovo-hosted-shell-'))
    const ac = new AbortController()
    const shell = createHostedRepoShell({ repoDir: repo, runId: 'cell-abort', signal: ac.signal })
    ac.abort(new Error('cell deadline'))
    try {
      await assert.rejects(
        shell.shellSession.shellExec!({ command: 'ls' }, new AbortController().signal),
        /closed/,
      )
    } finally {
      await shell.close()
      rmSync(repo, { recursive: true, force: true })
    }
  })
})

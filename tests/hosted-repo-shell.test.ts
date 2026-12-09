/**
 * Hosted white-box shell: `sandbox.execBash` has ONE backing path (a worker session's `shell_exec`); the hosted runner
 * binds it lazily over `--repo-dir` (no container until the first call) and never grants a host-side shell.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { createHostedRepoShell } from '../scripts/lib/hosted-repo-shell.ts'

describe('hosted repo shell (single worker shell_exec path)', () => {
  it('black-box cells bind no shell session and the runtime exposes no sandbox', async () => {
    const shell = createHostedRepoShell({ repoDir: null, runId: 'cell-bb' })
    assert.equal(shell.shellSession, undefined)
    assert.equal(shell.workspaceSessions, undefined)
    const rt = createKovoScanRuntime({ target: 'http://127.0.0.1:9' })
    try {
      assert.equal(rt.sandbox, undefined)
      assert.equal(rt.openWorkspace, undefined)
    } finally {
      rt.dispose()
      await shell.close()
    }
  })

  it('white-box cells bind a lazy worker session: building and closing start no container; closed fails closed', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'kovo-hosted-shell-'))
    const shell = createHostedRepoShell({ repoDir: repo, runId: 'cell-wb' })
    const rt = createKovoScanRuntime({
      target: 'http://127.0.0.1:9',
      repoDir: repo,
      ...(shell.shellSession ? { shellSession: shell.shellSession } : {}),
      ...(shell.workspaceSessions ? { workspaceSessions: shell.workspaceSessions } : {}),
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
        shell.shellSession!.shellExec!({ command: 'ls' }, new AbortController().signal),
        /closed/,
      )
      await assert.rejects(
        shell.workspaceSessions!.open({ scratchDir: repo }, new AbortController().signal),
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
        shell.shellSession!.shellExec!({ command: 'ls' }, new AbortController().signal),
        /closed/,
      )
    } finally {
      await shell.close()
      rmSync(repo, { recursive: true, force: true })
    }
  })
})

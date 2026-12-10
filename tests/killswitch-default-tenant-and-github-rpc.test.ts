/**
 * Blindspot Audit #5 guards (P1-1, P1-4, P1-10, P2-7):
 *  - kill switch: tenant `"default"` is the global scope (trip stops default-tenant runs + closes their SSE streams);
 *  - GitHub PAT save validates a candidate in a throwaway 0600 vault before replacing the workspace credential;
 *  - multi-repo sync isolates per-repo failures, still imports specs for synced repos, and returns warnings;
 *  - repo operation lock keys are canonicalized through `realpath` so aliases of one clone root serialize.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { parseKillSwitchTenantId, parseOptionalTenantId } from '../scripts/lib/serve-http-guards.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import type { ActionContext } from '../src/server/app/action-context.ts'
import { githubRpc } from '../src/server/app/rpc/github.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import type { KillSwitchState } from '../src/server/kill-switch.ts'
import { vaultGithubPatPath } from '../src/server/remediation/github-auth-vault.ts'
import {
  isRepoOperationLocked,
  withRepoOperationLock,
} from '../src/server/remediation/github-repo-sync-helpers.ts'
import { GITHUB_VCS_PROVIDER } from '../src/server/remediation/index.ts'
import type { VcsProvider } from '../src/server/remediation/index.ts'

type Store = ReturnType<ActionContext['store']>

function withTempDir(fn: (dir: string) => Promise<void> | void): () => Promise<void> {
  return async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-b5-'))
    try {
      await fn(dir)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

describe('kill switch default-tenant scope', () => {
  test('tripping tenant "default" aborts default-tenant runs and revokes their SSE streams', () => {
    const ks = new GlobalKillSwitch()
    const unscopedRun = new AbortController()
    const defaultRun = new AbortController()
    ks.registerAbortController(unscopedRun, null)
    ks.registerAbortController(defaultRun, 'default')
    const revoked: KillSwitchState[] = []
    ks.onSseRevocation(state => revoked.push(state))

    const tripped = ks.trip({ reason: 'stop', tenantId: 'default' })
    assert.equal(tripped.tenantId, null)
    assert.equal(unscopedRun.signal.aborted, true)
    assert.equal(defaultRun.signal.aborted, true)
    assert.equal(revoked.length, 1)
    assert.equal(revoked[0]!.tenantId, null)
    assert.equal(ks.status('default').active, true)
    assert.equal(ks.isActive(null), true)

    ks.reset({ tenantId: 'default' })
    assert.equal(ks.status('default').active, false)
    assert.equal(ks.isActive(null), false)
  })

  test('a named-tenant trip still leaves default-tenant runs alone', () => {
    const ks = new GlobalKillSwitch()
    const defaultRun = new AbortController()
    ks.registerAbortController(defaultRun, 'default')
    ks.trip({ reason: 'stop', tenantId: 'acme' })
    assert.equal(defaultRun.signal.aborted, false)
    assert.equal(ks.status('default').active, false)
    assert.equal(ks.status('acme').active, true)
  })

  test('HTTP kill-switch parser maps "default" to global; shared tenant parser keeps it for access checks', () => {
    assert.deepEqual(parseKillSwitchTenantId('default'), { ok: true, value: null })
    assert.deepEqual(parseKillSwitchTenantId(' default '), { ok: true, value: null })
    assert.deepEqual(parseKillSwitchTenantId('acme'), { ok: true, value: 'acme' })
    assert.equal(parseKillSwitchTenantId(42).ok, false)
    assert.deepEqual(parseOptionalTenantId('default'), { ok: true, value: 'default' })
  })
})

function fakeStore(directory: string, specs: unknown[] = []): Store {
  return {
    directory,
    project: () => ({}),
    upsertProjectSpecRaw: (_projectId: string, spec: unknown) => specs.push(spec),
  } as unknown as Store
}

const EXISTING_DEVICE_CREDENTIAL = `${JSON.stringify({ accessToken: 'ghu_existingDeviceFlowToken0000', authKind: 'github_app_device' })}\n`

describe('saveGithubToken candidate validation', () => {
  for (const failure of [
    'GitHub rejected the token (HTTP 401): Bad credentials',
    'HTTP 403',
    'fetch failed: ECONNRESET',
  ]) {
    test(
      `a failing candidate PAT (${failure}) never replaces the existing vault credential`,
      withTempDir(async dir => {
        const vaultPath = vaultGithubPatPath(dir)
        mkdirSync(join(vaultPath, '..'), { recursive: true })
        writeFileSync(vaultPath, EXISTING_DEVICE_CREDENTIAL, { mode: 0o600 })
        let candidatePath = ''
        const vcs: VcsProvider = {
          ...GITHUB_VCS_PROVIDER,
          listRepos: async options => {
            assert.notEqual(options?.dataDir, dir)
            candidatePath = vaultGithubPatPath(options!.dataDir!)
            assert.equal(statSync(candidatePath).mode & 0o777, 0o600)
            assert.equal(readFileSync(candidatePath, 'utf8').trim(), 'ghp_mistypedCandidateToken')
            throw new Error(failure)
          },
        }
        const ctx = createActionContext({ store: () => fakeStore(dir), vcs })
        await assert.rejects(
          githubRpc.saveGithubToken(ctx, { token: 'ghp_mistypedCandidateToken' }),
          { message: failure },
        )
        assert.equal(readFileSync(vaultPath, 'utf8'), EXISTING_DEVICE_CREDENTIAL)
        assert.equal(existsSync(candidatePath), false)
      }),
    )
  }

  test(
    'a valid candidate PAT replaces the vault credential only after listRepos succeeds',
    withTempDir(async dir => {
      const vaultPath = vaultGithubPatPath(dir)
      mkdirSync(join(vaultPath, '..'), { recursive: true })
      writeFileSync(vaultPath, EXISTING_DEVICE_CREDENTIAL, { mode: 0o600 })
      const vcs: VcsProvider = {
        ...GITHUB_VCS_PROVIDER,
        listRepos: async () => {
          assert.equal(readFileSync(vaultPath, 'utf8'), EXISTING_DEVICE_CREDENTIAL)
          return {
            repos: [],
            tokenKind: 'classic',
            truncated: false,
            installations: [],
            installUrl: null,
            needsAppInstall: false,
            privateRepoCount: 0,
          }
        },
      }
      const ctx = createActionContext({ store: () => fakeStore(dir), vcs })
      const res = await githubRpc.saveGithubToken(ctx, { token: 'ghp_validCandidateToken000' })
      assert.equal(readFileSync(vaultPath, 'utf8').trim(), 'ghp_validCandidateToken000')
      assert.equal(statSync(vaultPath).mode & 0o777, 0o600)
      assert.equal(res.status.configured, true)
    }),
  )
})

describe('syncGithubRepositories partial sync', () => {
  test(
    'imports specs for synced repos and returns warnings for failed repos',
    withTempDir(async dir => {
      let continueOnError: boolean | undefined
      const vcs: VcsProvider = {
        ...GITHUB_VCS_PROVIDER,
        syncRepos: async (names, _roots, options) => {
          continueOnError = options?.continueOnError
          assert.deepEqual(names, ['acme/ok', 'acme/broken'])
          options?.onRepoError?.('acme/broken', new Error('clone failed (exit 128)'))
          return [
            {
              fullName: 'acme/ok',
              defaultBranch: 'main',
              files: [],
              dependencies: [],
              warnings: [],
              specs: [{ name: 'openapi.yaml', kind: 'openapi', content: 'openapi: 3.0.0' }],
            },
          ] as unknown as Awaited<ReturnType<VcsProvider['syncRepos']>>
        },
      }
      const specs: unknown[] = []
      const ctx = createActionContext({ store: () => fakeStore(dir, specs), vcs })
      const res = await githubRpc.syncGithubRepositories(ctx, {
        projectId: 'p1',
        repos: ['acme/ok', 'acme/broken'],
      })
      assert.equal(continueOnError, true)
      assert.equal(res.specsImported, 1)
      assert.equal(specs.length, 1)
      assert.deepEqual(
        res.repos.map(r => r.fullName),
        ['acme/ok'],
      )
      assert.deepEqual(res.warnings, ['acme/broken: sync failed: clone failed (exit 128)'])
    }),
  )
})

describe('repo operation lock key canonicalization', () => {
  test(
    'a symlinked alias of the clone root shares the lock with the real path',
    withTempDir(async dir => {
      const realRoot = join(dir, 'real')
      mkdirSync(realRoot)
      const alias = join(dir, 'alias')
      symlinkSync(realRoot, alias)
      await withRepoOperationLock(realRoot, 'acme/app', () => {
        assert.equal(isRepoOperationLocked(alias, 'acme/app'), true)
        assert.equal(isRepoOperationLocked(join(alias, '.'), 'ACME/app'), true)
      })
      assert.equal(isRepoOperationLocked(alias, 'acme/app'), false)
    }),
  )

  test(
    'a not-yet-created clone root falls back to its resolved path',
    withTempDir(async dir => {
      const missing = join(dir, 'missing-root')
      await withRepoOperationLock(missing, 'acme/app', () => {
        assert.equal(isRepoOperationLocked(join(dir, '.', 'missing-root'), 'acme/app'), true)
      })
    }),
  )
})

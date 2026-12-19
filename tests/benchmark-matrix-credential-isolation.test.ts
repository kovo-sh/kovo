// @isolated: mutates process env (KOVO_CREDENTIALS_DIR / KOVO_ALLOW_LOCAL_MODEL) and runs a loopback ModelGate
/**
 * Gated benchmark matrix credential isolation suite (split from tests/bundle-gate-ci-and-ledger-tooling.test.ts
 * so its heavy src/server import graph and SQLite store setup never share a per-file wall budget with the
 * subprocess-driven runner tooling cases).
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import {
  cellEnv,
  parseMatrixArgs,
  prepareGatedCellDataDirs,
} from '../scripts/benchmark-agentic-matrix.ts'
import type { MatrixCell } from '../scripts/benchmark-agentic-matrix.ts'
import { ModelGate } from '../scripts/benchmark-parallel.ts'
import {
  acquireCredentialsDirEnv,
  assertAgenticPreflight,
  PreflightError,
  prepareIsolatedDataDir,
} from '../scripts/benchmark-realistic.ts'
import { agentTurn } from '../src/server/runtime/agent/agent-session.ts'
import {
  CREDENTIALS_DIR_ENV,
  privateModelProfiles,
} from '../src/server/runtime/llm/model-settings.ts'
import {
  classifyProviderFailure,
  defaultExplicitProviderTimeouts,
  providerPool,
} from '../src/server/runtime/llm/provider.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

// Consolidated from tests/r3-02-batch-boundary.test.ts.
describe('gated benchmark matrix credential resolution', () => {
  /**
   * R3-02 batch-boundary real-run defect fixes (product side): model credential resolution across nested
   * `prepareIsolatedDataDir` + `benchmark-agentic-matrix.ts` model-gate cell data dirs via read-only
   * `KOVO_CREDENTIALS_DIR` (preserving M-15 anti-symlink hardening), plus loopback ModelGate egress.
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const TEST_KEY_CANARY = 'sk-or-v1-r302-batch-boundary-synthetic-test-key'

  function makeTmpDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function createHostSourceDataDir(t: { after: (fn: () => void) => void }): {
    dir: string
    credDir: string
    credentialId: string
    profileName: string
  } {
    const dir = makeTmpDir(t, 'r302-host-data-')
    const store = new Store(dir)
    const workspaceId = store.workspace.id
    const credDir = join(dir, 'credentials')
    mkdirSync(credDir, { recursive: true, mode: 0o700 })
    chmodSync(credDir, 0o700)
    const credentialId = `model-${randomUUID()}`
    const credPath = join(credDir, credentialId)
    writeFileSync(credPath, TEST_KEY_CANARY, { mode: 0o600 })
    chmodSync(credPath, 0o600)

    const profileName = 'OpenRouter DeepSeek V4.1 Flash'
    store.db.$client
      .prepare(
        'insert into model_profiles (id, workspace_id, name, endpoint, model, protocol, credential_id, priority, ' +
          'enabled, context_window, max_tokens, thinking_level, role_affinity, input_cost_per_mtok, ' +
          'cached_input_cost_per_mtok, output_cost_per_mtok, health_state, cooldown_until, last_error, updated_at) ' +
          'values (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, null, null, ?)',
      )
      .run(
        randomUUID(),
        workspaceId,
        profileName,
        'https://openrouter.ai/api/v1',
        'deepseek/deepseek-v4.1-flash-1017',
        'responses',
        credentialId,
        100,
        128_000,
        4_096,
        'off',
        'any',
        0,
        0,
        0,
        'closed',
        Date.now(),
      )
    store.close()
    return { dir, credDir, credentialId, profileName }
  }

  function walkRegularFiles(root: string): string[] {
    const out: string[] = []
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir)) {
        const full = join(dir, entry)
        const st = lstatSync(full)
        if (st.isSymbolicLink()) continue
        if (st.isDirectory()) walk(full)
        else if (st.isFile()) out.push(full)
      }
    }
    walk(root)
    return out
  }

  function hasAnySymlink(root: string): boolean {
    let found = false
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir)) {
        const full = join(dir, entry)
        const st = lstatSync(full)
        if (st.isSymbolicLink()) {
          found = true
          return
        }
        if (st.isDirectory()) walk(full)
      }
    }
    walk(root)
    return found
  }

  // ============================================================================
  // 1. Model credential lookup across gated nested isolation
  // ============================================================================

  describe('R3-02 batch-fix: gated matrix nested isolation resolves host credentials via KOVO_CREDENTIALS_DIR', () => {
    test('prepareGatedCellDataDirs + cellEnv + nested prepareIsolatedDataDir loads profile with zero key copies/symlinks', async t => {
      const host = createHostSourceDataDir(t)
      const outDir = makeTmpDir(t, 'r302-matrix-out-')
      const gate = new ModelGate({ maxInFlightStreams: 4 })
      await gate.start()
      t.after(async () => {
        await gate.close()
      })

      const args = parseMatrixArgs(
        [
          '--apps',
          'acme-saas',
          '--seeds',
          '1',
          '--modes',
          'grey-box',
          '--data-dir',
          host.dir,
          '--out-dir',
          outDir,
        ],
        {},
      )
      const overrides = prepareGatedCellDataDirs(args, gate)
      const cell: MatrixCell = {
        app: 'acme-saas',
        seed: 1,
        mode: 'grey-box',
        seedSet: 'dev',
        label: 'acme-saas-seed1-grey-box',
      }
      const gatedDir = overrides[cell.label]
      assert.ok(gatedDir && existsSync(join(gatedDir, 'kovo.sqlite')))
      assert.equal(
        existsSync(join(gatedDir, 'credentials', host.credentialId)),
        false,
        'gated dir must not copy or symlink keys',
      )

      const childEnvironment = cellEnv(
        cell,
        { ...args, dataDirOverrides: overrides, credentialsDirOverride: host.credDir },
        { PATH: process.env.PATH },
      )
      assert.equal(childEnvironment[CREDENTIALS_DIR_ENV], host.credDir)
      assert.equal(childEnvironment.KOVO_DATA_DIR, gatedDir)
      assert.equal(
        childEnvironment.KOVO_ALLOW_LOCAL_MODEL,
        '1',
        'gated agentic cell must export KOVO_ALLOW_LOCAL_MODEL=1 for loopback ModelGate',
      )

      // --no-llm and --no-model-gate must NOT widen egress with KOVO_ALLOW_LOCAL_MODEL
      const noLlmEnv = cellEnv(cell, { ...args, noLlm: true }, { PATH: process.env.PATH })
      assert.equal(noLlmEnv[CREDENTIALS_DIR_ENV], undefined)
      assert.equal(noLlmEnv.KOVO_ALLOW_LOCAL_MODEL, undefined)
      const noGateEnv = cellEnv(cell, { ...args, modelGate: false }, { PATH: process.env.PATH })
      assert.equal(noGateEnv.KOVO_ALLOW_LOCAL_MODEL, undefined)

      // Simulate child benchmark-realistic.ts running prepareIsolatedDataDir on the gated source dir
      const cellDataDir = join(outDir, 'cell-runtime-data')
      const credEnv = withEnv({ [CREDENTIALS_DIR_ENV]: childEnvironment[CREDENTIALS_DIR_ENV] })
      t.after(() => credEnv[Symbol.dispose]())

      const nested = prepareIsolatedDataDir({ sourceDataDir: gatedDir, targetDir: cellDataDir })
      assert.equal(nested.credentialsDir, host.credDir)
      assert.deepEqual(nested.profileNames, [host.profileName])

      const release = acquireCredentialsDirEnv(nested.credentialsDir)
      t.after(() => release())
      const cellStore = new Store(cellDataDir)
      t.after(() => cellStore.close())
      const resolved = privateModelProfiles(cellStore)
      assert.equal(resolved.length, 1)
      assert.equal(resolved[0]!.name, host.profileName)
      assert.equal(resolved[0]!.key, TEST_KEY_CANARY)
      assert.match(resolved[0]!.endpoint, new RegExp(`^http://127\\.0\\.0\\.1:${gate.port}/`))

      // M-15 invariant: zero symlinks and zero key copies anywhere in outDir
      assert.equal(hasAnySymlink(outDir), false, 'isolated/gated dirs must never contain symlinks')
      const leaked = walkRegularFiles(outDir).filter(f =>
        readFileSync(f, 'utf8').includes(TEST_KEY_CANARY),
      )
      assert.deepEqual(leaked, [], 'API key must never be copied into gated or cell data dirs')
    })

    test('nested prepareIsolatedDataDir still fails closed when KOVO_CREDENTIALS_DIR is missing or symlinked', async t => {
      const host = createHostSourceDataDir(t)
      const outDir = makeTmpDir(t, 'r302-nested-fail-')
      const gatedDir = join(outDir, 'gated')
      prepareIsolatedDataDir({ sourceDataDir: host.dir, targetDir: gatedDir })

      const credEnv = withEnv({ [CREDENTIALS_DIR_ENV]: undefined })
      t.after(() => credEnv[Symbol.dispose]())

      // 1. No KOVO_CREDENTIALS_DIR -> empty gated credentials dir fails closed
      assert.throws(
        () =>
          prepareIsolatedDataDir({ sourceDataDir: gatedDir, targetDir: join(outDir, 'cell-1') }),
        (err: unknown) =>
          err instanceof PreflightError && /has no readable credential file/i.test(err.message),
      )

      // 2. Symlinked KOVO_CREDENTIALS_DIR -> rejected by anti-symlink hardening
      const symlinkCredDir = join(outDir, 'cred-link')
      symlinkSync(host.credDir, symlinkCredDir, 'dir')
      withEnv({ [CREDENTIALS_DIR_ENV]: symlinkCredDir }, () =>
        assert.throws(
          () =>
            prepareIsolatedDataDir({ sourceDataDir: gatedDir, targetDir: join(outDir, 'cell-2') }),
          (err: unknown) => err instanceof PreflightError && /symbolic link/i.test(err.message),
        ),
      )

      // 3. Real 0700 KOVO_CREDENTIALS_DIR containing a symlinked credential file -> rejected
      const fakeCredDir = join(outDir, 'real-dir-symlink-file')
      mkdirSync(fakeCredDir, { mode: 0o700 })
      chmodSync(fakeCredDir, 0o700)
      symlinkSync(join(host.credDir, host.credentialId), join(fakeCredDir, host.credentialId))
      withEnv({ [CREDENTIALS_DIR_ENV]: fakeCredDir }, () =>
        assert.throws(
          () =>
            prepareIsolatedDataDir({ sourceDataDir: gatedDir, targetDir: join(outDir, 'cell-3') }),
          (err: unknown) => err instanceof PreflightError && /symbolic link/i.test(err.message),
        ),
      )
    })
  })

  describe('R3-02 loopback ModelGate egress, preflight fail-fast, and model_error detail preservation', () => {
    test('gated cell profile streams through loopback ModelGate (peak>=1) with cellEnv, fails closed without KOVO_ALLOW_LOCAL_MODEL, and preserves EgressDenied detail without stream_drop misclassification', async t => {
      const host = createHostSourceDataDir(t)
      const outDir = makeTmpDir(t, 'r302-gate-e2e-')
      const responseId = 'resp_r302_gate_ok'
      const ssePayload = [
        `event: response.created\ndata: ${JSON.stringify({ type: 'response.created', response: { id: responseId, status: 'in_progress', output: [] } })}\n\n`,
        `event: response.output_item.added\ndata: ${JSON.stringify({ type: 'response.output_item.added', output_index: 0, item: { id: 'msg_1', type: 'message', status: 'in_progress', role: 'assistant', content: [] } })}\n\n`,
        `event: response.output_text.delta\ndata: ${JSON.stringify({ type: 'response.output_text.delta', output_index: 0, item_id: 'msg_1', content_index: 0, delta: 'gate-ok' })}\n\n`,
        `event: response.output_text.done\ndata: ${JSON.stringify({ type: 'response.output_text.done', output_index: 0, item_id: 'msg_1', content_index: 0, text: 'gate-ok' })}\n\n`,
        `event: response.output_item.done\ndata: ${JSON.stringify({ type: 'response.output_item.done', output_index: 0, item: { id: 'msg_1', type: 'message', status: 'completed', role: 'assistant', content: [{ type: 'output_text', text: 'gate-ok' }] } })}\n\n`,
        `event: response.completed\ndata: ${JSON.stringify({ type: 'response.completed', response: { id: responseId, status: 'completed', output: [{ id: 'msg_1', type: 'message', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'gate-ok' }] }], usage: { input_tokens: 10, output_tokens: 4, total_tokens: 14 } } })}\n\n`,
      ].join('')
      const gate = new ModelGate({
        maxInFlightStreams: 4,
        fetchImpl: (async () =>
          new Response(ssePayload, {
            status: 200,
            headers: { 'content-type': 'text/event-stream' },
          })) as typeof fetch,
      })
      await gate.start()
      t.after(async () => {
        await gate.close()
      })

      const args = parseMatrixArgs(
        [
          '--apps',
          'acme-saas',
          '--seeds',
          '1',
          '--modes',
          'grey-box',
          '--data-dir',
          host.dir,
          '--out-dir',
          outDir,
        ],
        {},
      )
      const overrides = prepareGatedCellDataDirs(args, gate)
      const cell: MatrixCell = {
        app: 'acme-saas',
        seed: 1,
        mode: 'grey-box',
        seedSet: 'dev',
        label: 'acme-saas-seed1-grey-box',
      }
      const childEnvironment = cellEnv(
        cell,
        { ...args, dataDirOverrides: overrides, credentialsDirOverride: host.credDir },
        { PATH: process.env.PATH },
      )
      assert.equal(childEnvironment.KOVO_ALLOW_LOCAL_MODEL, '1')

      const credEnv = withEnv({ [CREDENTIALS_DIR_ENV]: childEnvironment[CREDENTIALS_DIR_ENV] })
      t.after(() => credEnv[Symbol.dispose]())

      const cellDataDir = join(outDir, 'cell-runtime')
      const nested = prepareIsolatedDataDir({
        sourceDataDir: overrides[cell.label]!,
        targetDir: cellDataDir,
      })
      const release = acquireCredentialsDirEnv(nested.credentialsDir)
      t.after(() => release())
      const cellStore = new Store(cellDataDir)
      t.after(() => cellStore.close())
      const resolved = privateModelProfiles(cellStore)
      assert.equal(resolved.length, 1)

      // 1. Without KOVO_ALLOW_LOCAL_MODEL: EgressGateway blocks before hitting gate (peak=0),
      //    agentTurn preserves the redacted EgressDenied detail, and classifyProviderFailure
      //    MUST NOT misclassify it as retryable stream_drop.
      using _noLocalModel = withEnv({ KOVO_ALLOW_LOCAL_MODEL: undefined, KOVO_OFFLINE: undefined })
      const sessionDir = makeTmpDir(t, 'r302-session-')
      let blockedErr: Error | null = null
      try {
        await agentTurn({
          directory: sessionDir,
          sessionId: 'r302-blocked-check',
          requestId: randomUUID(),
          settings: resolved[0]!,
          profiles: resolved,
          scenario: 'coordinator',
          roleAffinity: 'fast',
          thinkingLevel: 'off',
          prompt: 'ping',
          signal: AbortSignal.timeout(10_000),
        })
      } catch (err) {
        blockedErr = err instanceof Error ? err : new Error(String(err))
      }
      assert.ok(
        blockedErr,
        'loopback ModelGate call without KOVO_ALLOW_LOCAL_MODEL must fail closed',
      )
      assert.match(
        blockedErr.message,
        /model_error.*Plaintext HTTP egress/i,
        'agentTurn must preserve redacted model_error detail',
      )
      assert.equal(
        blockedErr.message.includes(TEST_KEY_CANARY),
        false,
        'error detail must never leak API key',
      )
      assert.equal(
        gate.stats().peak,
        0,
        'EgressGateway must block before reaching loopback gate when KOVO_ALLOW_LOCAL_MODEL is unset',
      )
      assert.equal(
        classifyProviderFailure(blockedErr),
        null,
        'EgressDenied detail in model_error must never be misclassified as retryable stream_drop',
      )

      // 2. With childEnvironment.KOVO_ALLOW_LOCAL_MODEL applied: providerPool reaches the loopback
      //    ModelGate cleanly and streams the response (peak >= 1).
      using _localModel = withEnv({
        KOVO_ALLOW_LOCAL_MODEL: childEnvironment.KOVO_ALLOW_LOCAL_MODEL,
      })
      const { models, model } = providerPool(resolved, 'worker-investigation', {
        signal: AbortSignal.timeout(10_000),
        maxCalls: 2,
        maxTransportRetries: 0,
        timeouts: defaultExplicitProviderTimeouts,
      })
      const stream = models.stream(model, {
        systemPrompt: 'Reply concisely.',
        messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }],
        tools: [],
      })
      for await (const _ev of stream) {
        /* consume */
      }
      const res = await stream.result()
      assert.equal(res.stopReason, 'stop')
      assert.ok(
        gate.stats().peak >= 1,
        `expected loopback ModelGate peak >= 1, got ${gate.stats().peak}`,
      )
    })

    test('assertAgenticPreflight fails fast (PreflightError exit 2) on loopback HTTP model profiles without KOVO_ALLOW_LOCAL_MODEL', () => {
      assert.throws(
        () =>
          assertAgenticPreflight({
            hasProfiles: true,
            noLlm: false,
            allowInertWorkers: false,
            backendKind: 'docker',
            workerSessions: true,
            profileEndpoints: [
              'http://127.0.0.1:41234/kovo-gate/aHR0cHM6Ly9vcGVucm91dGVyLmFpL2FwaS92MQ',
            ],
            localModelEnabled: false,
          }),
        (err: unknown) =>
          err instanceof PreflightError &&
          err.exitCode === 2 &&
          /KOVO_ALLOW_LOCAL_MODEL=1/.test(err.message),
      )

      // Passes when KOVO_ALLOW_LOCAL_MODEL is enabled or when endpoint is public HTTPS
      assert.doesNotThrow(() =>
        assertAgenticPreflight({
          hasProfiles: true,
          noLlm: false,
          allowInertWorkers: false,
          backendKind: 'docker',
          workerSessions: true,
          profileEndpoints: [
            'http://127.0.0.1:41234/kovo-gate/aHR0cHM6Ly9vcGVucm91dGVyLmFpL2FwaS92MQ',
          ],
          localModelEnabled: true,
        }),
      )
      assert.doesNotThrow(() =>
        assertAgenticPreflight({
          hasProfiles: true,
          noLlm: false,
          allowInertWorkers: false,
          backendKind: 'docker',
          workerSessions: true,
          profileEndpoints: ['https://openrouter.ai/api/v1'],
          localModelEnabled: false,
        }),
      )
    })
  })
})

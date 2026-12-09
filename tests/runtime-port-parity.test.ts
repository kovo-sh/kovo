/**
 * Adapter <-> production seam runtime port parity (C38 guard, `$0` LLM, hermetic).
 *
 * `createKovoScanRuntime` (arena / kovo-bench) and `buildCodingSwarmRuntimeFromSeam` (`Execution`) are driven against
 * ONE loopback HTTP target and ONE temp repo, and must expose the same live host-port surface:
 *   - `broker.send`: exact-scrubbed agent view (target tokens readable, persona credential never echoed back);
 *   - `kernel.prove` / `kernel.runProofScript` / `kernel.runExploreScript`, each `runProofScript` counted as a
 *     `kernel.prove_calls` attempt;
 *   - `sandbox.execBash`: served by the worker-session `shell_exec` path and actually executing inside the repo
 *     (never the `unavailable without a workspace sandbox` exit-127 floor a sandbox-less runtime degrades to);
 *   - `coverage` (`HostedRuntimeCoveragePort`) + `getCoverageSummary()`;
 *   - `transcript`: `recordTurn` + `flush` commit durable `agent-sessions/<session>.sqlite` turns.
 * A runtime that silently drops one of these ports (e.g. `minimal` losing `sandbox.execBash` in arena races) fails here.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { createArenaTranscriptSink } from '../scripts/lib/arena-cell-runtime.ts'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type { RuntimeShellSession } from '../src/server/app/kovo-scan-runtime-sandbox.ts'
import type {
  KovoScanRuntime,
  RuntimeTranscriptPort,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import {
  attachRawCapture,
  type EngineHttpRequest,
  type EngineHttpResponse,
} from '../src/server/engine/engine-contracts.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import type { VerifyFindingOutcome } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'

const PERSONA_BEARER = 'Bearer parity-persona-secret-5e81a2'
const TARGET_CSRF = 'target-csrf-3b7f90c1'
const SAMPLE_FILE = 'sample-route.ts'
const SAMPLE_LINE = 'export const parityMarker = 42'
const SANDBOX_UNAVAILABLE_RE = /unavailable without a workspace sandbox/

const cast = <T>(value: object): T => value as unknown as T

/** Loopback target: echoes the presented credential beside a target-minted token (header + body). */
function startTarget(): Promise<Server> {
  const srv = createServer((req, res) => {
    const body = JSON.stringify({
      path: req.url,
      csrf: TARGET_CSRF,
      echoedAuth: req.headers['authorization'] ?? null,
    })
    res.writeHead(200, { 'content-type': 'application/json', 'x-csrf-token': TARGET_CSRF })
    res.end(body)
  })
  return new Promise(resolve => srv.listen(0, '127.0.0.1', () => resolve(srv)))
}

/**
 * Hermetic stand-in for a worker session's `shell_exec` op (real `/bin/bash -c` rooted at the repo, as the worker
 * container runs it over `/repos`). Both runtimes are bound to this ONE backing path.
 */
function localShellSession(repoRoot: string): Required<RuntimeShellSession> {
  return {
    shellExec: (req, signal) =>
      new Promise(resolve => {
        const started = Date.now()
        execFile(
          '/bin/bash',
          ['-c', req.command],
          { cwd: repoRoot, signal, timeout: req.timeoutMs ?? 10_000 },
          (err, stdout, stderr) => {
            const code = err && typeof err.code === 'number' ? err.code : err ? 1 : 0
            resolve({
              exitCode: code,
              stdout: String(stdout),
              stderr: String(stderr),
              timedOut: false,
              durationMs: Date.now() - started,
              signal: null,
              totalBytes: Buffer.byteLength(String(stdout)) + Buffer.byteLength(String(stderr)),
              truncated: false,
            })
          },
        )
      }),
  }
}

/** Seam broker transport: injects the persona credential, returns heuristic-redacted text + the raw capture. */
function seamTransport(): (req: EngineHttpRequest) => Promise<EngineHttpResponse> {
  let n = 0
  return async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.principalId === 'victim') headers['authorization'] = PERSONA_BEARER
    const res = await fetch(new URL(req.path, req.origin), {
      method: req.method,
      headers,
      ...(req.body !== undefined && req.method !== 'GET' ? { body: req.body } : {}),
    })
    const raw = await res.text()
    const resHeaders = Object.fromEntries(res.headers.entries())
    return attachRawCapture(
      {
        status: res.status,
        exchangeId: `ex-${++n}`,
        headers: resHeaders,
        bodyText: raw.replaceAll(PERSONA_BEARER, '[REDACTED]'),
      },
      {
        body: raw,
        headers: resHeaders,
        secrets: [{ value: PERSONA_BEARER, placeholder: '[REDACTED]' }],
      },
    )
  }
}

const rejectedVerdict = (): VerifyFindingOutcome => ({
  verified: false,
  failureCode: 'probe_not_ok_or_empty_data',
  rejectedBy: 'kernel:tenancy_canary',
  offendingKey: null,
  responsePreview: '',
  nextHint: 'boundary held',
  round: 1,
  mode: 'A',
})

function buildSeam(
  origin: string,
  repoRoot: string,
  transcriptDir: string,
  shell: ReturnType<typeof localShellSession>,
): V9Option7ExecutionSeam {
  const pool = {
    acquire: async () => ({
      server: {},
      session: { close: async () => undefined, shellExec: shell.shellExec },
      release: async () => undefined,
    }),
  }
  return cast<V9Option7ExecutionSeam>({
    storage: {
      event: () => undefined,
      listEndpoints: () => [],
      run: (id: string) => ({ id, approvedPersonaIds: ['victim'], budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: seamTransport(),
    allowedOrigins: [origin],
    hostRolePremises: [],
    principals: [
      {
        id: 'victim',
        tenantId: 'tenant-a',
        role: 'member',
        privilegeTier: 'low',
        authState: 'active',
        multiTenant: false,
      },
    ],
    v9RepoDir: repoRoot,
    swarmRuntime: {
      factLog: new HostFactLog({ signingKey: randomBytes(32).toString('hex'), runId: 'run-seam' }),
      personas: new Map([['victim', {}]]),
      verifyFinding: async () => rejectedVerdict(),
      hostBreaker: { check: () => ({ quarantined: false }) },
      sandboxReplPool: pool,
      closeSandboxRepl: async () => undefined,
    },
    transcript: { directory: transcriptDir, sessionId: 'parity-session' },
    onTurn: () => undefined,
  })
}

interface Subject {
  readonly name: string
  readonly rt: KovoScanRuntime & {
    readonly kernel: NonNullable<KovoScanRuntime['kernel']> & {
      runProofScript: (...args: never[]) => unknown
      runExploreScript: (...args: never[]) => unknown
    }
  }
  readonly transcript: RuntimeTranscriptPort
  readonly transcriptDir: string
  counters(): Readonly<Record<string, number>>
  durableTurns(): number
  close(): Promise<void>
}

let target: Server
let origin = ''
let repoRoot = ''
const dirs: string[] = []
const subjects: Subject[] = []

before(async () => {
  target = await startTarget()
  origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  repoRoot = mkdtempSync(join(tmpdir(), 'kovo-port-parity-repo-'))
  dirs.push(repoRoot)
  mkdirSync(join(repoRoot, 'src'))
  writeFileSync(join(repoRoot, 'src', SAMPLE_FILE), `${SAMPLE_LINE}\n`)
  const shell = localShellSession(repoRoot)

  const adapterTranscriptDir = mkdtempSync(join(tmpdir(), 'kovo-port-parity-arena-'))
  dirs.push(adapterTranscriptDir)
  const sink = createArenaTranscriptSink({
    directory: adapterTranscriptDir,
    cellId: 'parity@loopback',
    secrets: [{ value: PERSONA_BEARER, placeholder: '[REDACTED]' }],
  })
  const adapter = createKovoScanRuntime({
    target: `${origin}/`,
    repoDir: repoRoot,
    shellSession: shell,
    personas: { victim: { headers: { authorization: PERSONA_BEARER }, tenant: 'tenant-a' } },
    transcript: sink,
    llm: null,
  })
  subjects.push({
    name: 'createKovoScanRuntime',
    rt: adapter,
    transcript: sink,
    transcriptDir: adapterTranscriptDir,
    counters: () => adapter.counters(),
    durableTurns: () => sink.durableTurns(),
    close: async () => {
      await sink.close()
      adapter.dispose()
    },
  })

  const seamTranscriptDir = mkdtempSync(join(tmpdir(), 'kovo-port-parity-seam-'))
  dirs.push(seamTranscriptDir)
  const bridge = buildCodingSwarmRuntimeFromSeam(
    buildSeam(origin, repoRoot, seamTranscriptDir, shell),
    { id: 'run-seam' },
  )
  subjects.push({
    name: 'buildCodingSwarmRuntimeFromSeam',
    rt: bridge.runtime,
    transcript: bridge.runtime.transcript,
    transcriptDir: seamTranscriptDir,
    counters: () => bridge.snapshot().counters,
    durableTurns: () => bridge.snapshot().durableTranscriptTurns,
    close: async () => void (await bridge.close()),
  })
})

after(async () => {
  for (const s of subjects) await s.close()
  await new Promise<void>(resolve => target.close(() => resolve()))
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const each = (body: (s: Subject) => Promise<void>) => async () => {
  assert.equal(subjects.length, 2)
  for (const s of subjects) await body(s)
}

describe('runtime port parity: createKovoScanRuntime <-> buildCodingSwarmRuntimeFromSeam', () => {
  it(
    'both expose the same live host-port surface',
    each(async s => {
      const { rt } = s
      assert.equal(typeof rt.broker.send, 'function', `${s.name}: broker.send`)
      assert.equal(typeof rt.broker.factLogCount(), 'number', `${s.name}: broker.factLogCount`)
      for (const m of ['prove', 'runProofScript', 'runExploreScript', 'listOracles'] as const) {
        assert.equal(typeof rt.kernel[m], 'function', `${s.name}: kernel.${m}`)
      }
      assert.ok(rt.sandbox, `${s.name}: sandbox port must be bound when a worker shell exists`)
      assert.equal(typeof rt.sandbox.execBash, 'function', `${s.name}: sandbox.execBash`)
      assert.ok(rt.repo, `${s.name}: repo port`)
      assert.equal(typeof rt.transcript?.recordTurn, 'function', `${s.name}: transcript.recordTurn`)
      assert.equal(typeof rt.transcript?.flush, 'function', `${s.name}: transcript.flush`)
      const coverage = rt.coverage as unknown as Record<string, unknown>
      for (const m of [
        'register',
        'settle',
        'frontier',
        'yieldDecision',
        'requestYieldOrComplete',
        'claimNextObligation',
        'getSummary',
        'exportSnapshot',
      ]) {
        assert.equal(typeof coverage[m], 'function', `${s.name}: coverage.${m}`)
      }
      assert.equal(typeof rt.getCoverageSummary, 'function', `${s.name}: getCoverageSummary`)
    }),
  )

  it('coverage summaries share one shape', async () => {
    const shapes = subjects.map(s => Object.keys(s.rt.getCoverageSummary!()).sort())
    assert.deepEqual(shapes[0], shapes[1])
    for (const k of ['obligations', 'byOutcome', 'yieldDecision'])
      assert.ok(shapes[0]!.includes(k), k)
  })

  it(
    'broker.send returns the exact-scrubbed view: target tokens intact, persona credential redacted',
    each(async s => {
      const res = await s.rt.broker.send('victim', { method: 'GET', url: `${origin}/api/profile` })
      assert.equal(res.status, 200, s.name)
      assert.ok(res.headers['x-kovo-exchange-id'], `${s.name}: exchange id header`)
      assert.equal(
        res.headers['x-csrf-token'],
        TARGET_CSRF,
        `${s.name}: target header token readable`,
      )
      assert.ok(res.body.includes(TARGET_CSRF), `${s.name}: target body token readable`)
      assert.ok(!res.body.includes(PERSONA_BEARER), `${s.name}: persona credential scrubbed`)
      assert.ok(
        !res.body.includes(PERSONA_BEARER.slice('Bearer '.length)),
        `${s.name}: bare token scrubbed`,
      )
      assert.equal(JSON.parse(res.body).path, '/api/profile', s.name)
    }),
  )

  it(
    'sandbox.execBash runs ls / cat inside repoRoot (never the exit-127 no-sandbox floor)',
    each(async s => {
      const ls = await s.rt.sandbox!.execBash({ command: 'ls src' })
      assert.equal(ls.exitCode, 0, `${s.name}: ${ls.stderr}`)
      assert.notEqual(ls.exitCode, 127, s.name)
      assert.ok(ls.stdout.includes(SAMPLE_FILE), `${s.name}: ${ls.stdout}`)
      const cat = await s.rt.sandbox!.execBash({ command: `cat src/${SAMPLE_FILE}` })
      assert.equal(cat.exitCode, 0, `${s.name}: ${cat.stderr}`)
      assert.ok(cat.stdout.includes(SAMPLE_LINE), s.name)
      assert.doesNotMatch(
        `${ls.stdout}${ls.stderr}${cat.stdout}${cat.stderr}`,
        SANDBOX_UNAVAILABLE_RE,
      )
      assert.ok((s.counters()['sandbox.shell_exec.calls'] ?? 0) >= 2, s.name)
      const slice = await s.rt.repo!.readSlice(`src/${SAMPLE_FILE}`, 1, 1)
      assert.ok(slice.includes(SAMPLE_LINE), `${s.name}: repo.readSlice`)
    }),
  )

  it(
    'kernel.runProofScript counts as a kernel.prove_calls attempt on both runtimes',
    each(async s => {
      const before = s.counters()['kernel.prove_calls'] ?? 0
      const out = (await s.rt.kernel.runProofScript({
        oracle: 'cross_tenant_read',
        mode: 'read',
        targetPath: '/api/records/101',
        script: `await kovo.http('victim', { method: 'GET', url: '/api/records/101', role: 'control' });`,
      } as never)) as { confirmed: boolean }
      assert.equal(typeof out.confirmed, 'boolean', s.name)
      assert.equal(s.counters()['kernel.prove_calls'], before + 1, `${s.name}: prove_calls`)
    }),
  )

  it(
    'kernel.runExploreScript and kernel.prove are live on both runtimes',
    each(async s => {
      const explore = (await s.rt.kernel.runExploreScript({
        script: `const r = await kovo.http('victim', { method: 'GET', url: '/api/explore' }); return r.status`,
      } as never)) as { ok: boolean; returnValue?: unknown; error?: unknown }
      assert.equal(explore.ok, true, `${s.name}: ${JSON.stringify(explore.error)}`)
      assert.equal(explore.returnValue, 200, s.name)
      const before = s.counters()['kernel.prove_calls'] ?? 0
      const proved = await s.rt.kernel.prove({
        oracle: 'tenancy_canary',
        hypothesis: 'parity probe',
        evidenceRefs: ['not-an-exchange'],
      })
      assert.equal(proved.confirmed, false, s.name)
      assert.equal(s.counters()['kernel.prove_calls'], before + 1, `${s.name}: prove counted`)
    }),
  )

  it(
    'transcript.recordTurn + flush commits durable agent-session turns on both runtimes',
    each(async s => {
      const t = s.transcript
      await t.recordTurn({ sessionId: 'w1', turnIndex: 0, role: 'system', content: 'sys' })
      await t.recordTurn({ sessionId: 'w1', turnIndex: 1, role: 'assistant', content: 'plan' })
      await t.recordTurn({
        sessionId: 'w1',
        turnIndex: 2,
        role: 'tool',
        toolName: 'bash',
        content: 'exit 0',
      })
      await t.recordTurn({ sessionId: 'w1', turnIndex: 3, role: 'assistant', content: 'done' })
      await t.flush()
      assert.ok(s.durableTurns() > 0, `${s.name}: durable turns ${s.durableTurns()}`)
      const sessions = join(s.transcriptDir, 'agent-sessions')
      assert.ok(existsSync(sessions), `${s.name}: agent-sessions dir`)
      assert.ok(
        readdirSync(sessions).some(f => f.endsWith('.sqlite')),
        `${s.name}: agent-sessions/<session>.sqlite`,
      )
    }),
  )
})

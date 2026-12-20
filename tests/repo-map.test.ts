/**
 * Turn-0 LLM Repo-Map & AuthZ Audit (`repo-map-recon.ts`, `tool-conversation.ts`, `repo-map-validator.ts`), hermetic
 * (`$0`, zero live LLM calls): a scripted `SwarmLlmPort` drives the real recon over a real temp polyglot repo, and the
 * fake workspace runs each `bash` call with real `bash` against host dirs standing in for `/repos`, `/kovo-shared` and
 * `/kovo-scratch` (test-authored commands only).
 *
 * Paired acceptance:
 *   - TP-1 / TP-2: one recon over Java/Spring + Python/Django + Ruby/Rails + .NET/C# + PHP/Symfony publishes every
 *     state-changing route with exact handler refs, each unguarded sibling in `highValue`, auth files and the tenant key
 *     (`refsDropped: 0`, `sourceOnly > 0`), only after the floor settled;
 *   - NT-1: fabricated paths, out-of-range lines, absolute / `..` / secret (`.env`) refs drop fail-closed
 *     (`refsDropped`, `repo_map.ref_dropped`) and never reach the plane doc;
 *   - NT-2: `--no-llm` skips with zero counters and no workspace (floor-only parity); black-box / `--focus-report` /
 *     no-workspace / stopped runs skip with their reason.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import type { RuntimeSandboxExecOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { launchRepoMapRecon } from '../src/server/engine/coding-swarm/repo-map/repo-map-recon.ts'
import type {
  RepoMapHighValue,
  RepoMapOutcome,
  RepoMapRoute,
} from '../src/server/engine/coding-swarm/repo-map/repo-map-types.ts'
import { validateRepoMapArtifact } from '../src/server/engine/coding-swarm/repo-map/repo-map-validator.ts'
import type {
  SwarmSandboxPort,
  SwarmWorkspace,
} from '../src/server/engine/coding-swarm/run-artifacts.ts'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { SessionShell } from '../src/server/engine/coding-swarm/session-shell.ts'
import {
  emptyShellHealthTally,
  type ShellHealthTally,
  WorkerShellHealth,
} from '../src/server/engine/coding-swarm/shell-health.ts'
import {
  runToolConversation,
  type ToolConversationSpec,
} from '../src/server/engine/coding-swarm/tool-conversation.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  TURN0_STACKS,
  turn0GoodMap,
  turn0ScenarioFiles,
} from './helpers/turn0-repo-map-fixtures.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tempDir = (tag: string): string => {
  const d = mkdtempSync(join(tmpdir(), `kovo-turn0-${tag}-`))
  dirs.push(d)
  return d
}

/** A polyglot repo: each stack's files under `<stack>/`, plus a secret `.env` the walk listed. */
function polyglotRepo(): { readonly root: string; readonly files: string[] } {
  const root = tempDir('repo')
  const files: string[] = []
  for (const stack of TURN0_STACKS)
    for (const [rel, text] of turn0ScenarioFiles(stack)) {
      const path = `${stack}/${rel}`
      mkdirSync(dirname(join(root, path)), { recursive: true })
      writeFileSync(join(root, path), text)
      files.push(path)
    }
  writeFileSync(join(root, '.env'), 'TOKEN=x\n')
  files.push('.env')
  return { root, files }
}

const mergedMap = (): Record<string, unknown> => {
  const maps = TURN0_STACKS.map(s => turn0GoodMap(s, `${s}/`) as Record<string, unknown[]>)
  return {
    schema: 'kovo-repo-map/v1',
    routes: maps.flatMap(m => m.routes),
    authFiles: maps.flatMap(m => m.authFiles),
    tenancy: { ...(turn0GoodMap('java-spring').tenancy as object), principalFrom: [] },
    highValue: maps.flatMap(m => m.highValue),
  }
}

interface Harness {
  readonly rt: MinimalSwarmRuntime
  readonly plane: string
  readonly scratch: string
  readonly counts: Map<string, number>
  readonly requests: SwarmLlmRequest[]
  readonly released: PromiseWithResolvers<void>
  opened: number
  releasedCount: number
}

/** The fake workspace shell: real `bash`, the container mounts rewritten to the harness's host dirs. */
function hostBash(repo: string, plane: string, scratch: string) {
  return async (req: { command: string }): Promise<RuntimeSandboxExecOutcome> => {
    const command = req.command
      .replaceAll('/kovo-scratch', scratch)
      .replaceAll('/kovo-shared', plane)
      .replaceAll('/repos', repo)
    const r = spawnSync('bash', ['-c', command], { encoding: 'utf8' })
    const out = `${r.stdout}${r.stderr}`
    return {
      exitCode: r.status ?? 1,
      signal: null,
      timedOut: false,
      durationMs: 1,
      totalBytes: Buffer.byteLength(out),
      truncated: false,
      stdout: r.stdout,
      stderr: r.stderr,
    }
  }
}

function harness(
  opts: { readonly repoFiles?: boolean; readonly observed?: string[] } = {},
): Harness {
  const repo = polyglotRepo()
  const plane = tempDir('plane')
  const scratch = tempDir('scratch')
  if (opts.repoFiles !== false)
    writeFileSync(join(plane, 'repo-files.txt'), `${repo.files.join('\n')}\n`)
  const declared = [
    { method: 'DELETE', pathTemplate: '/api/v1/orgs/{orgId}/invoices/{id}' },
    { method: 'GET', pathTemplate: '/health' },
  ]
  writeFileSync(
    join(plane, 'openapi-routes.jsonl'),
    declared.map(r => `${JSON.stringify(r)}\n`).join(''),
  )
  const h: Harness = {
    rt: null as unknown as MinimalSwarmRuntime,
    plane,
    scratch,
    counts: new Map(),
    requests: [],
    released: Promise.withResolvers<void>(),
    opened: 0,
    releasedCount: 0,
  }
  const workspace: SwarmWorkspace = {
    scratchDir: scratch,
    mountedAt: '/kovo-scratch',
    shared: { hostDir: plane, mountedAt: '/kovo-shared' },
    sandbox: { execBash: hostBash(repo.root, plane, scratch) },
    bindBuiltinRelayDispatcher: () => () => undefined,
    release: async () => {
      h.releasedCount += 1
      h.released.resolve()
    },
  }
  const observed = (opts.observed ?? []).map(t => {
    const [method = '', pathTemplate = ''] = t.split(' ')
    return { method, pathTemplate }
  })
  const rt = {
    runId: 'run-1',
    repo: { rootDir: repo.root, readSlice: async () => '' },
    vault: { listTemplates: () => observed },
    surface: { read: () => null },
    openWorkspace: async () => {
      h.opened += 1
      return workspace
    },
  }
  return Object.assign(h, { rt: rt as unknown as MinimalSwarmRuntime })
}

const usage = { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0.001 }
let callSeq = 0
const bashTurn = (command: string): SwarmLlmResponse => ({
  text: '',
  toolCalls: [
    {
      id: `c${++callSeq}`,
      type: 'function',
      function: { name: 'bash', arguments: JSON.stringify({ command }) },
    },
  ],
  finishReason: 'tool_calls',
  usage,
  model: 'flash',
})
const textTurn = (text: string): SwarmLlmResponse => ({
  text,
  toolCalls: [],
  finishReason: 'stop',
  usage,
  model: 'flash',
})
const writeMap = (doc: unknown): string =>
  `cat > /kovo-scratch/repo-map.json <<'EOF'\n${typeof doc === 'string' ? doc : JSON.stringify(doc)}\nEOF`

/** A scripted LLM: each request is recorded, then answered by `next(turn, req)`. */
function scriptedLlm(
  h: Harness,
  next: (turn: number, req: SwarmLlmRequest) => Promise<SwarmLlmResponse> | SwarmLlmResponse,
): SwarmLlmPort {
  return {
    model: 'flash',
    complete: async req => {
      h.requests.push(req)
      return next(req.conversation?.turn ?? -1, req)
    },
    calls: () => h.requests.length,
    spendUsd: () => 0,
  }
}
const fromList =
  (turns: readonly SwarmLlmResponse[]) =>
  (turn: number): SwarmLlmResponse => {
    const r = turns[turn]
    if (r === undefined) throw new Error(`unscripted turn ${turn}`)
    return r
  }

function launch(
  h: Harness,
  llm: SwarmLlmPort | null,
  o: {
    readonly signal?: AbortSignal
    readonly floor?: Promise<void>
    readonly deadlineMs?: number
    readonly focusReport?: { sharedDoc: string }
    readonly rt?: MinimalSwarmRuntime
  } = {},
): Promise<RepoMapOutcome> {
  return launchRepoMapRecon({
    srt: o.rt ?? h.rt,
    cfg: {
      target: 'http://app-a.test',
      ...(o.deadlineMs !== undefined ? { deadlineMs: o.deadlineMs } : {}),
      ...(o.focusReport ? { focusReport: o.focusReport } : {}),
    },
    llm,
    signal: o.signal ?? new AbortController().signal,
    floorSettled: o.floor ?? Promise.resolve(),
    counter: (name, delta = 1) => h.counts.set(name, (h.counts.get(name) ?? 0) + delta),
    now: Date.now,
  })
}

const lastUser = (req: SwarmLlmRequest): string => {
  const m = req.messages[req.messages.length - 1]
  assert.equal(m?.role, 'user')
  return m?.content ?? ''
}

describe('Turn-0 repo map: TP (polyglot recon)', () => {
  test('TP-1/TP-2: five stacks map with exact refs, unguarded siblings flagged, published after the floor', async () => {
    const h = harness({
      observed: ['POST /java-x/{id}', 'DELETE /api/v1/orgs/:orgId/invoices/:id'],
    })
    const llm = scriptedLlm(
      h,
      fromList([
        bashTurn('wc -l /kovo-shared/repo-files.txt && ls /repos'),
        bashTurn(writeMap(mergedMap())),
        textTurn('repo map written'),
      ]),
    )
    const floor = Promise.withResolvers<void>()
    let settled = false
    const pending = launch(h, llm, { floor: floor.promise }).then(o => {
      settled = true
      return o
    })
    await h.released.promise
    for (let i = 0; i < 5; i++) await new Promise(r => setImmediate(r))
    assert.equal(settled, false, 'route gaps wait for the floor')
    floor.resolve()
    const o = await pending
    assert.equal(o.kind, 'published', JSON.stringify(o))
    if (o.kind !== 'published') return
    assert.equal(o.refsDropped, 0)
    assert.equal(o.turns, 3)
    assert.equal(o.artifact.routes.length, 10)
    assert.equal(o.artifact.highValue.length, 5)
    assert.equal(o.artifact.authFiles.length, 5)
    assert.equal(o.artifact.tenancy.model, 'multi_tenant')
    assert.equal(o.artifact.tenancy.tenantKey, 'orgId')
    for (const stack of TURN0_STACKS) {
      const hv: RepoMapHighValue | undefined = o.artifact.highValue.find(x =>
        x.at.file.startsWith(`${stack}/`),
      )
      const route: RepoMapRoute | undefined = o.artifact.routes.find(
        r => r.stateChanging && r.guards.length === 0 && r.handler.file === hv?.at.file,
      )
      assert.ok(hv !== undefined && route !== undefined, stack)
      assert.equal(route.handler.line, hv.at.line, stack)
    }
    // 10 distinct route keys; the declared DELETE invoice route is the only spec overlap; 1 observed template matches.
    assert.deepEqual(o.gaps, { sourceOnly: 9, specOnly: 1, unobserved: 9 })
    // Spend and wall are run telemetry (counters), never dead outcome fields.
    assert.ok((h.counts.get('repo_map.spend_micro_usd') ?? 0) > 0)
    assert.ok(h.counts.has('repo_map.wall_ms') && (h.counts.get('repo_map.wall_ms') ?? -1) >= 0)
    assert.ok(!('spendUsd' in o) && !('wallMs' in o))
    const doc = JSON.parse(readFileSync(join(h.plane, 'repo-map.json'), 'utf8')) as unknown
    assert.deepEqual(doc, JSON.parse(JSON.stringify(o.artifact)))
    assert.equal(h.opened, 1)
    assert.equal(h.releasedCount, 1)
    // One conversation over the run's port: `default` role, bash only, append-only turns 0..2.
    assert.deepEqual(
      h.requests.map(r => r.conversation),
      [0, 1, 2].map(turn => ({ id: 'run-1:repo-map', turn })),
    )
    for (const r of h.requests) {
      assert.equal(r.modelRole, 'default')
      assert.deepEqual(r.tools, CODING_SWARM_TOOLS)
    }
    const [first, , third] = h.requests
    assert.ok(first!.messages[0]!.content!.includes('"schema": "kovo-repo-map/v1"'))
    assert.match(first!.messages[1]!.content!, /wall=\d+s/)
    assert.deepEqual(
      third!.messages.slice(0, first!.messages.length),
      first!.messages,
      'KV prefix preserved',
    )
    assert.match(String(third!.messages[3]?.content), /repo-files\.txt/)
    assert.equal(h.counts.get('repo_map.outcome.published'), 1)
    assert.equal(h.counts.get('repo_map.routes'), 10)
    assert.equal(h.counts.get('repo_map.turns'), 3)
    assert.equal(h.counts.has('repo_map.ref_dropped'), false)
  })

  test('a reply without a valid file gets the raw reason, then the written map publishes', async () => {
    const h = harness()
    const llm = scriptedLlm(
      h,
      fromList([
        textTurn('I mapped it.'),
        bashTurn(writeMap('{"schema": "kovo-repo-map/v1", "routes": [')),
        textTurn('written'),
        bashTurn(writeMap(turn0GoodMap('ruby-rails', 'ruby-rails/'))),
        textTurn('fixed'),
      ]),
    )
    const o = await launch(h, llm)
    assert.equal(o.kind, 'published', JSON.stringify(o))
    assert.match(
      lastUser(h.requests[1]!),
      /^\[host notice\] \/kovo-scratch\/repo-map\.json does not exist/,
    )
    assert.match(
      lastUser(h.requests[3]!),
      /^\[host notice\] \/kovo-scratch\/repo-map\.json is not JSON/,
    )
    assert.equal(h.counts.get('repo_map.settle_retry.no_file'), 1)
    assert.equal(h.counts.get('repo_map.settle_retry.malformed'), 1)
  })

  test('a text-only answer to the notice ran no tool: the recon ends instead of repeating the notice', async () => {
    const h = harness()
    const llm = scriptedLlm(h, () => textTurn('I mapped it.'))
    const o = await launch(h, llm)
    assert.deepEqual(o, {
      kind: 'failed',
      reason: 'no_file',
      detail: '/kovo-scratch/repo-map.json does not exist',
    })
    assert.equal(h.requests.length, 2)
    assert.match(
      lastUser(h.requests[1]!),
      /^\[host notice\] \/kovo-scratch\/repo-map\.json does not exist/,
    )
    assert.equal(h.counts.get('repo_map.settle_retry.no_file'), 1)
    assert.equal(h.counts.get('repo_map.turns'), 2)
  })
})

describe('Turn-0 repo map: NT-1 (hallucinated / secret refs drop fail-closed)', () => {
  const files = new Set(['src/a.ts', '.env', 'src/b.ts'])
  const lineCount = (rel: string): number | null =>
    rel === 'src/a.ts' ? 10 : rel === 'src/b.ts' ? 3 : 1
  const route = (handler: unknown, guards: unknown[] = []) => ({
    method: 'post',
    path: '/x/{id}',
    handler,
    guards,
    stateChanging: true,
    principalScope: 'tenant',
  })

  test('validateRepoMapArtifact jails every ref and counts each drop', () => {
    const v = validateRepoMapArtifact(
      {
        schema: 'kovo-repo-map/v1',
        routes: [
          route({ file: 'src/a.ts', line: 4 }, [
            { file: 'src/b.ts', line: 3 },
            { file: 'src/b.ts', line: 4 },
          ]),
          route({ file: 'src/fabricated.ts', line: 1 }),
          route({ file: 'src/a.ts', line: 9999 }),
          route({ file: '.env', line: 1 }),
          route({ file: '/repos/src/a.ts', line: 1 }),
          route({ file: '../src/a.ts', line: 1 }),
          route({ file: 'src/a.ts', line: 0 }),
          route({ file: 'src/a.ts', line: 1.5 }),
          { method: 'GET', path: '/y', handler: { file: 'src/a.ts', line: 1 }, guards: [] },
          'not a route',
        ],
        authFiles: [
          { at: { file: 'src/b.ts', line: 1 }, kind: 'policy', note: 'n' },
          { at: { file: '.env', line: 1 }, kind: 'config', note: 'secret' },
        ],
        tenancy: {
          model: 'sharded',
          tenantKey: 'org',
          principalFrom: [{ file: 'src/zzz.ts', line: 1 }],
          roles: [1, 'a'],
        },
        highValue: [{ route: 'POST /x', why: 'w', at: { file: 'src/a.ts', line: 11 } }],
      },
      files,
      lineCount,
    )
    assert.ok(v !== null)
    // 1 guard + 7 handlers + 2 malformed routes + 1 auth file + 1 principalFrom + 1 high-value anchor.
    assert.equal(v.refsDropped, 13)
    assert.deepEqual(v.artifact.routes, [
      {
        method: 'POST',
        path: '/x/{id}',
        handler: { file: 'src/a.ts', line: 4 },
        guards: [{ file: 'src/b.ts', line: 3 }],
        stateChanging: true,
        principalScope: 'tenant',
      },
    ])
    assert.deepEqual(v.artifact.authFiles, [
      { at: { file: 'src/b.ts', line: 1 }, kind: 'policy', note: 'n' },
    ])
    assert.deepEqual(v.artifact.tenancy, {
      model: 'unknown',
      tenantKey: 'org',
      principalFrom: [],
      roles: ['a'],
    })
    assert.deepEqual(v.artifact.highValue, [])
    for (const notRepoMap of [
      null,
      [],
      { schema: 'kovo-repo-map/v2', routes: [], authFiles: [], highValue: [] },
    ])
      assert.equal(validateRepoMapArtifact(notRepoMap, files, lineCount), null)
    assert.equal(
      validateRepoMapArtifact({ schema: 'kovo-repo-map/v1', routes: [] }, files, lineCount),
      null,
    )
  })

  test('a recon citing hallucinated refs publishes only the jailed rows and counts the drops', async () => {
    const h = harness()
    const doc = turn0GoodMap('java-spring', 'java-spring/') as Record<
      string,
      Record<string, unknown>[]
    >
    doc.routes!.push({
      ...doc.routes![0]!,
      handler: { file: 'java-spring/src/Fake.java', line: 3 },
    })
    doc.highValue!.push({ route: 'GET /x', why: 'w', at: { file: '.env', line: 1 } })
    doc.authFiles!.push({
      at: { file: 'java-spring/src/main/java/com/acme/security/TenantFilter.java', line: 9999 },
    })
    const llm = scriptedLlm(h, fromList([bashTurn(writeMap(doc)), textTurn('done')]))
    const o = await launch(h, llm)
    assert.equal(o.kind, 'published', JSON.stringify(o))
    if (o.kind !== 'published') return
    assert.equal(o.refsDropped, 3)
    assert.equal(h.counts.get('repo_map.ref_dropped'), 3)
    const published = readFileSync(join(h.plane, 'repo-map.json'), 'utf8')
    for (const bad of ['Fake.java', '.env', '9999'])
      assert.equal(published.includes(bad), false, bad)
  })
})

describe('Turn-0 repo map: NT-2 (skip parity) and settlement faults', () => {
  test('--no-llm skips with zero counters and never opens a workspace', async () => {
    const h = harness()
    assert.deepEqual(await launch(h, null), { kind: 'skipped', reason: 'no_llm' })
    assert.equal(h.counts.size, 0)
    assert.equal(h.opened, 0)
  })

  test('black-box, --focus-report, no-workspace and stopped runs skip with their reason', async () => {
    const h = harness()
    const llm = scriptedLlm(h, () => {
      throw new Error('never called')
    })
    const base = h.rt as unknown as Record<string, unknown>
    const cases: [RepoMapOutcome, string][] = [
      [
        await launch(h, llm, { rt: { ...base, repo: null } as unknown as MinimalSwarmRuntime }),
        'blackbox',
      ],
      [
        await launch(h, llm, { focusReport: { sharedDoc: 'external-report.json' } }),
        'focus_report',
      ],
      [
        await launch(h, llm, {
          rt: { ...base, openWorkspace: undefined } as unknown as MinimalSwarmRuntime,
        }),
        'no_workspace',
      ],
      [await launch(h, llm, { signal: AbortSignal.abort() }), 'stopped'],
    ]
    for (const [o, reason] of cases) {
      assert.deepEqual(o, { kind: 'skipped', reason })
      assert.equal(h.counts.get(`repo_map.outcome.skipped.${reason}`), 1)
    }
    assert.equal(h.opened, 0)
    assert.equal(h.requests.length, 0)
  })

  test('the wall ends the recon with one wrap-up notice; a valid file written before it still publishes', async () => {
    for (const writes of [false, true]) {
      const h = harness()
      const llm = scriptedLlm(h, async (turn, req) => {
        await new Promise(r => setTimeout(r, 15))
        if (req.signal?.aborted) throw new Error('aborted')
        return bashTurn(
          turn === 0 && writes ? writeMap(turn0GoodMap('php-symfony', 'php-symfony/')) : 'true',
        )
      })
      const o = await launch(h, llm, { deadlineMs: Date.now() + 300 })
      if (writes) {
        assert.equal(o.kind, 'published', JSON.stringify(o))
        assert.equal(h.counts.get('repo_map.published_unsettled'), 1)
      } else
        assert.deepEqual(o, {
          kind: 'failed',
          reason: 'wall_exhausted',
          detail: '/kovo-scratch/repo-map.json does not exist',
        })
      const notices = h.requests
        .at(-1)!
        .messages.filter(
          m => m.role === 'user' && String(m.content).startsWith('[host notice] wall='),
        )
      assert.equal(notices.length, 1, 'exactly one soft wrap-up notice')
      assert.equal(h.releasedCount, 1)
    }
  })

  test('a run stop mid-recon skips (stopped); a provider fault fails (provider_error); no repo-files.txt fails', async () => {
    const stop = new AbortController()
    const h1 = harness()
    const llm1 = scriptedLlm(h1, (_t, req) => {
      stop.abort()
      return Promise.reject(req.signal?.reason ?? new Error('aborted'))
    })
    assert.deepEqual(await launch(h1, llm1, { signal: stop.signal }), {
      kind: 'skipped',
      reason: 'stopped',
    })
    assert.equal(h1.releasedCount, 1)
    const h2 = harness()
    const llm2 = scriptedLlm(h2, () => Promise.reject(new Error('HTTP 503 upstream')))
    assert.deepEqual(await launch(h2, llm2), {
      kind: 'failed',
      reason: 'provider_error',
      detail: 'HTTP 503 upstream',
    })
    assert.equal(h2.counts.get('repo_map.outcome.failed.provider_error'), 1)
    const h3 = harness({ repoFiles: false })
    const o3 = await launch(h3, scriptedLlm(h3, fromList([])))
    assert.deepEqual(o3, {
      kind: 'failed',
      reason: 'workspace_error',
      detail: 'repo-files.txt is absent on the run-shared plane',
    })
    assert.equal(h3.requests.length, 0)
    assert.equal(h3.releasedCount, 1)
    assert.equal(existsSync(join(h3.plane, 'repo-map.json')), false)
  })
})

describe('runToolConversation', () => {
  test('usage results for unknown tools, malformed args and stdin; a declined settle ends refused', async () => {
    const h = harness()
    const call = (name: string, args: string) => ({
      ...bashTurn('true'),
      toolCalls: [
        { id: `x${++callSeq}`, type: 'function' as const, function: { name, arguments: args } },
      ],
    })
    const llm = scriptedLlm(
      h,
      fromList([
        call('finish_scan', '{}'),
        call('bash', 'not json'),
        call('bash', JSON.stringify({ command: 'cat', stdin: 'x' })),
        call('bash', JSON.stringify({ command: 'exit 3' })),
        textTurn('nothing to add'),
      ]),
    )
    const sandbox = { execBash: hostBash(h.scratch, h.plane, h.scratch) }
    const r = await runToolConversation<never>(conversationSpec(h, llm, sandbox))
    assert.deepEqual(r, { kind: 'ended', reason: 'refused', detail: 'nothing to add', turns: 5 })
    const tools = h.requests
      .at(-1)!
      .messages.filter(m => m.role === 'tool')
      .map(m => m.content)
    assert.match(String(tools[0]), /unknown tool 'finish_scan'; the only tool is bash/)
    assert.match(String(tools[1]), /^exit=2\nbash: arguments must be a JSON object/)
    assert.match(String(tools[2]), /^exit=2\nbash: stdin is only accepted by kovo-\* builtins/)
    assert.equal(tools[3], 'exit=3\n')
  })

  // pmr-08b528c89929: the conversation runs the worker loop's own tool path, never a drifted second one.
  test('worker-path parity: empty stdin runs, KOVO_SCRATCH env, spill-before-append, builtins refused', async () => {
    const h = harness()
    const seen: { env?: Record<string, string> }[] = []
    const run = hostBash(h.scratch, h.plane, h.scratch)
    const sandbox: Pick<SwarmSandboxPort, 'execBash'> = {
      execBash: async req => {
        seen.push(req)
        return run(req)
      },
    }
    const call = (args: Record<string, unknown>) => ({
      ...bashTurn('true'),
      toolCalls: [
        {
          id: `p${++callSeq}`,
          type: 'function' as const,
          function: { name: 'bash', arguments: JSON.stringify(args) },
        },
      ],
    })
    const llm = scriptedLlm(
      h,
      fromList([
        call({ command: 'echo ran', stdin: '' }),
        call({ command: "head -c 5000 /dev/zero | tr '\\0' x" }),
        call({ command: 'kovo-run --help' }),
        textTurn('done'),
      ]),
    )
    const tally = emptyShellHealthTally()
    const spec = conversationSpec(h, llm, sandbox, { tally, toolOutputMaxBytes: 1024 })
    const r = await runToolConversation<never>(spec)
    assert.equal(r.kind, 'ended')
    const tools = h.requests
      .at(-1)!
      .messages.filter(m => m.role === 'tool')
      .map(m => String(m.content))
    assert.equal(tools[0], 'exit=0\nran\n') // `stdin: ""` is no stdin (worker-loop parity)
    assert.match(tools[1]!, /^exit=0 \(.*\/kovo-scratch\/outputs\/call-2\.txt/)
    assert.ok(Buffer.byteLength(tools[1]!) < 5000, 'the inline result is a bounded preview')
    assert.equal(readFileSync(join(h.scratch, 'outputs', 'call-2.txt'), 'utf8'), 'x'.repeat(5000))
    assert.match(tools[2]!, /^exit=2\nbash: host builtins \(kovo-run, kovo-board\) are not served/)
    assert.deepEqual(
      seen.map(s => s.env),
      [{ KOVO_SCRATCH: '/kovo-scratch' }, { KOVO_SCRATCH: '/kovo-scratch' }],
    )
    assert.equal(tally.shellCallsAttempted, 2)
    assert.equal(tally.shellCallsSucceeded, 2)
  })

  test('a sandbox fault ends the conversation (no further turn); the recon reports workspace_error', async () => {
    const h = harness()
    const llm = scriptedLlm(h, fromList([bashTurn('ls /repos'), textTurn('never asked')]))
    const faulty = {
      execBash: () => Promise.reject(new Error('Worker session cannot shell_exec.')),
    }
    const tally = emptyShellHealthTally()
    const r = await runToolConversation<never>(conversationSpec(h, llm, faulty, { tally }))
    assert.equal(tally.sandboxInfraErrors, 1) // the shared shell path tallied the fault
    assert.deepEqual(r, {
      kind: 'ended',
      reason: 'sandbox_error',
      detail: 'bash: sandbox error: Error: Worker session cannot shell_exec.',
      turns: 1,
    })
    assert.equal(h.requests.length, 1)
    const h2 = harness()
    const ws = await h2.rt.openWorkspace!('probe', new AbortController().signal)
    const rt = {
      ...h2.rt,
      openWorkspace: async () => ({ ...ws, sandbox: { ...ws.sandbox, ...faulty } }),
    }
    const o = await launch(h2, scriptedLlm(h2, fromList([bashTurn('ls /repos')])), {
      rt: rt as unknown as MinimalSwarmRuntime,
    })
    assert.deepEqual(o, {
      kind: 'failed',
      reason: 'workspace_error',
      detail: 'bash: sandbox error: Error: Worker session cannot shell_exec.',
    })
    assert.equal(h2.requests.length, 1)
    assert.equal(h2.counts.get('repo_map.outcome.failed.workspace_error'), 1)
  })
})

function conversationSpec(
  h: Harness,
  llm: SwarmLlmPort,
  sandbox: Pick<SwarmSandboxPort, 'execBash'>,
  o: { readonly tally?: ShellHealthTally; readonly toolOutputMaxBytes?: number } = {},
): ToolConversationSpec<never> {
  const signal = new AbortController().signal
  const shell = new SessionShell({
    scratch: new WorkerScratch(h.scratch, {
      mountedAt: '/kovo-scratch',
      shared: { hostDir: h.plane, mountedAt: '/kovo-shared' },
    }),
    outputsDir: join(h.scratch, 'outputs'),
    toolOutputMaxBytes: o.toolOutputMaxBytes ?? 64 * 1024,
    health: new WorkerShellHealth(o.tally ?? emptyShellHealthTally(), 'c'),
    signal,
    deadlineMs: undefined,
    now: Date.now,
    counter: () => undefined,
  })
  return {
    llm,
    conversationId: 'c',
    modelRole: 'default',
    system: 's',
    opening: 'o',
    tools: CODING_SWARM_TOOLS,
    sandbox,
    shell,
    counter: () => undefined,
    settle: async () => null,
    wrapUpNotice: () => null,
    signal,
  }
}

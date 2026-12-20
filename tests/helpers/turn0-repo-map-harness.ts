/**
 * The hermetic Turn-0 repo-map recon harness (`$0`, zero live LLM calls): a real temp polyglot repo, a fake workspace
 * whose `bash` runs real `bash` against host dirs standing in for `/repos`, `/kovo-shared` and `/kovo-scratch`
 * (test-authored commands only), and a scripted `SwarmLlmPort` driving the real recon.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { RuntimeSandboxExecOutcome } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { launchRepoMapRecon } from '../../src/server/engine/coding-swarm/repo-map/repo-map-recon.ts'
import type { RepoMapOutcome } from '../../src/server/engine/coding-swarm/repo-map/repo-map-types.ts'
import type { SwarmWorkspace } from '../../src/server/engine/coding-swarm/run-artifacts.ts'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../../src/server/engine/coding-swarm/swarm-llm-types.ts'
import type { MinimalSwarmRuntime } from '../../src/server/engine/coding-swarm/worker-loop.ts'
import { TURN0_STACKS, turn0GoodMap, turn0ScenarioFiles } from './turn0-repo-map-fixtures.ts'

const dirs: string[] = []
/** Remove every temp dir the harness created (each test file registers it with `after`). */
export function removeTurn0TempDirs(): void {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
}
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

export const mergedMap = (): Record<string, unknown> => {
  const maps = TURN0_STACKS.map(s => turn0GoodMap(s, `${s}/`) as Record<string, unknown[]>)
  return {
    schema: 'kovo-repo-map/v1',
    routes: maps.flatMap(m => m.routes),
    authFiles: maps.flatMap(m => m.authFiles),
    tenancy: { ...(turn0GoodMap('java-spring').tenancy as object), principalFrom: [] },
    highValue: maps.flatMap(m => m.highValue),
  }
}

export interface Harness {
  readonly rt: MinimalSwarmRuntime
  readonly plane: string
  readonly scratch: string
  readonly counts: Map<string, number>
  /** Every structured run event the recon appended (`telemetry.recordEvent`). */
  readonly events: { kind: string; message: string; detail: Readonly<Record<string, unknown>> }[]
  readonly requests: SwarmLlmRequest[]
  readonly released: PromiseWithResolvers<void>
  opened: number
  releasedCount: number
}

/** The fake workspace shell: real `bash`, the container mounts rewritten to the harness's host dirs. */
export function hostBash(repo: string, plane: string, scratch: string) {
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

export function harness(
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
    events: [],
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
/** A fresh tool-call id (`<prefix><n>`, unique across the test process). */
export const nextCallId = (prefix: string): string => `${prefix}${++callSeq}`
export const bashTurn = (command: string): SwarmLlmResponse => ({
  text: '',
  toolCalls: [
    {
      id: nextCallId('c'),
      type: 'function',
      function: { name: 'bash', arguments: JSON.stringify({ command }) },
    },
  ],
  finishReason: 'tool_calls',
  usage,
  model: 'flash',
})
export const textTurn = (text: string): SwarmLlmResponse => ({
  text,
  toolCalls: [],
  finishReason: 'stop',
  usage,
  model: 'flash',
})
export const writeMap = (doc: unknown): string =>
  `cat > /kovo-scratch/repo-map.json <<'EOF'\n${typeof doc === 'string' ? doc : JSON.stringify(doc)}\nEOF`

/** A scripted LLM: each request is recorded, then answered by `next(turn, req)`. */
export function scriptedLlm(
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
export const fromList =
  (turns: readonly SwarmLlmResponse[]) =>
  (turn: number): SwarmLlmResponse => {
    const r = turns[turn]
    if (r === undefined) throw new Error(`unscripted turn ${turn}`)
    return r
  }

export function launch(
  h: Harness,
  llm: SwarmLlmPort | null,
  o: {
    readonly signal?: AbortSignal
    readonly floor?: Promise<void>
    readonly deadlineMs?: number
    readonly focusReport?: { sharedDoc: string }
    readonly rt?: MinimalSwarmRuntime
    /** The recon's injected clock (default `Date.now`). */
    readonly now?: () => number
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
    event: (kind, message, detail) => h.events.push({ kind, message, detail }),
    now: o.now ?? Date.now,
  })
}

export const lastUser = (req: SwarmLlmRequest): string => {
  const m = req.messages[req.messages.length - 1]
  assert.equal(m?.role, 'user')
  return m?.content ?? ''
}

#!/usr/bin/env node
/**
 * The merge train's compose steps in an awaited child (merge-train-kernel-review-child.mts `runTrainChild`). Composing a
 * tip or resolving a generated-JSON conflict runs row tools through merge-train-manifest-conflict.mts `runOnRowHost`,
 * which blocks its process for a whole pool capacity wait; here that process is never the consumer:
 *   - `buildTipInChild`: merge-batch.mjs `buildTip` (batch, speculative / critical candidate, static attribution);
 *   - `resolveManifestConflictInChild`: `resolveManifestConflict` on the preflight worktree.
 * A child that ends without a result is an infra fault: of every member (`buildTipInChild`, nothing composed), or of the
 * resolution. The caller resets its own worktree.
 *
 * CLI (this module's own child): merge-train-compose-child.mts tip|resolve <request JSON>; the result JSON on stdout.
 */
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  childVerdict,
  faultOutcome,
  foldInfraVerdict,
  type InfraFault,
  type InfraVerdict,
} from './merge-infra-verdict.mts'
import type { GeneratedTip } from './merge-train-generated-reset.mts'
import { runTrainChild, stderrLine } from './merge-train-kernel-review-child.mts'
import {
  type ManifestRegenOutcome,
  resolveManifestConflict,
} from './merge-train-manifest-conflict.mts'

const SELF = fileURLToPath(import.meta.url)

type Member = { readonly name: string; readonly sha: string }
type ResolveRequest = Parameters<typeof resolveManifestConflict>[0]

/** merge-batch.mjs `buildTip`'s result. */
export interface BuiltTip<B extends Member> {
  readonly tip: string
  readonly generatedReset: GeneratedTip
  readonly included: readonly B[]
  readonly conflicts: readonly (B & { readonly reason: string })[]
  readonly faults: readonly (B & { readonly fault: InfraFault; readonly detail: string })[]
}
type BuildTip = (repo: string, baseSha: string, branches: readonly Member[]) => BuiltTip<Member>

async function runStep<T>(
  step: 'tip' | 'resolve',
  request: object,
  env: NodeJS.ProcessEnv,
): Promise<InfraVerdict<T>> {
  const end = await runTrainChild({
    args: [SELF, step, JSON.stringify(request)],
    env,
    say: stderrLine,
  })
  const read = (code: number): T | null => {
    if (code !== 0) return null
    try {
      return JSON.parse(end.stdout) as T
    } catch {
      return null // no result printed: inconclusive, with the raw output below
    }
  }
  const v = childVerdict(end.exit, `merge-train ${step} child`, read)
  return v.kind === 'conclusive' ? v : { ...v, detail: `${v.detail}: ${end.tail || '(no output)'}` }
}

/** `buildTip` of `branches` on `baseSha`, off this process's event loop; `included` holds the caller's own members. */
export async function buildTipInChild<B extends Member>(
  repo: string,
  baseSha: string,
  branches: readonly B[],
): Promise<BuiltTip<B>> {
  const v = await runStep<BuiltTip<B>>('tip', { repo, baseSha, branches }, process.env)
  return foldInfraVerdict<BuiltTip<B>, BuiltTip<B>>(v, {
    conclusive: built => {
      const names = new Set(built.included.map(b => b.name))
      return { ...built, included: branches.filter(b => names.has(b.name)) }
    },
    inconclusive: (fault, detail) => ({
      tip: baseSha,
      generatedReset: { kind: 'normalized', tip: baseSha },
      included: [],
      conflicts: [],
      faults: branches.map(b => ({ ...b, fault, detail })),
    }),
  })
}

/** `resolveManifestConflict` (same contract), off this process's event loop. */
export async function resolveManifestConflictInChild(
  o: ResolveRequest,
): Promise<ManifestRegenOutcome> {
  const { env, ...request } = o
  return foldInfraVerdict<ManifestRegenOutcome, ManifestRegenOutcome>(
    await runStep<ManifestRegenOutcome>('resolve', request, env as NodeJS.ProcessEnv),
    {
      conclusive: r => r,
      inconclusive: (fault, detail) => ({
        ok: false,
        reason: detail,
        outcome: faultOutcome(fault, detail),
      }),
    },
  )
}

async function main([step, json = '']: readonly string[]): Promise<object> {
  switch (step) {
    case 'tip': {
      const { buildTip } = (await import(
        new URL('../merge-batch.mjs', import.meta.url).href
      )) as { buildTip: BuildTip }
      const r = JSON.parse(json) as { repo: string; baseSha: string; branches: readonly Member[] }
      return buildTip(r.repo, r.baseSha, r.branches)
    }
    case 'resolve': {
      const r = JSON.parse(json) as Omit<ResolveRequest, 'env'>
      return resolveManifestConflict({ ...r, env: process.env })
    }
    default:
      throw new Error(`usage: merge-train-compose-child.mts tip|resolve <json> (got '${step}')`)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === SELF) {
  main(process.argv.slice(2)).then(
    result => void process.stdout.write(`${JSON.stringify(result)}\n`),
    (err: unknown) => {
      stderrLine(`merge-train-compose-child: ${(err as Error)?.message ?? err}`)
      process.exitCode = 2
    },
  )
}

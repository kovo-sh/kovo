#!/usr/bin/env node
/**
 * The merge train's compose steps in an awaited child (merge-train-kernel-review-child.mts `runTrainChild`). Composing a
 * tip or resolving a generated-JSON conflict runs row tools through merge-train-manifest-conflict.mts `runOnRowHost`,
 * which blocks its process for a whole pool capacity wait; here that process is never the consumer:
 *   - `buildTipInChild`: merge-batch-build-tip.mts `buildTip` (batch, speculative / critical candidate, static
 *     attribution). This child starts once per composed tip, so it loads neither merge-batch.mjs nor the compiler;
 *   - `resolveManifestConflictInChild`: `resolveManifestConflict` on the preflight worktree;
 *   - `rebuiltFilesInChild`: `rebuiltFilesFault` of a tip about to land, ended with its other checks.
 * A child that ends without a result is an infra fault: of every member (`buildTipInChild`, nothing composed), or of the
 * resolution. The caller resets its own worktree.
 *
 * CLI (this module's own child): merge-train-compose-child.mts tip|resolve|rebuilt <request JSON>; the result JSON on stdout.
 */
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { type BuiltTip, buildTip, type TipMember } from './merge-batch-build-tip.mts'
import {
  childVerdict,
  faultOutcome,
  type FaultOutcome,
  foldInfraVerdict,
  type InfraVerdict,
} from './merge-infra-verdict.mts'
import { rebuiltFilesFault } from './merge-train-generated-reset.mts'
import type { TrainKernelReview } from './merge-train-kernel-review.mts'
import { runTrainChild, stderrLine } from './merge-train-kernel-review-child.mts'
import {
  type ManifestRegenOutcome,
  resolveManifestConflict,
} from './merge-train-manifest-conflict.mts'

const SELF = fileURLToPath(import.meta.url)

type ResolveRequest = Parameters<typeof resolveManifestConflict>[0]

async function runStep<T>(
  step: 'tip' | 'resolve' | 'rebuilt',
  request: object,
  env: NodeJS.ProcessEnv,
  stop: AbortSignal | null,
): Promise<InfraVerdict<T>> {
  const end = await runTrainChild({
    argv: [process.execPath, SELF, step, JSON.stringify(request)],
    cwd: process.cwd(),
    env,
    say: stderrLine,
    stop,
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
export async function buildTipInChild<B extends TipMember>(
  repo: string,
  baseSha: string,
  branches: readonly B[],
): Promise<BuiltTip<B>> {
  const v = await runStep<BuiltTip<B>>('tip', { repo, baseSha, branches }, process.env, null)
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
    await runStep<ManifestRegenOutcome>('resolve', request, env as NodeJS.ProcessEnv, null),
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

type Rebuilt = Omit<Parameters<typeof rebuiltFilesFault>[0], 'env'>

/** Are `files` of `tip` what the train's generators give for it? No verdict when not: nobody's branch is at fault. */
export async function rebuiltFilesInChild(
  request: Rebuilt,
  stop: AbortSignal | null,
): Promise<TrainKernelReview> {
  if (!request.files.length) return { kind: 'pass', ok: true, note: '' }
  const unproved = (note: string, fault: 'no_verdict' | 'unplaced'): TrainKernelReview => ({
    ...{ kind: 'infra_fault', ok: false, fault },
    note: `files the train rebuilt (${request.files.join(', ')}): ${note}`,
  })
  const v = await runStep<{ fail: FaultOutcome | null }>('rebuilt', request, process.env, stop)
  return foldInfraVerdict<{ fail: FaultOutcome | null }, TrainKernelReview>(v, {
    conclusive: ({ fail }) => {
      if (!fail) return { kind: 'pass', ok: true, note: '' }
      if (fail.kind === 'violation') return unproved(fail.note, 'no_verdict')
      return unproved(fail.detail, fail.fault === 'unplaced' ? 'unplaced' : 'no_verdict')
    },
    inconclusive: (_fault, detail) => unproved(detail, 'no_verdict'),
  })
}

async function main([step, json = '']: readonly string[]): Promise<object> {
  switch (step) {
    case 'tip': {
      const r = JSON.parse(json) as {
        repo: string
        baseSha: string
        branches: readonly TipMember[]
      }
      return buildTip(r.repo, r.baseSha, r.branches)
    }
    case 'resolve': {
      const r = JSON.parse(json) as Omit<ResolveRequest, 'env'>
      return resolveManifestConflict({ ...r, env: process.env })
    }
    case 'rebuilt':
      process.on('SIGTERM', () => {}) // a stop ends the running check; this process still removes its worktree
      return { fail: rebuiltFilesFault({ ...(JSON.parse(json) as Rebuilt), env: process.env }) }
    default:
      throw new Error(
        `usage: merge-train-compose-child.mts tip|resolve|rebuilt <json> (got '${step}')`,
      )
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

/**
 * The Turn-0 steps one run session records after sign-in and surface mapping: one attempt per step, shared by every host
 * module that performs part of it, so the timeline shows one set of rows per session.
 */
import { realpathSync, statSync } from 'node:fs'
import { basename, isAbsolute, join, relative } from 'node:path'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import { liveHostRuntime } from '../core/fx/host-runtime.ts'
import { hideSecrets, type HiddenText } from '../core/redact/hidden-text.ts'
import { StepAttempt } from './run-timeline-tracer.ts'

export interface WrittenFile {
  /** Relative to the run's scratch root, as the run-file viewer opens it. */
  readonly path: string
  readonly bytes: number
}

export interface Turn0Timeline {
  readonly workspace: StepAttempt<'workspace'>
  readonly codeGraph: StepAttempt<'code_graph'>
  readonly surface: StepAttempt<'surface'>
  readonly rootBrief: StepAttempt<'root_brief'>
  /** Each of `names` (paths under `dir`) as it is on disk now. */
  files(dir: string, names: readonly string[]): WrittenFile[]
}

/** A host step whose failure leaves no more to show than its error. */
export const PLAIN_STEP = { failed: () => null } as const

/** `dir` as the run-file viewer names it; a directory outside the run's scratch root keeps only its own name. */
function shownDir(runScratchDir: string | null, dir: string): string {
  if (runScratchDir === null) return basename(dir)
  const under = relative(realpathSync(runScratchDir), realpathSync(dir))
  return isAbsolute(under) || under.startsWith('..') ? basename(dir) : under
}

/** `hide` is asked for the error text of each step that fails. */
export function openTurn0Timeline(
  sink: ConstructorParameters<typeof StepAttempt>[0],
  runId: string,
  runScratchDir: string | null,
  hide: (text: string) => HiddenText,
  clock: Pick<HostRuntime, 'wallNow' | 'monotonicNow'>,
): Turn0Timeline {
  return {
    workspace: new StepAttempt(sink, runId, 'workspace', hide, clock),
    codeGraph: new StepAttempt(sink, runId, 'code_graph', hide, clock),
    surface: new StepAttempt(sink, runId, 'surface', hide, clock),
    rootBrief: new StepAttempt(sink, runId, 'root_brief', hide, clock),
    files: (dir, names) => {
      const shown = shownDir(runScratchDir, dir)
      return names.map(name => ({ path: join(shown, name), bytes: statSync(join(dir, name)).size }))
    },
  }
}

/** For the same host modules working outside a run's Turn-0 (a reviewer's own sandbox, the graph CLI): no records. */
export const UNRECORDED_TURN0: Turn0Timeline = openTurn0Timeline(
  { event: () => undefined },
  'unrecorded',
  null,
  text => hideSecrets(text, []), // nothing is stored
  liveHostRuntime,
)

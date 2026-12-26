/**
 * The run's one shared KV head for sub-workers: `messages[1]` of every child conversation, byte-identical across
 * siblings, waves and checkpoint resets (`messages[0]` is already the run-constant child system prompt).
 *
 *   - `freezeAppPrelude` writes `/kovo-shared/app-prelude.md` ONCE: the run-shared plane facts, the code-graph summary
 *     and an optional app note. The first freeze wins; every later attempt is refused and returns the frozen bytes.
 *   - `sharedOpeningHead` is what a session opens with. A child freezes the prelude (or reuses the frozen one, counted
 *     `coding_swarm.prelude.frozen_shared_hits`). Plane facts that changed since the freeze are never spliced into the
 *     head: they come back as `update`, for the per-worker `messages[2]`.
 *   - A finder the Root spawned and a prover the host started on a lead open on the same head: what tells them apart (mode
 *     line, lead, claim, source lines) starts at `messages[2]`.
 *   - The Root has no siblings and its own system prompt: its head is rendered live and freezes nothing.
 *
 * The check and the write are one synchronous step of the one host process that writes the plane, so concurrent session
 * openings cannot both freeze.
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import { redact } from '../../redact.ts'
import { codeGraphOpeningLine } from './code-graph-plane.ts'
import type { SwarmCounter } from './root-session.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'
import { APP_PRELUDE_FILE } from './shared-plane-readme.ts'
import { renderSharedPlaneFacts } from './shared-plane-surface.ts'
import type { SwarmSessionKind } from './swarm-prompt-doctrine.ts'

export type AppPreludeState = 'unfrozen' | 'frozen'

/** One freeze attempt's outcome; `text` is always the prelude in force. */
export interface AppPreludeFreeze {
  /** The state the attempt found: `frozen` = refused, nothing was written and its note was dropped. */
  readonly prior: AppPreludeState
  readonly text: string
  readonly sha256: string
}

/** The plane facts line, plus the `kovo-graph` facts once the run has a code graph. */
const planeSections = (plane: RunSharedPlane): string[] =>
  [renderSharedPlaneFacts(plane), codeGraphOpeningLine(plane)].filter(Boolean)

const frozenAs = (prior: AppPreludeState, text: string): AppPreludeFreeze => ({
  prior,
  text,
  sha256: createHash('sha256').update(text, 'utf8').digest('hex'),
})

/** Freeze the run's prelude with `appNote` (`''`: host facts only, redacted otherwise), or return the frozen one. */
export function freezeAppPrelude(plane: RunSharedPlane, appNote: string): AppPreludeFreeze {
  const path = join(plane.hostDir, APP_PRELUDE_FILE)
  if (existsSync(path)) return frozenAs('frozen', readFileSync(path, 'utf8'))
  const text = [...planeSections(plane), redact(appNote.trim())].filter(Boolean).join('\n')
  mkdirShared(plane.hostDir)
  writeFileAtomic(path, text, SHARED_FILE_MODE)
  return frozenAs('unfrozen', text)
}

const UPDATE_TITLE =
  'Plane facts changed since the shared prelude above was frozen (these are current):'

/** A session's `messages[1]` and the current plane facts it lacks (`''`: none), for `messages[2]`. */
export function sharedOpeningHead(
  plane: RunSharedPlane,
  kind: SwarmSessionKind,
  counter: SwarmCounter,
): { readonly head: string; readonly update: string } {
  const current = planeSections(plane)
  switch (kind) {
    case 'root':
      return { head: current.join('\n'), update: '' }
    case 'child_verify': {
      const { prior, text } = freezeAppPrelude(plane, '')
      if (prior === 'frozen') counter('prelude.frozen_shared_hits')
      const changed = current.filter(s => !text.includes(s))
      return { head: text, update: changed.length > 0 ? [UPDATE_TITLE, ...changed].join('\n') : '' }
    }
    default:
      return assertNever(kind, 'SwarmSessionKind')
  }
}

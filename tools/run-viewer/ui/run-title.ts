/** A run's title on its page. The goal Kovo saved and sent to its models stays as it is: only what is shown changes. */
import { runModeMeta } from '../../../src/components/run-state.ts'
import { runLabel } from '../../../src/components/run/format.ts'
import type { RunHeader } from '../shared.ts'

export interface RunTitle {
  readonly title: string
  /** The permission level a goal of Kovo's own names. Null: it names none. */
  readonly permissionLevel: number | null
}

/** The goal `scripts/lib/cli-scan-goal.ts` writes when nobody gave one: the scan mode, then the target. */
const SCAN_MODES = Object.values(runModeMeta).map(m => m.scanLabel)
const MODE_GOAL = new RegExp(
  `^(?:${SCAN_MODES.join('|')}) (?:of|over) (.+?)(?: with mounted repos:.*|\\.(?:\\s.*)?)?$`,
  's',
)

/**
 * The goal older versions wrote. Its "Tier" is the scan's permission level, which reads like
 * a tier of the results.
 */
const DEFAULT_GOAL =
  /^(?:Perform an? )?Tier (\d+) defensive security assessment(?: (?:of|over) (.+?))?(?: with mounted repos:.*| ?\.(?:\s.*)?)?$/s

export function runTitleOf({ name, app }: Pick<RunHeader, 'name' | 'app'>): RunTitle {
  const target = MODE_GOAL.exec(name.trim())?.[1]
  if (target !== undefined)
    return { title: [app, target].filter(Boolean).join(' · '), permissionLevel: null }
  const match = DEFAULT_GOAL.exec(name.trim())
  if (match === null) return { title: runLabel(name), permissionLevel: null }
  const [, level, oldTarget] = match
  const title = [app, oldTarget].filter(Boolean).join(' · ')
  return { title: title || 'Security assessment', permissionLevel: Number(level) }
}

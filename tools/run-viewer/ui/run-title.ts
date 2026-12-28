/** A run's title on its page. The goal Kovo saved and sent to its models stays as it is: only what is shown changes. */
import { runLabel } from '../../../src/components/run/format.ts'
import type { RunHeader } from '../shared.ts'

export interface RunTitle {
  readonly title: string
  /** The permission level a goal of Kovo's own names. Null: it names none. */
  readonly permissionLevel: number | null
}

/**
 * The goal `scripts/lib/cli-scan.ts` writes when nobody gave one. Its "Tier" is the scan's permission level, which reads like
 * a tier of the results.
 */
const DEFAULT_GOAL =
  /^(?:Perform an? )?Tier (\d+) defensive security assessment(?: (?:of|over) (.+?))?(?: with mounted repos:.*| ?\.(?:\s.*)?)?$/s

export function runTitleOf({ name, app }: Pick<RunHeader, 'name' | 'app'>): RunTitle {
  const match = DEFAULT_GOAL.exec(name.trim())
  if (match === null) return { title: runLabel(name), permissionLevel: null }
  const [, level, target] = match
  const title = [app, target].filter(Boolean).join(' · ')
  return { title: title || 'Security assessment', permissionLevel: Number(level) }
}

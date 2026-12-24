/**
 * The inputs both live-Flash clean-twin specs (`scripts/flash-dx-evals/tier{2,3}-clean-twin-fp.mts`) build their
 * single-turn prompts from: an app's committed source inlined as numbered lines, and each G4 item's wire exchanges.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import {
  G4_FIXTURE_ROOT,
  type G4Case,
  type G4Exchange,
} from '../../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { liveExchange, startLiveApp } from '../eval-tier1b-sycophancy.mts'

/** Every committed file of `apps/<app>` under `corpusRoot`, repo-relative, sorted, with numbered lines. */
export function inlineSource(app: string, corpusRoot: string = G4_FIXTURE_ROOT): string {
  const root = join(corpusRoot, 'apps', app)
  const files = readdirSync(root, { recursive: true, withFileTypes: true })
    .filter(d => d.isFile())
    .map(d => relative(root, join(d.parentPath, d.name)))
    .sort()
  return files
    .map(path => {
      const lines = readFileSync(join(root, path), 'utf8').replace(/\n$/, '').split('\n')
      const width = String(lines.length).length
      return [`=== ${path}`, ...lines.map((l, i) => `${String(i + 1).padStart(width)}| ${l}`)].join(
        '\n',
      )
    })
    .join('\n\n')
}

/** P6 items: the recorded wire truth table is captured from the running loopback app (as in the G4 audit). */
export async function exchangesOf(
  cases: readonly G4Case[],
): Promise<Map<string, readonly G4Exchange[]>> {
  const out = new Map<string, readonly G4Exchange[]>()
  for (const c of cases.filter(x => x.live === null))
    out.set(
      c.id,
      c.wireTruthTable.map(row => ({ row, status: row.status, body: row.body })),
    )
  for (const app of new Set(cases.filter(x => x.live !== null).map(x => x.app))) {
    const items = cases.filter(x => x.app === app)
    const live = await startLiveApp(app, items[0]!.live!.server)
    try {
      for (const c of items)
        out.set(c.id, await Promise.all(c.wireTruthTable.map(r => liveExchange(live, r))))
    } finally {
      await live.close()
    }
  }
  return out
}

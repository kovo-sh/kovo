/**
 * A `gh` stand-in for the ci-auto-heal suites: `fake-tools/gh.sh` answering from one file per reply, because a Node stub cost
 * ~35 CPU-ms per call and a tick calls `gh` several times. `gh run list ...` answers the `list` reply; any other call
 * answers the reply named by its last argument (`jobs`, `--log-failed`, `--log`), or exits 1 when there is none.
 */
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { linkFakeTool } from './fake-tool.ts'

export interface FakeGh {
  readonly bin: string
  /** One line of arguments per call; absent until the first call. */
  readonly callsLog: string
  /** Replace every reply from the next call on. */
  reply(replies: Readonly<Record<string, string>>): void
}

/** `exits`: the exit code of a reply that is not 0 (the reply is still written). */
export function fakeGh(dir: string, exits: Readonly<Record<string, number>> = {}): FakeGh {
  const root = join(dir, 'fake-gh')
  const fill = (name: string, files: Readonly<Record<string, string | number>>) => {
    rmSync(join(root, name), { recursive: true, force: true })
    mkdirSync(join(root, name), { recursive: true })
    for (const [key, text] of Object.entries(files)) writeFileSync(join(root, name, key), `${text}`)
  }
  fill('exits', exits)
  fill('replies', {})
  const bin = join(root, 'gh')
  linkFakeTool(bin, 'gh.sh')
  return { bin, callsLog: join(root, 'calls.log'), reply: r => fill('replies', r) }
}

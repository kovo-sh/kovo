/** Files of a commit, read with git alone: no checkout, and no npm package. */
import { spawnSync } from 'node:child_process'

export function git(
  repo: string,
  args: readonly string[],
  okExits: readonly number[],
  input = '',
): Buffer {
  const r = spawnSync('git', ['-C', repo, ...args], { input, maxBuffer: Number.POSITIVE_INFINITY })
  if (r.status === null || !okExits.includes(r.status))
    throw new Error(`git ${args[0]}: ${r.stderr?.toString() || String(r.error ?? r.signal)}`)
  return r.stdout
}

/** The text of each `<rev>:<path>` that exists. */
export function readBlobs(repo: string, names: readonly string[]): ReadonlyMap<string, string> {
  const out = git(repo, ['cat-file', '--batch'], [0], names.map(n => `${n}\n`).join(''))
  const texts = new Map<string, string>()
  let at = 0
  for (const name of names) {
    const end = out.indexOf(10, at)
    const size = / blob (\d+)$/.exec(out.toString('utf8', at, end))?.[1]
    at = end + 1
    if (size === undefined) continue
    texts.set(name, out.toString('utf8', at, at + Number(size)))
    at += Number(size) + 1
  }
  return texts
}

type GitOut = { code: number; stdout: string; stderr?: string }
export type Git = (cwd: string, args: string[], timeout?: number) => GitOut

/** Files a diff changed: the branch's own (fork point..tip) and main's since that fork point (fork point..main). */
export interface ForkDiff {
  readonly changed: readonly string[]
  readonly mainChanged: readonly string[]
}

/** `merge-base(main, tip)..tip` (the branch) and `merge-base..main` files (renames split into delete + add). */
export function forkDiff(
  git: Git,
  cwd: string,
  main: string,
  tip: string,
): ForkDiff & { changed: string[]; mainChanged: string[] } {
  const base = git(cwd, ['merge-base', main, tip])
  if (base.code !== 0) throw new Error(`pre-enqueue: no merge-base of main ${main} and ${tip}`)
  const files = (to: string) => {
    const diff = git(cwd, ['diff', '--name-only', '--no-renames', '-z', base.stdout, to])
    if (diff.code !== 0)
      throw new Error(`pre-enqueue: cannot diff ${to} against its main fork point`)
    return diff.stdout.split('\0').filter(Boolean)
  }
  return { changed: files(tip), mainChanged: base.stdout === main ? [] : files(main) }
}

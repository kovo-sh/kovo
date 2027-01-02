/**
 * Every `git push` of scripts/** to a remote goes through scripts/lib/public-push.mts, which reads the new commits for
 * private content first. A push is found by its command: a call or an argument list with the word `push` right after
 * `git` (options in between), or the same words on a shell line. A push to `.` moves a local branch and is allowed.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const DOOR = 'scripts/lib/public-push.mts'
const CODE = /\.(?:mjs|mts|js|ts)$/
const DECL = /\.d\.m?ts$/
/** A shell command `git [-C dir | -c k=v | --opt]… push`, at the start of a command (a comment or a printed text is none). */
const SHELL_PUSH =
  /(?:^|[;&|(]|\bif|\bthen|\b!)\s*git(?:\s+-[cC]\s+(?:"[^"]*"|\S+)|\s+--?[\w-]+(?:=\S+)?)*\s+push\s+(?!-q \. )/

const literal = (n: ts.Node | undefined): string | null =>
  n && (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) ? n.text : null

/** An argument list of git whose command is `push`: `['push', …]`, `['-C', dir, 'push', …]`. */
function isPushArgv(list: ts.ArrayLiteralExpression): boolean {
  const words = list.elements.map(e => literal(e))
  let i = 0
  while (words[i] === '-C' || words[i] === '-c') i += 2
  while (words[i]?.startsWith('-')) i++
  return words[i] === 'push' && list.elements.length > i + 1 && words.includes('origin')
}

const VIOLATING = `import { spawnSync } from 'node:child_process'
export const publish = repo => spawnSync('git', ['-C', repo, 'push', 'origin', 'main'])
`

export const invariant: RepoInvariant = {
  id: 'one-public-push-door',
  description: `no git push to origin in scripts/** outside ${DOOR}`,
  check(ctx) {
    const out: string[] = []
    const say = (rel: string, line: number) =>
      out.push(`${rel}:${line}: pushes to the public remote itself; use pushPublic of ${DOOR}`)
    for (const rel of ctx.files('scripts')) {
      if (rel === DOOR || rel.startsWith('scripts/static-invariants/')) continue
      if (rel.endsWith('.sh')) {
        ctx
          .read(rel)
          .split('\n')
          .forEach((row, i) => {
            if (!row.trimStart().startsWith('#') && SHELL_PUSH.test(row)) say(rel, i + 1)
          })
        continue
      }
      if (!CODE.test(rel) || DECL.test(rel) || !ctx.read(rel).includes("'push'")) continue
      const sf = ctx.sourceFile(rel)
      const visit = (n: ts.Node): void => {
        if (ts.isArrayLiteralExpression(n) && isPushArgv(n))
          say(rel, sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1)
        ts.forEachChild(n, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: {
      [DOOR]: "export const args = sha => ['push', '--no-follow-tags', 'origin', sha]\n",
      'scripts/land.sh':
        '# git push origin main\ngit push -q . a:b\nnode lib/public-push-cli.mts --repo . --branch main\n',
      'scripts/runs.mts': "export const list = ['--event', 'push', '--limit', '20']\n",
    },
    violating: {
      [DOOR]: "export const args = sha => ['push', '--no-follow-tags', 'origin', sha]\n",
      'scripts/lib/publish.mts': VIOLATING,
      'scripts/land.sh': 'if git -C "$REPO_ROOT" push origin "$BASE_REF" >&2; then\n',
    },
  },
}

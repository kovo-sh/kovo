/**
 * The CLI reads the command line of a process only through `commandLine` / `commandLineOrNull` (`runtime/linux-host.mjs`).
 * Linux shows an empty `/proc/<pid>/cmdline` while a live process starts a program, so one direct read takes a process
 * that is just starting for one that has ended; the shared reader reads again until the program is set up.
 *
 * Read from `packages/cli/src`: any string or template that names `cmdline`, whether the path is written out, joined, or
 * inside a shell script. Comments may name it.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ROOT = 'packages/cli/src'
const READER = `${ROOT}/runtime/linux-host.mjs`
const SOURCE = /\.m?[jt]s$/
const COMMAND_LINE_FILE = /\bcmdline\b/

const isText = (node: ts.Node): node is ts.StringLiteralLike | ts.TemplateLiteralLikeNode =>
  ts.isStringLiteralLike(node) ||
  ts.isTemplateHead(node) ||
  ts.isTemplateMiddle(node) ||
  ts.isTemplateTail(node)

export const invariant: RepoInvariant = {
  id: 'cli-one-command-line-reader',
  description:
    'packages/cli reads the command line of a process only through commandLine / commandLineOrNull (runtime/linux-host.mjs)',
  check(ctx) {
    const out: string[] = []
    for (const rel of ctx.files(ROOT)) {
      if (!SOURCE.test(rel) || rel === READER || !COMMAND_LINE_FILE.test(ctx.read(rel))) continue
      const sf = ctx.sourceFile(rel)
      const visit = (node: ts.Node): void => {
        if (isText(node) && COMMAND_LINE_FILE.test(node.text)) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
          out.push(
            `${rel}:${line}: a direct read of /proc/<pid>/cmdline takes a process that is just starting for one that ` +
              'has ended; use commandLine or commandLineOrNull (runtime/linux-host.mjs)',
          )
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    violating: {
      [READER]:
        'export const commandLine = (ctx, pid) => ctx.fs.readFile(`/proc/${pid}/cmdline`)\n',
      [`${ROOT}/whole-path.mjs`]:
        'export const read = pid => readFileSync(`/proc/${pid}/cmdline`)\n',
      [`${ROOT}/joined.mjs`]:
        "export const read = pid => readFileSync(join('/proc', pid, 'cmdline'))\n",
      [`${ROOT}/shell.mjs`]: 'export const script = `tr -d x </proc/$pid/cmdline`\n',
    },
    clean: {
      [READER]:
        'export const commandLine = (ctx, pid) => ctx.fs.readFile(`/proc/${pid}/cmdline`)\n',
      [`${ROOT}/user.mjs`]:
        '// Not /proc/<pid>/cmdline itself.\nexport const read = (ctx, pid) => commandLineOrNull(ctx, pid)\n',
    },
  },
}

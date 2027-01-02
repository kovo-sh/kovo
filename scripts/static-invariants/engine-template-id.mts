/**
 * An engine `--format` template asks for an object's id as `.ID`. Podman has no `.Id` field: it rewrites the plain
 * `.Id` template and fails on every other form (`json .Id`), while `.ID` works on Docker and Podman alike.
 * The JSON of a whole document keeps its `Id` key on both, so code that reads that key is not a template.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ROOTS = ['src', 'scripts'] as const
const SOURCE = /\.(?:[cm]?[jt]sx?|sh)$/
// @syntactic-regex: lexer Go template action — `.Id` between `{{` and its `}}`
const ID_IN_TEMPLATE = /\{\{(?:(?!\}\}).)*\.Id\b/
/** The refused spelling, in two parts so this file does not hold it. */
const REFUSED = '.I' + 'd'

export const invariant: RepoInvariant = {
  id: 'engine-template-id',
  description:
    'engine --format templates name an id .ID, the one spelling Docker and Podman accept',
  check(ctx) {
    const out: string[] = []
    for (const file of ROOTS.flatMap(root => ctx.files(root))) {
      if (!SOURCE.test(file)) continue
      const text = ctx.read(file)
      if (!text.includes(REFUSED)) continue
      for (const [at, line] of text.split('\n').entries())
        if (ID_IN_TEMPLATE.test(line))
          out.push(`${file}:${at + 1}: ${REFUSED} in an engine template fails on Podman; use .ID`)
    }
    return out
  },
  fixtures: {
    clean: {
      'src/ok.ts': [
        "export const one = '[{{json .ID}},{{json .State.StartedAt}}]'",
        `export const whole = (doc: { Id: string }) => ['{{json .}}', doc${REFUSED}]`,
        '',
      ].join('\n'),
      'scripts/ok.sh': "docker inspect -f '{{.ID}}' app\n",
    },
    violating: {
      'src/bad.ts': `export const one = '[{{json ${REFUSED}}},{{json .State.StartedAt}}]'\n`,
      'scripts/bad.sh': `docker inspect -f '{{${REFUSED}}}' app\n`,
    },
  },
}

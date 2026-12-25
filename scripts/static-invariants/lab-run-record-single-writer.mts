/**
 * Single-writer lab run records: only the `ContainerSupervisor` family (`src/server/runtime/sandbox/
 * container-supervisor*.ts`) writes or removes a run's crash-recovery record. Any other `src/` writer races the
 * supervisor's artifact ledger, so a record can lose the networks, volumes or owner identity a reaper needs.
 *
 * Outside the family neither mutator is called, passed on as a value or renamed (a rename would hide a later call). A
 * plain import or re-export stays legal: `lab-runner.ts` re-exports both for the tests.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const OWNER_PREFIX = 'src/server/runtime/sandbox/container-supervisor'
/** Declares both mutators; when one is missing there, the rule would watch a name nobody uses. */
const RECORDS = `${OWNER_PREFIX}-records.ts`
const MUTATORS: readonly string[] = ['writeLabRunRecord', 'removeLabRunRecord']

const isMutatorName = (node: ts.Node): node is ts.Identifier | ts.StringLiteralLike =>
  (ts.isIdentifier(node) ||
    (ts.isStringLiteralLike(node) && ts.isElementAccessExpression(node.parent))) &&
  MUTATORS.includes(node.text)

/** A specifier that keeps the name (`import { x }`, `export { x } from`), or a type-only `typeof x`. */
const isInertMention = (node: ts.Node): boolean => {
  const { parent } = node
  if (ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent))
    return parent.propertyName === undefined
  return ts.isTypeQueryNode(parent)
}

const FACADE =
  "export { removeLabRunRecord, writeLabRunRecord } from './runtime/sandbox/container-supervisor.ts'\n"
const OWNER_FILES = {
  [RECORDS]:
    'export function writeLabRunRecord(stateDir, record) {}\nexport function removeLabRunRecord(stateDir, runId) {}\n',
  [`${OWNER_PREFIX}-registry.ts`]:
    "import { writeLabRunRecord } from './container-supervisor-records.ts'\n" +
    'export const persist = (dir, record) => writeLabRunRecord(dir, record)\n',
}

export const invariant: RepoInvariant = {
  id: 'lab-run-record-single-writer',
  description: 'only container-supervisor*.ts writes or removes a lab run record',
  check(ctx) {
    const out: string[] = []
    const declared = new Set(
      ctx
        .sourceFile(RECORDS)
        .statements.map(s => (ts.isFunctionDeclaration(s) ? s.name?.text : undefined)),
    )
    for (const name of MUTATORS)
      if (!declared.has(name))
        out.push(`${RECORDS}: no longer declares ${name}; update this rule with the rename`)
    for (const file of ctx.files('src')) {
      if (!/\.tsx?$/.test(file) || file.startsWith(OWNER_PREFIX)) continue
      const text = ctx.read(file)
      if (!MUTATORS.some(name => text.includes(name))) continue
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node): void => {
        if (isMutatorName(node) && !isInertMention(node)) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
          out.push(
            `${file}:${line}: uses ${node.text} outside ${OWNER_PREFIX}*.ts; ` +
              'claim or release the artifact through ContainerSupervisor',
          )
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: { ...OWNER_FILES, 'src/server/lab-runner.ts': FACADE },
    violating: {
      ...OWNER_FILES,
      'src/server/lab-runner.ts': FACADE,
      'src/server/runtime/lab/planted.ts':
        "import { writeLabRunRecord } from '../../lab-runner.ts'\n" +
        'export const persistState = (dir, record) => writeLabRunRecord(dir, record)\n',
    },
  },
}

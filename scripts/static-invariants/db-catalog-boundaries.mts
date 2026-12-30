/**
 * Lab DB catalog boundaries: everything that differs between the database engines lives behind `DRIVERS`
 * (`src/server/runtime/lab/db-engine/`), and every executor says how its reads travel.
 *
 *   1. `catalog`: no string of a lab DB module names a relation or pragma of an engine's schema catalog.
 *   2. `framing`: nor does one build an engine's JSON row framing (`DbEngineSql.streamRows` does).
 *   3. `client`: nor a server client's command line (`DbEngineWire.argv` does).
 *   4. `port`: `DbPlantExecutor.readSession` and `.listSqliteFiles` are required members.
 *   5. `hermetic`: no module of `src/**` constructs the `hermetic_one_shot` reads only a test database may claim.
 *
 * Clauses 1-3 hold for `db-*.ts` and `lab-db-*.ts` of the lab directory and the two modules reading a live server's own
 * settings. No file is exempt.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const LAB = 'src/server/runtime/lab'
const PORT = `${LAB}/db-plant.ts`
const SETTINGS_READERS = [`${LAB}/target-log-sql-arm.ts`, `${LAB}/lab-fork-pg-config.ts`] as const
const HERMETIC = 'hermetic_one_shot'

const OWNED: readonly { readonly text: RegExp; readonly why: string }[] = [
  {
    text: new RegExp(
      '\\binformation_schema\\s*\\.|\\bsqlite_(?:master|schema|sequence)\\b|\\bpragma(?:_\\w+|\\s+\\w+)|' +
        '\\bpg_(?:class|attribute|attrdef|namespace|constraint|index|indexes|type|depend|database|tables|sequences?)\\b',
      'i',
    ),
    why: "reads an engine's schema catalog; ask DRIVERS[engine].catalog",
  },
  {
    text: /\b(?:json_array|json_arrayagg|json_agg|to_json|row_to_json)\s*\(/i,
    why: 'builds a row framing; use DRIVERS[engine].sql.streamRows',
  },
  {
    text: /^(?:psql|mysql --.*|mariadb --.*)$|^--(?:command|execute|dbname)=/,
    why: 'builds a client command line; use DRIVERS[engine].wire.argv',
  },
]

const isLabDbModule = (file: string): boolean =>
  posix.dirname(file) === LAB && /^(?:lab-)?db-.*\.ts$/.test(posix.basename(file))

const isText = (node: ts.Node): node is ts.LiteralLikeNode =>
  ts.isStringLiteralLike(node) || ts.isTemplateHead(node) || ts.isTemplateMiddleOrTemplateTail(node)

/** Every violation `of` finds under `sf`, each at its line. */
function sites(
  file: string,
  sf: ts.SourceFile,
  of: (node: ts.Node) => readonly string[],
): string[] {
  const out: string[] = []
  const visit = (node: ts.Node): void => {
    for (const why of of(node))
      out.push(`${file}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}: ${why}`)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

const engineText = (node: ts.Node): readonly string[] =>
  isText(node) ? OWNED.filter(o => o.text.test(node.text)).map(o => o.why) : []

/** `{ kind: 'hermetic_one_shot' }` as a value; the port's own type and `case` only read it. */
const hermeticValue = (node: ts.Node): readonly string[] =>
  ts.isPropertyAssignment(node) &&
  node.getText().includes(HERMETIC) &&
  !ts.isObjectLiteralExpression(node.initializer)
    ? [`${HERMETIC} reads belong to test databases; declare sessions or startup_one_shot`]
    : []

/** What every executor says for itself; none of it is ever guessed from a command line. */
const DECLARED = {
  readSession: 'how its reads travel',
  listSqliteFiles: "how it reads a search's output as that streams",
} as const

function portViolations(ctx: RepoInvariantContext): string[] {
  const port = ctx
    .sourceFile(PORT)
    .statements.filter(ts.isInterfaceDeclaration)
    .find(s => s.name.text === 'DbPlantExecutor')
  return Object.entries(DECLARED).flatMap(([name, what]) => {
    const member = port?.members.find(m => m.name?.getText() === name)
    if (member === undefined) return [`${PORT}: DbPlantExecutor declares no ${name}`]
    return member.questionToken === undefined
      ? []
      : [`${PORT}: DbPlantExecutor.${name} is optional; every executor says ${what}`]
  })
}

const executor = (mark: '' | '?'): string =>
  `export interface DbPlantExecutor {\n  run(argv: string[]): Promise<string>\n  readonly readSession${mark}: Reads\n  listSqliteFiles${mark}(query: Query): Promise<string[]>\n}\n`
const ARM = 'export const arm = "ALTER SYSTEM SET log_statement = \'all\'"\n'
const SETTINGS = "export const from = 'pg_catalog.pg_settings'\n"

export const invariant: RepoInvariant = {
  id: 'db-catalog-boundaries',
  description:
    'engine catalogs, row framings and client command lines live in db-engine/ alone, and every executor declares its reads',
  check(ctx) {
    const labDb = ctx.files('src').filter(isLabDbModule)
    return [
      ...portViolations(ctx),
      ...[...labDb, ...SETTINGS_READERS].flatMap(f => sites(f, ctx.sourceFile(f), engineText)),
      ...ctx
        .files('src')
        .filter(f => /\.tsx?$/.test(f) && ctx.read(f).includes(HERMETIC))
        .flatMap(f => sites(f, ctx.sourceFile(f), hermeticValue)),
    ]
  },
  fixtures: {
    clean: {
      [PORT]: executor(''),
      [`${LAB}/db-engine/sqlite.ts`]: "export const from = 'sqlite_master AS m'\n",
      [`${LAB}/db-plant-read-session.ts`]:
        `export interface Hermetic { readonly kind: '${HERMETIC}' }\n` +
        `export const of = (r: Hermetic) => { switch (r.kind) { case '${HERMETIC}': return r } }\n`,
      [`${LAB}/lab-db-anchor.ts`]:
        "/** Opens `information_schema.SCHEMATA`. */\nexport const login = { database: 'information_schema' }\n",
      [SETTINGS_READERS[0]]: ARM,
      [SETTINGS_READERS[1]]: SETTINGS,
    },
    violating: {
      [PORT]: executor('?'),
      [`${LAB}/lab-db-planted.ts`]:
        "export const others = 'SELECT json_agg(n) FROM information_schema.SCHEMATA'\n" +
        `export const exec = { run, readSession: { kind: '${HERMETIC}' } }\n`,
      [SETTINGS_READERS[0]]: `${ARM}export const argv = ['psql', '--command=SELECT 1']\n`,
      [SETTINGS_READERS[1]]: "export const from = `pg_catalog.pg_class AS ${'c'}`\n",
    },
  },
}

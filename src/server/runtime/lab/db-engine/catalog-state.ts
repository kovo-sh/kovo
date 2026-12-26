/**
 * What a database is beside its rows, per engine family (`layer: runtime`): its whole declared catalog (`ddl`: tables,
 * columns, constraints, indexes, policies, triggers, routines, grants, and the server's own list of databases and roles)
 * and its key counters. A whole-scope digest (`db-row-digest-stream.ts`) hashes both, so a round that only adds a
 * policy, or only burns a sequence value, never reads as having changed nothing.
 *
 * Every read answers one JSON array per row, whose text is only ever sorted and hashed: no row is interpreted, and
 * nothing volatile (an OID, a file node, a statistic, a timestamp, SQLite's `schema_version`, which any backup bumps) is
 * selected, so two copies of one `S_0` answer alike.
 */
import type { DbEngineFamily, DbEngineSql } from './driver.ts'
import { DRIVERS } from './driver.ts'
import type { StreamQuery } from './stream.ts'
import { streamQuery } from './stream.ts'

/** The counters of a database: one statement, or one row source per counter, listed by the catalog first. */
type CounterReads =
  | { readonly kind: 'one_read'; readonly sql: string }
  | {
      readonly kind: 'per_source'
      /** `src`: the counter as SQL names it; `denied` (`0` / `1`): the session may not read it. */
      readonly sources: StreamQuery<'src' | 'denied'>
      readonly stateOf: (source: string) => string
    }

export interface CatalogStateReads {
  /** A statement each session runs first, so the catalog answers live values (null: it always does). */
  readonly prepare: string | null
  readonly ddl: string
  readonly counters: CounterReads
}

type Cells = readonly [string, ...string[]]

/** One statement over every `[cells, from]` part, each row tagged with its part's place in the list. */
const union = (
  streamRows: DbEngineSql['streamRows'],
  parts: readonly (readonly [Cells, string])[],
): string =>
  parts.map(([cells, from], at) => streamRows([`'${at}'`, ...cells], from)).join(' UNION ALL ')

// ------------------------------------------------------------------------------------------------ PostgreSQL

const pgRows = DRIVERS.postgres.sql.streamRows
const pgOwn = (ns: string): string =>
  `${ns}.nspname NOT IN ('pg_catalog', 'information_schema') AND ${ns}.nspname NOT LIKE 'pg\\_%'`
const PG_CLASS =
  'pg_catalog.pg_class AS c JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace'
const roleName = (oid: string): string => `pg_catalog.pg_get_userbyid(${oid})`

// An array cell (an ACL, a list of options) is cast whole: bare, it would nest inside the row's own array.
const PG_DDL = union(pgRows, [
  [
    [
      'd.datname',
      roleName('d.datdba'),
      'CAST(d.datacl AS text)',
      'd.datallowconn',
      'd.datconnlimit',
    ],
    'pg_catalog.pg_database AS d',
  ],
  [
    [
      ...(['r.rolname', 'r.rolsuper', 'r.rolinherit', 'r.rolcreaterole', 'r.rolcreatedb'] as const),
      ...[
        'r.rolcanlogin',
        'r.rolreplication',
        'r.rolbypassrls',
        'r.rolconnlimit',
        'CAST(r.rolconfig AS text)',
      ],
    ],
    "pg_catalog.pg_roles AS r WHERE r.rolname NOT LIKE 'pg\\_%'",
  ],
  [
    [roleName('m.roleid'), roleName('m.member'), 'm.admin_option'],
    'pg_catalog.pg_auth_members AS m',
  ],
  [
    ['d.datname', 'r.rolname', 'CAST(s.setconfig AS text)'],
    'pg_catalog.pg_db_role_setting AS s LEFT JOIN pg_catalog.pg_database AS d ON d.oid = s.setdatabase ' +
      'LEFT JOIN pg_catalog.pg_roles AS r ON r.oid = s.setrole',
  ],
  [['e.extname', 'e.extversion'], 'pg_catalog.pg_extension AS e'],
  [
    ['n.nspname', roleName('n.nspowner'), 'CAST(n.nspacl AS text)'],
    `pg_catalog.pg_namespace AS n WHERE ${pgOwn('n')}`,
  ],
  [
    [
      ...([
        'n.nspname',
        'c.relname',
        'c.relkind',
        roleName('c.relowner'),
        'CAST(c.relacl AS text)',
      ] as const),
      ...[
        'c.relrowsecurity',
        'c.relforcerowsecurity',
        'c.relpersistence',
        'CAST(c.reloptions AS text)',
      ],
      ...['c.relispopulated', 'c.relreplident', 'pg_catalog.pg_get_expr(c.relpartbound, c.oid)'],
      "CASE WHEN c.relkind IN ('v', 'm') THEN pg_catalog.pg_get_viewdef(c.oid) END",
      "CASE WHEN c.relkind IN ('i', 'I') THEN pg_catalog.pg_get_indexdef(c.oid) END",
    ],
    `${PG_CLASS} WHERE ${pgOwn('n')}`,
  ],
  [
    [
      ...(['n.nspname', 'c.relname', 'a.attnum', 'a.attname', 'a.attisdropped'] as const),
      ...['pg_catalog.format_type(a.atttypid, a.atttypmod)', 'a.attnotnull', 'a.attidentity'],
      ...[
        // PostgreSQL 12+ alone has the column; read off the row, 11 answers NULL instead of refusing the statement.
        "to_jsonb(a) ->> 'attgenerated'",
        'CAST(a.attacl AS text)',
        'pg_catalog.pg_get_expr(ad.adbin, ad.adrelid)',
      ],
    ],
    'pg_catalog.pg_attribute AS a JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid ' +
      'JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace ' +
      'LEFT JOIN pg_catalog.pg_attrdef AS ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum ' +
      `WHERE a.attnum > 0 AND ${pgOwn('n')}`,
  ],
  [
    [
      ...(['n.nspname', 'con.conname', 'c.relname', 't.typname'] as const),
      ...['con.convalidated', 'pg_catalog.pg_get_constraintdef(con.oid)'],
    ],
    'pg_catalog.pg_constraint AS con JOIN pg_catalog.pg_namespace AS n ON n.oid = con.connamespace ' +
      'LEFT JOIN pg_catalog.pg_class AS c ON c.oid = con.conrelid ' +
      `LEFT JOIN pg_catalog.pg_type AS t ON t.oid = con.contypid WHERE ${pgOwn('n')}`,
  ],
  [
    [
      ...(['n.nspname', 'c.relname', 'p.polname', 'p.polcmd', 'p.polpermissive'] as const),
      `CAST(ARRAY(SELECT ${roleName('r')} FROM unnest(p.polroles) AS r ORDER BY 1) AS text)`,
      'pg_catalog.pg_get_expr(p.polqual, p.polrelid)',
      'pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid)',
    ],
    'pg_catalog.pg_policy AS p JOIN pg_catalog.pg_class AS c ON c.oid = p.polrelid ' +
      'JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace',
  ],
  [
    [
      ...(['n.nspname', 'c.relname', 't.tgenabled', 'CAST(t.tgfoid AS regproc)'] as const),
      // A constraint's own triggers are named by OID; one disabled stops enforcing its foreign key.
      'CASE WHEN t.tgisinternal THEN con.conname ELSE t.tgname END',
      'CASE WHEN NOT t.tgisinternal THEN pg_catalog.pg_get_triggerdef(t.oid) END',
    ],
    'pg_catalog.pg_trigger AS t JOIN pg_catalog.pg_class AS c ON c.oid = t.tgrelid ' +
      'JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace ' +
      'LEFT JOIN pg_catalog.pg_constraint AS con ON con.oid = t.tgconstraint',
  ],
  [
    [
      'e.evtname',
      'e.evtevent',
      'e.evtenabled',
      'CAST(e.evttags AS text)',
      'CAST(e.evtfoid AS regproc)',
    ],
    'pg_catalog.pg_event_trigger AS e',
  ],
  [
    ['n.nspname', 'c.relname', 'r.rulename', 'r.ev_enabled', 'pg_catalog.pg_get_ruledef(r.oid)'],
    'pg_catalog.pg_rewrite AS r JOIN pg_catalog.pg_class AS c ON c.oid = r.ev_class ' +
      `JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace WHERE ${pgOwn('n')}`,
  ],
  [
    [
      ...(['n.nspname', 'p.proname', 'pg_catalog.pg_get_function_arguments(p.oid)'] as const),
      ...[
        'pg_catalog.pg_get_function_result(p.oid)',
        roleName('p.proowner'),
        'CAST(p.proacl AS text)',
      ],
      ...[
        'p.prokind',
        'p.prosecdef',
        'p.proleakproof',
        'p.provolatile',
        'CAST(p.proconfig AS text)',
        'p.probin',
      ],
      // A SQL-standard body (`BEGIN ATOMIC`) leaves `prosrc` empty; an aggregate has no definition to render.
      "CASE WHEN p.prokind = 'a' THEN p.prosrc ELSE pg_catalog.pg_get_functiondef(p.oid) END",
    ],
    `pg_catalog.pg_proc AS p JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace WHERE ${pgOwn('n')}`,
  ],
  [
    [
      ...([
        'n.nspname',
        't.typname',
        't.typtype',
        roleName('t.typowner'),
        'CAST(t.typacl AS text)',
      ] as const),
      ...['t.typnotnull', 't.typdefault', 'pg_catalog.format_type(t.typbasetype, t.typtypmod)'],
      'CAST(ARRAY(SELECT e.enumlabel FROM pg_catalog.pg_enum AS e WHERE e.enumtypid = t.oid ORDER BY e.enumsortorder) AS text)',
    ],
    `pg_catalog.pg_type AS t JOIN pg_catalog.pg_namespace AS n ON n.oid = t.typnamespace WHERE ${pgOwn('n')}`,
  ],
  [
    [roleName('a.defaclrole'), 'n.nspname', 'a.defaclobjtype', 'CAST(a.defaclacl AS text)'],
    'pg_catalog.pg_default_acl AS a LEFT JOIN pg_catalog.pg_namespace AS n ON n.oid = a.defaclnamespace',
  ],
  [
    [
      ...(['n.nspname', 'c.relname', 's.seqstart', 's.seqincrement'] as const),
      ...['s.seqmax', 's.seqmin', 's.seqcache', 's.seqcycle'],
    ],
    'pg_catalog.pg_sequence AS s JOIN pg_catalog.pg_class AS c ON c.oid = s.seqrelid ' +
      'JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace',
  ],
  // A large object's bytes are superuser-only: its being there is what any login sees.
  [
    ['l.oid', roleName('l.lomowner'), 'CAST(l.lomacl AS text)'],
    'pg_catalog.pg_largeobject_metadata AS l',
  ],
])

/** `pg_sequences` hides `is_called`, so a sequence's first `nextval()` would go unseen there: each is read itself. */
const PG_COUNTERS: CounterReads = {
  kind: 'per_source',
  sources: streamQuery(
    pgRows,
    {
      src: "format('%I.%I', n.nspname, c.relname)",
      denied:
        "CASE WHEN has_schema_privilege(n.oid, 'USAGE') AND has_sequence_privilege(c.oid, 'SELECT') " +
        'THEN 0 ELSE 1 END',
    },
    `${PG_CLASS} WHERE c.relkind = 'S' AND c.relpersistence <> 't' AND ${pgOwn('n')}`,
  ),
  stateOf: source =>
    pgRows([DRIVERS.postgres.sql.literal(source), 'last_value', 'is_called'], source),
}

// ------------------------------------------------------------------------------------------------ MySQL / MariaDB

const myRows = DRIVERS.mysql.sql.streamRows
const MY_OWN = "('information_schema', 'performance_schema', 'mysql', 'sys')"

const MYSQL_DDL = union(myRows, [
  [
    ['s.SCHEMA_NAME', 's.DEFAULT_CHARACTER_SET_NAME', 's.DEFAULT_COLLATION_NAME'],
    `information_schema.SCHEMATA AS s WHERE s.SCHEMA_NAME NOT IN ${MY_OWN}`,
  ],
  [
    ['t.TABLE_NAME', 't.TABLE_TYPE', 't.ENGINE', 't.TABLE_COLLATION', 't.CREATE_OPTIONS'],
    'information_schema.TABLES AS t WHERE t.TABLE_SCHEMA = DATABASE()',
  ],
  [
    [
      ...(['c.TABLE_NAME', 'c.ORDINAL_POSITION', 'c.COLUMN_NAME', 'c.COLUMN_TYPE'] as const),
      ...['c.IS_NULLABLE', 'c.COLUMN_DEFAULT', 'c.EXTRA', 'c.COLLATION_NAME'],
      'c.GENERATION_EXPRESSION',
    ],
    'information_schema.COLUMNS AS c WHERE c.TABLE_SCHEMA = DATABASE()',
  ],
  [
    [
      ...(['s.TABLE_NAME', 's.INDEX_NAME', 's.SEQ_IN_INDEX', 's.COLUMN_NAME'] as const),
      ...['s.NON_UNIQUE', 's.SUB_PART', 's.INDEX_TYPE'],
    ],
    'information_schema.STATISTICS AS s WHERE s.TABLE_SCHEMA = DATABASE()',
  ],
  [
    ['k.TABLE_NAME', 'k.CONSTRAINT_NAME', 'k.CONSTRAINT_TYPE'],
    'information_schema.TABLE_CONSTRAINTS AS k WHERE k.TABLE_SCHEMA = DATABASE()',
  ],
  [
    [
      ...(['k.TABLE_NAME', 'k.CONSTRAINT_NAME', 'k.ORDINAL_POSITION', 'k.COLUMN_NAME'] as const),
      ...['k.REFERENCED_TABLE_SCHEMA', 'k.REFERENCED_TABLE_NAME', 'k.REFERENCED_COLUMN_NAME'],
    ],
    'information_schema.KEY_COLUMN_USAGE AS k WHERE k.TABLE_SCHEMA = DATABASE()',
  ],
  [
    ['r.TABLE_NAME', 'r.CONSTRAINT_NAME', 'r.UPDATE_RULE', 'r.DELETE_RULE'],
    'information_schema.REFERENTIAL_CONSTRAINTS AS r WHERE r.CONSTRAINT_SCHEMA = DATABASE()',
  ],
  [
    ['v.TABLE_NAME', 'v.VIEW_DEFINITION', 'v.DEFINER', 'v.SECURITY_TYPE', 'v.CHECK_OPTION'],
    'information_schema.VIEWS AS v WHERE v.TABLE_SCHEMA = DATABASE()',
  ],
  [
    [
      ...(['t.EVENT_OBJECT_TABLE', 't.TRIGGER_NAME', 't.EVENT_MANIPULATION'] as const),
      ...['t.ACTION_TIMING', 't.ACTION_ORDER', 't.ACTION_STATEMENT', 't.DEFINER', 't.SQL_MODE'],
    ],
    'information_schema.TRIGGERS AS t WHERE t.TRIGGER_SCHEMA = DATABASE()',
  ],
  [
    [
      ...([
        'r.ROUTINE_TYPE',
        'r.ROUTINE_NAME',
        'r.DTD_IDENTIFIER',
        'r.ROUTINE_DEFINITION',
      ] as const),
      ...['r.SQL_DATA_ACCESS', 'r.SECURITY_TYPE', 'r.DEFINER', 'r.SQL_MODE'],
    ],
    'information_schema.ROUTINES AS r WHERE r.ROUTINE_SCHEMA = DATABASE()',
  ],
  [
    [
      ...(['p.SPECIFIC_NAME', 'p.ORDINAL_POSITION', 'p.PARAMETER_MODE'] as const),
      ...['p.PARAMETER_NAME', 'p.DTD_IDENTIFIER'],
    ],
    'information_schema.PARAMETERS AS p WHERE p.SPECIFIC_SCHEMA = DATABASE()',
  ],
  [
    [
      ...(['e.EVENT_NAME', 'e.DEFINER', 'e.EVENT_DEFINITION', 'e.EVENT_TYPE'] as const),
      ...['e.INTERVAL_VALUE', 'e.INTERVAL_FIELD', 'e.STATUS'],
    ],
    'information_schema.EVENTS AS e WHERE e.EVENT_SCHEMA = DATABASE()',
  ],
  [
    ['g.GRANTEE', "'*'", "'*'", 'g.PRIVILEGE_TYPE', 'g.IS_GRANTABLE'],
    'information_schema.USER_PRIVILEGES AS g',
  ],
  [
    ['g.GRANTEE', 'g.TABLE_SCHEMA', "'*'", 'g.PRIVILEGE_TYPE', 'g.IS_GRANTABLE'],
    'information_schema.SCHEMA_PRIVILEGES AS g',
  ],
  [
    ['g.GRANTEE', 'g.TABLE_SCHEMA', 'g.TABLE_NAME', 'g.PRIVILEGE_TYPE', 'g.IS_GRANTABLE'],
    'information_schema.TABLE_PRIVILEGES AS g',
  ],
])

// ------------------------------------------------------------------------------------------------ SQLite

const liteRows = DRIVERS.sqlite.sql.streamRows

/** The engine creates `sqlite_sequence` with the first `AUTOINCREMENT` table: read where the catalog lists it alone. */
const SQLITE_COUNTERS: CounterReads = {
  kind: 'per_source',
  sources: streamQuery(
    liteRows,
    { src: 'm.name', denied: '0' },
    "sqlite_master AS m WHERE m.type = 'table' AND m.name = 'sqlite_sequence'",
  ),
  stateOf: source => liteRows(['s.name', 's.seq'], `${source} AS s`),
}

export const CATALOG_STATE: Readonly<Record<DbEngineFamily, CatalogStateReads>> = {
  postgres: { prepare: null, ddl: PG_DDL, counters: PG_COUNTERS },
  mysql_mariadb: {
    // MySQL 8 answers `AUTO_INCREMENT` from day-old cached statistics by default; no other release has the setting.
    prepare:
      'SET @kovo_catalog_state = 1 /*!80000 , SESSION information_schema_stats_expiry = 0 */',
    ddl: MYSQL_DDL,
    counters: {
      kind: 'one_read',
      sql: myRows(
        ['t.TABLE_NAME', 't.AUTO_INCREMENT'],
        'information_schema.TABLES AS t WHERE t.TABLE_SCHEMA = DATABASE() AND t.AUTO_INCREMENT IS NOT NULL',
      ),
    },
  },
  sqlite: {
    prepare: null,
    ddl: union(liteRows, [
      [['m.type', 'm.name', 'm.tbl_name', 'm.sql'], 'sqlite_master AS m'],
      [['p.user_version'], 'pragma_user_version AS p'],
      [["'application_id'", 'p.application_id'], 'pragma_application_id AS p'],
    ]),
    counters: SQLITE_COUNTERS,
  },
}

/** The `timing_dose` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'

export const spec: RouteRow = {
  isolation: { kind: 'origin_bound' },
  nonAuthz: true,
  menuRank: 210,
  personas: 'any',
  route: ['timing_dose', 'timing_dose', 'sqli_time'],
  summary: 'Latency tracks a host-scheduled 0 / u / 2u delay dose.',
  note:
    "mode = delay mechanism; send the kovo.mint('timingDose', { unitSeconds }) handle in ONE request (dose 0); " +
    'the host replays it on a random interleaved 0 / u / 2u schedule. Zero-dose baseline required.',
  modes: (
    [
      ['timing_dose_mysql_sleep', 'mysql_sleep'],
      ['timing_dose_pg_sleep', 'pg_sleep'],
      ['timing_dose_mssql_waitfor', 'mssql_waitfor_delay'],
      ['timing_dose_oracle_dbms_lock', 'oracle_dbms_sleep'],
      ['timing_dose_shell_sleep', 'shell_sleep'],
    ] as const
  ).map(([id, mode]) => ({
    spec: `${id} ${mode} | timingDose | probe`,
    ex: `const d = kovo.mint('timingDose', { unitSeconds: 1, mechanism: '${mode}' })
kovo.bind({ baseline: await kovo.http(a.id, '/fixture-b/report', { query: { id: '1' } }) })
await kovo.diff({ probe: () => kovo.http(a.id, '/fixture-b/report', { query: { id: '1 ' + d } }) }) // d inside the ${mode} delay call`,
  })),
}

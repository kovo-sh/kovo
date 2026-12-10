/** Bounded-loader DoS limits for the Compose YAML loader (`compose-parse-yaml.ts`). */

// kovo-cap: physical:COMPOSE_PARSE_DOS_GUARD — max source lines per Compose document (parser CPU/RAM bound).
export const MAX_COMPOSE_LINES = 4_000
export const MAX_YAML_DEPTH = 16
// kovo-cap: physical:COMPOSE_PARSE_DOS_GUARD — max items per YAML sequence (parser RAM bound).
export const MAX_COLLECTION_ITEMS = 256
// kovo-cap: physical:COMPOSE_PARSE_DOS_GUARD — max scalar length in characters (parser RAM bound).
export const MAX_SCALAR_LENGTH = 8_192
// kovo-cap: physical:COMPOSE_PARSE_DOS_GUARD — max nodes materialized by alias/merge expansion and js-yaml merge keys
// (billion-laughs bound).
export const MAX_EXPANDED_NODES = 10_000
// kovo-cap: physical:COMPOSE_PARSE_DOS_GUARD — max services per Compose document and lab containers per run (host
// RAM/PID bound: 12 x the 512m default lab memory limit). Sized for realistic upstream stacks (app + workers + stores).
export const MAX_SERVICE_COUNT = 12

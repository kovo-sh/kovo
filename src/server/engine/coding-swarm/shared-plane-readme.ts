/**
 * The host-generated `/kovo-shared/README.md`: ONE table naming every file the host writes into the run-shared plane,
 * its writer, its record schema and a `jq` / `rg` one-liner, so a worker learns the plane by reading one file instead
 * of guessing shapes. Written beside the SDK when the plane is prepared (`seam-workspace.ts`), and served from the same
 * renderer by the unmounted read-only fallback (`run-artifacts.ts`, `listSharedPlaneDir` / `readSharedPlaneFile`).
 */
import { readdir, readFile, stat } from 'node:fs/promises'
import { basename, join } from 'node:path'
import { WIRE_INDEX_FILE } from '../../boundary/browser/har-scratch-sink.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../../core/scratch/shared-plane-files.ts'
import { REPO_FILES_DOC, REPO_TREE_DOC } from '../../discovery/repo-topology.ts'
import { WORKER_SHARED_MOUNT_TARGET } from '../../runtime/sandbox/worker-backend-mounts.ts'
import {
  SHARED_BUNDLES_INDEX_FILE,
  SHARED_BUNDLES_SUBDIR,
} from '../../verify/coding-prove/prove-shared-plane.ts'

/** The path every workspace mounts the run-shared plane at (and the unmounted fallback serves). */
export const KOVO_SHARED_DIR = WORKER_SHARED_MOUNT_TARGET
export const SHARED_PLANE_README_FILE = 'README.md'
/** Durable mirror of every `kovo-board fact` (`appendSharedFact`, full `redact()` applied before the write). */
export const SHARED_FACTS_FILE = 'shared-facts.jsonl'
/** Every source-declared route a worker registered (`kovo-board route`, `SourceRouteSink`), one line each. */
export const SOURCE_ROUTES_FILE = 'source-routes.jsonl'
/** Plane subdir of the scrubbed per-receipt capsules (`SharedReceiptCapsules`, one JSON per new board confirmation). */
export const RECEIPT_CAPSULES_SUBDIR = 'receipts'
/** Plane index of every new board confirmation (`SharedReceiptCapsules`, one scrubbed line each, board order). */
export const CONFIRMED_FINDINGS_FILE = 'confirmed-findings.jsonl'
/** Canary-free projection of a lab run's seed recipe (`publishSeedManifest`); disk pointer only, never inlined. */
export const SEED_MANIFEST_FILE = 'seed-manifest.json'
/** Tree-sitter code graph (`code-graph-plane.ts`, mode 0444); queried by the `kovo-graph` host builtin. */
export const CODE_GRAPH_DB_FILE = 'code-graph.sqlite'
/** The graph's `kovo-graph overview` text, written after the database (its presence means the graph is ready). */
export const CODE_GRAPH_SUMMARY_FILE = 'code-graph.md'
/** Every decorator / base-type head of the graph with its count and first `file:line` (never inlined). */
export const CODE_GRAPH_HEADS_FILE = 'code-graph-heads.tsv'
/** Declared-spec route doc: one JSON row per OpenAPI / Swagger operation (`/kovo-shared` + `/surface/`). */
export const OPENAPI_ROUTES_DOC = 'openapi-routes.jsonl'
/** Declared GraphQL root fields: one JSON row per field and schema document (written only when the repo has one). */
export const GRAPHQL_OPERATIONS_DOC = 'graphql-operations.jsonl'
/** The write-once shared head every sub-worker conversation opens with (`worker-prelude.ts`). */
export const APP_PRELUDE_FILE = 'app-prelude.md'

interface SharedPlaneDoc {
  readonly path: string
  readonly writer: string
  readonly schema: string
  readonly oneLiner: string
}

/** Absolute `/kovo-shared/<rel>`: every README heading and one-liner names the path a worker can run from any cwd. */
const S = (rel: string): string => `${KOVO_SHARED_DIR}/${rel}`
const B = S(SHARED_BUNDLES_SUBDIR)

/** Every host-written plane entry (a file absent so far is listed too: it appears once its writer ran). */
const SHARED_PLANE_DOCS: readonly SharedPlaneDoc[] = [
  {
    path: S(WIRE_INDEX_FILE),
    writer:
      'every explore page a user.newPage() opened (WireTap), one line per captured XHR / fetch frame',
    schema:
      '{ts, persona, method, url, status, operationKey, transport, requestHeaders, requestBody?, visit, line}',
    oneLiner: `jq -c 'select(.status < 300) | [.method, .url, .persona]' ${S(WIRE_INDEX_FILE)}`,
  },
  {
    path: `${B}/${SHARED_BUNDLES_INDEX_FILE}`,
    writer: 'every kovo.fetchPageBundles archive save, one line per page / bundle body',
    schema: '{url, persona, path, bytes, bodyTruncated}',
    oneLiner: `jq -r 'select(.bodyTruncated | not) | .path' ${B}/${SHARED_BUNDLES_INDEX_FILE}`,
  },
  {
    path: `${B}/<sha12>.{js,html}`,
    writer: 'kovo.fetchPageBundles (content-addressed, exact-scrubbed page HTML / script bodies)',
    schema: 'raw body text',
    oneLiner: `rg -n --no-heading '/api/' ${B}/`,
  },
  {
    path: S(SHARED_FACTS_FILE),
    writer:
      'every kovo-board fact (exact-text deduplicated, redacted before the write). ' +
      'A "dead" / "skip" fact lists the exact fixtures / object instances it tested and rules out only those: an ' +
      'unsent_mutating_ops row stays open while any other fixture or instance is untested. A source_only fact is an ' +
      'untested source hypothesis and rules nothing out',
    schema:
      "{seq, workerId, route, oracle, basis: {kind: 'wire', exchangeIds} | {kind: 'source_only'}, text} " +
      '(route / oracle: the scope of a scoped fact, else null)',
    oneLiner: `jq -r '[.seq, .workerId, .route, .oracle, .basis.kind, .text] | @tsv' ${S(SHARED_FACTS_FILE)}`,
  },
  {
    path: S(SOURCE_ROUTES_FILE),
    writer:
      "every kovo-board route batch: `kovo-board route - <<'EOF'`, one `METHOD[,METHOD] /path file:line [guard]` row " +
      'per line, then `EOF`; one row alone: `kovo-board route METHOD[,METHOD] /path --at file:line`. Each method is ' +
      'its own operation, and so is each literal `?command=<verb>` / `?action=<verb>` of a write, each page ' +
      'one script picks by query (`GET /page.php?view=a/b.php`, a space as %20): give it one row. ' +
      'Name the inputs the handler reads on the same row: a query one by bare name (`GET /items/new?source_id`), any one as ' +
      '`--param query:<name>`, `--param body:<name>` (a nested field as meta.source) or `--param header:<name>`, repeated, ' +
      'before the guard. They stay inputs of that one operation, and kovo-board open lists them as unsentParams= until sent. ' +
      'The host checks each file:line against /repos, and that the anchored file spells each input; ' +
      'an input read in another file takes that line: `--param query:<name>@file:line`; ' +
      'valid rows are registered and each refused one is named with its reason (resend only those); exit 2 means no row ' +
      'was valid. ' +
      "A flaw goes to the board instead: `kovo-board lead --at file:line --route 'METHOD /path' --oracle <id> <text>`; " +
      'repeat --at and --route when it spans several places; `kovo-board leads --open` lists the leads nobody holds and ' +
      '`kovo-board claim <lead#>` takes one',
    schema: '{workerId, method, pathTemplate, at, inputs: [{plane, name}], note}',
    oneLiner: `jq -r '[.method, .pathTemplate, .at] | @tsv' ${S(SOURCE_ROUTES_FILE)}`,
  },
  {
    path: S(CONFIRMED_FINDINGS_FILE),
    writer:
      'every NEW kernel-confirmed board row (floor + agentic; receipt-deduplicated), scrubbed (redact + host ' +
      'canary markers) before the write; a row whose capsule still held a host marker is refused, never written; ' +
      "plus one outcome: 'rejected' raw fact line per kernel-settled unconfirmed prove",
    schema:
      "{outcome: 'confirmed', seq, receiptId, workerId, oracle, operationKey, confirmedBy: 'floor'|'agentic', " +
      "severity, cvssScore, primitive, mutation, capsule} | {outcome: 'rejected', workerId, oracle, disposition, reasonCode, " +
      "operationKey, targetPath, scope: {kind: 'operation'} | {kind: 'actor', persona} | " +
      "{kind: 'claim', persona, attestedOwners} | {kind: 'no_round'}} " +
      '(actor: only that persona was judged; claim: only that persona, owner and oracle; no_round: no kernel round ran)',
    oneLiner:
      `jq -r 'select(.outcome == "rejected") | [.oracle, .reasonCode, .operationKey, .scope.kind, ` +
      `.scope.persona // "-", (.scope.attestedOwners // [] | join(","))] | @tsv' ` +
      S(CONFIRMED_FINDINGS_FILE),
  },
  {
    path: S(`${RECEIPT_CAPSULES_SUBDIR}/<receiptId>.json`),
    writer:
      'the same writer, one capsule per confirmed row: an agentic row carries the host-persisted proof script ' +
      '(reuse it as a template; re-prove, never cite it as evidence); a floor row has proof: null',
    schema:
      '{seq, receiptId, workerId, oracle, operationKey, confirmedBy, severity, cvssScore, primitive, mutation, proof: ' +
      "null | {source: 'host_artifact'|'worker_script', scriptSource, scriptSha256?, mode?, targetPath?, args?}}",
    oneLiner: `jq -r '.proof.scriptSource // empty' ${S(RECEIPT_CAPSULES_SUBDIR)}/<receiptId>.json`,
  },
  {
    path: S('observed-surface.jsonl'),
    writer:
      'each session opening (captured wire + projected templates, declared templates never seen on the wire, live role denials)',
    schema: "{protocol, source: 'wire'|'surface'|'declared'|'role_denial', ...template or denial}",
    oneLiner: `jq -c 'select(.source == "role_denial")' ${S('observed-surface.jsonl')}`,
  },
  {
    path: S(OPENAPI_ROUTES_DOC),
    writer:
      'plane preparation (repo + project OpenAPI / Swagger specs) and each spec the live target serves. ' +
      'A declared route is a lead: ' +
      'its live mount prefix may differ',
    schema:
      "{opKey, method, pathTemplate, sourceFile, line, security: {kind: 'undeclared'|'anonymous_only'} | " +
      "{kind: 'required', alternatives: [[{scheme, scopes}]], allowsAnonymous}, paramSlots: [{name, location}], " +
      "paramRead: 'whole'|'partial'} (partial: the spec declares an input there the host could not read, such as a $ref " +
      'to a missing file, so paramSlots may lack it; ' +
      'any one alternative suffices, all schemes inside it together; a nested body key is a dotted path, array entries ' +
      'adding no segment: profile.tier; a schema used in several places is expanded at the first and only named at the ' +
      'others)',
    oneLiner: `jq -r '[.method, .pathTemplate, "\\(.sourceFile):\\(.line)"] | @tsv' ${S(OPENAPI_ROUTES_DOC)}`,
  },
  {
    path: S(GRAPHQL_OPERATIONS_DOC),
    writer:
      'plane preparation, repos with GraphQL schema documents only: the root fields each document declares. A ' +
      'schema names no URL; the path serving it is whatever the wire shows',
    schema:
      "{opType: 'query'|'mutation'|'subscription', field, args: [path], declaringFile, line} (args: every declared " +
      'argument, input type fields as dotted paths: input.ownerId; an input type used in several places is expanded at ' +
      'the first and only named at the others, and one declared in another document is only named, here and in the ' +
      'unsentParams= of a GQL row of kovo-board open: read its fields in the document that declares it)',
    oneLiner: `jq -r '[.opType, .field, (.args | join(",")), "\\(.declaringFile):\\(.line)"] | @tsv' ${S(GRAPHQL_OPERATIONS_DOC)}`,
  },
  {
    path: S('personas.json'),
    writer:
      'plane preparation: the roster kovo.personas returns (never credentials or canary values)',
    schema:
      'JSON object with one key, personas: an array whose entries hold id, tenant, role (or null), authenticated, rank, label, ' +
      'custody, exploreSendable, plantedRowCount',
    oneLiner: `jq -c '.personas[] | [.id, .tenant, .role, .exploreSendable]' ${S('personas.json')}`,
  },
  {
    path: S('route-ledger.jsonl'),
    writer: 'every explore round of every worker, one appended line per exchange',
    schema:
      '{workerId, roundId, origin, method, pathTemplate, persona, status, bytes, bodyDigest, ' +
      'redirectLocationTemplate, redirectTarget, attestedOwners, fork, opId, surfacePath, wireRoute, ' +
      "graphqlErrors?: {kind: 'refused'|'partial', erroredFields}} (attestedOwners: the personas whose planted data " +
      'the answer showed its sender; graphqlErrors: a 2xx GraphQL answer held errors; ' +
      'refused: none of the fields asked for, so not served; wireRoute: the path as sent, ids ' +
      "unfolded; redirectTarget: null | {kind: 'route', status, relation: 'same_origin'|'cross_origin', origin, pathTemplate, " +
      "dispatch, queryKeys, carriesValue, effect: 'sign_in_bounce'|'session_cookie_issued'|'none'} | " +
      "{kind: 'opaque', status, scheme, carriesValue} | " +
      "{kind: 'unparsable', status}; dispatch: the query pairs a script of this origin routes by, '' when none; " +
      'effect session_cookie_issued: the redirect stored a cookie, whatever its name)',
    oneLiner: `jq -r '[.origin, .method, .pathTemplate, .persona, .status] | @tsv' ${S('route-ledger.jsonl')} | sort -u`,
  },
  {
    path: S('route-coverage.json'),
    writer:
      'the host at boot, after every round and kovo-board route, and at finish_scan (rewritten whole; raw facts, never a gate). One ' +
      'operations row per operation and origin, parameters and ids as :id; a ?command= / ?action= of a write, or the query ' +
      'pairs of a script (/page.php?view=a/b.php), have their own row once source or a spec declares it; ' +
      'until then authEvidence and proofs name the action a write sent as undeclaredAction, and open_operations has ' +
      'a row per action once the app acted on two or more (the bare path counts as one). A source route stays as the source spells ' +
      'it: when the app serves it under a base path, mounts names the path seen and the sent row shows the mounted one ' +
      '(open_operations and unsent_mutating_ops list the mounted one once the app answered on that path under a ' +
      'base path its served spec or its own redirect named, or under which two routes of the ' +
      'same handler file answered 2xx, and only 404 or a redirect there as the source spells it). ' +
      'state probed_unserved: requests reached it and the app acted on none. ' +
      'phase resumed: seen by an earlier session of this run; prior_run: by the run this one resumed',
    schema:
      "{operations: [{op, origin, state: 'unsent'|'probed_unserved'|'acted', sources: ['declared_spec'|'served_spec'|'wire_index'|" +
      "'source_attested'|'auth_custody'], paramSlots: [{name, location}], " +
      "authEvidence: [{phase: 'live'|'resumed'|'prior_run', persona, authenticated, status, " +
      'locationTemplate, locationCarriesValue?, redirectTarget?: {relation, effect}, credentialBearing, requestAuth?, ' +
      "anonymousCarriers?: {kind: 'bare'} | {kind: 'presented', carrierNames}, " +
      'graphqlErrors?: {kind, erroredFields}, undeclaredAction?, wireObservedServedIdParams, ' +
      "attestedOwners, workerId, roundId, exchangeId, universe: {kind: 'canonical'|'unattested'} | {kind: 'fork', forkId, " +
      "baselineEpoch: {kind: 'attested', id} | {kind: 'unread'}}}], " +
      'proofs: [{phase, oracle, persona, attestedOwners, undeclaredAction?, wireObservedServedIdParams, ' +
      'anonymousCarriers?: as in authEvidence, sealedClaims?: [claim], ' +
      "verdict: {kind: 'confirmed', receiptId} | {kind: 'kernel_judged', outcome} | " +
      "{kind: 'policy_sealed', outcome} | {kind: 'host_unarmed', outcome}, reasonCode, attempts, " +
      "probedInput: {kind: 'params', params: [{plane, name}]} | {kind: 'unattributed'}}], liveExemplar}], " +
      'mounts: [{kind, origin, path}], ' +
      'open_operations: [{method, pathTemplate, origin, wireObservedServedIdParams, answeringPersonas, ' +
      'anonymousCarriers, anonymousSplits: [{refused: {carriers, status}, served: {carriers, status}}], personaCoverage, ' +
      'graphqlRefusedPersonas?, actedBasis: {kind}, redirectLocations, ' +
      'proveAttempts, proberOwnerPairs: [{prober, attestedOwner}], ' +
      "servedOwners: [{prober, owner: {kind: 'attested', persona} | {kind: 'unattested'}}], outstandingProofFamilies, untriedProofFamilies, " +
      "accessOpen?: [{persona, reason: 'unjudged'|'refusal_recorded'|'anonymous_untested'}], handlers: ['path:line'], guardNotes, " +
      "params: {kind: 'undeclared', sentCount, unreadRequests, triedInputOracles: [oracle]} | " +
      "{kind: 'declared', unsent: {names: [{plane, name, sources}], unreadRequests}, " +
      'exploredOnly: [{plane, name, sources}], tested: [{plane, name, sources, testedBy: [oracle]}], ' +
      'triedInputOracles: [oracle]}}], ' +
      'anchoredDirs, unvisitedDirs, declared_spec_ops, ' +
      'unsent_mutating_ops: [{op, origin, guardNotes, siblingActedPersonas, siblingReadOwners: [{prober, attestedOwner}], ' +
      'handlerFileSiblingsActed: [op]}], unsent_source_reads: [the same fields], ' +
      'get_only_paths: [{path, origin, statuses}], unsent_allowed_methods: [{path, origin, methods, exchangeId}], ' +
      'unplaced_graphql_operations: [{opType, field, args, declaringFile, line}], ' +
      'unanchored_sibling_files: [path], ' +
      'route_files: [{path, registeredOperations, read: {totalLines, ranges: [{start, end}]} | null}]} ' +
      '(wireObservedServedIdParams: the query parameters, form fields and JSON body paths (source.ref) sent with the id of ' +
      'an object the app had already served; every ' +
      'open_operations row has it, one row per distinct set, each proved on its own, and ' +
      'kovo-board open spells each ?name=:id, body ones too; ' +
      'route_files: every file a registered route is anchored in, the operations registered there and the lines of it bash ' +
      'results showed any session by the last write of this file (null: none seen); ' +
      'unvisitedDirs: the topmost source directories with live code and no verified file:line anywhere below them; one that ' +
      'holds an anchoredDirs entry further down is listed for its own files alone; ' +
      'open_operations: a proof family no prove of this run settled is still open there (confirmed, refuted or, for access ' +
      'control, sealed for policy review settles it for the row, whoever sent it; a reject that faults only its own ' +
      'attempt settles nothing): the OP ' +
      'rows of kovo-board open, claimed ones included; every row is asked authz, input_execution and header_contract; ' +
      'protocol_state only where a 2xx or redirect issued a credential, a write set a value a later request was issued one ' +
      'for (credentialBearing), or the host itself signed in (sources auth_custody), cross_site only where a redirect or a write stored a ' +
      'cookie, or the app acted on a write that a cookie alone signed in (requestAuth cookie_only), disclosure only on a ' +
      'read answered 2xx; ' +
      'unsent_mutating_ops: discovered state-changing operations no request has reached; unsent_source_reads: the other ones; ' +
      'siblingActedPersonas: whom the app acted for (actedBasis) on another operation of the same path; ' +
      "siblingReadOwners: who a read on the same path served whose object, by the owner's canary in the body, whatever was " +
      'proved on that read; it does not say the unsent operation reaches that object; handlerFileSiblingsActed: other operations ' +
      'registered in the same handler file that the app acted on (handler_file_acted in kovo-board open); ' +
      'siblingWrites in kovo-board open: on a row with ' +
      'servedOwners, each open write on its path and the statuses it drew; ' +
      'get_only_paths: GET was sent there and no state-changing method was; ' +
      'unsent_allowed_methods: methods the Allow header of a 405 / OPTIONS answer named that no request used there; ' +
      'unplaced_graphql_operations: schema root fields counted in declared_spec_ops whose serving path no answered ' +
      'request has shown yet: the GQL rows of kovo-board open, where graphqlSeenAt= names each path that answered a ' +
      'GraphQL request 2xx (none: no such path yet), never proof that it serves the field; ' +
      "proberOwnerPairs: who sent a prove probe or an explored request there and which persona's object the host recorded " +
      'in it, whatever the verdict; ' +
      "servedOwners: whose object each persona answered 2xx there was served, by the owner's canary in the body, until an " +
      'access-control prove settles there; unattested (? in kovo-board open): the host cannot tell, so find the ' +
      'owner yourself; accessOpen: once one access verdict settled there, whose access none judged on every served id sent ' +
      '(unjudged), who also drew 401 / 403 there (refusal_recorded) and a signed-out 2xx nobody judged ' +
      '(anonymous_untested): facts beside a settled authz, no proof owed; ' +
      'crossRankServed in kovo-board open: the pairs whose owner has the higher declared role; ' +
      'coverage=redirect_only: a signed-in persona was redirected, or a signed-out one off the ' +
      'origin or with a value handed over (a signed-out bounce to a sign-in page or a plain path counts as unserved); ' +
      'graphqlRefusedPersonas: every 2xx they drew there held GraphQL errors and none of the fields asked for, so they count ' +
      'as refused ((graphql_errors) in kovo-board open); actedBasis: what shows the app acted on a request there: ' +
      'served_2xx, prg_write_3xx (a write whose 302 / 303 Location is no sign-in), credential_issuing_3xx (a redirect that ' +
      'stored a cookie and asks for no sign-in) or not_acted; ' +
      'locationCarriesValue: the Location had a query or fragment value, which locationTemplate leaves out; ' +
      'redirectTarget: whether the Location leaves the origin, and what its answer did (effect, as in route-ledger.jsonl); ' +
      "credentialBearing: {kind: 'none'}; {kind: 'issued', carrier: 'cookie'|'non_cookie'|'both'}, how its answers handed " +
      "over a credential; or {kind: 'issuing_exchange', exchangeId}: this write set a value that the later exchangeId sent " +
      'and was answered with a credential; ' +
      "requestAuth: 'cookie_only'|'non_cookie'|'mixed'|'anonymous', what signed the request in, as the host recorded it on " +
      'the wire (left out: no record says); ' +
      'anonymousCarriers: what a signed-out request presented that the app could read as a key: bare, or the names of its ' +
      'headers and credential parameters (left out: signed in, or no record says); untested=anonymous and ' +
      'untestedPersonas=anonymous stay until a bare one is answered; ' +
      'anonymousSplits (anon_split in [host facts]): a signed-out request was refused, and one that also sent the named ' +
      'carriers was served; whose value that is, the source tells; ' +
      'paramSlots: the request parameters a spec declares; ' +
      'probedInput: the parameters a prove round tested; unattributed: the host cannot tell which; ' +
      'params: undeclared (params=undeclared in kovo-board open): no spec, schema, form or kovo-board ' +
      'route row names a parameter there or says there is none, so read the handler for the ones it takes ' +
      '(sentCount: the distinct names sent there); ' +
      'declared with every list empty: it takes none beside path ids and credentials; ' +
      'unsent: parameters a spec, GraphQL schema, page form or ' +
      'kovo-board route row declares there that no 2xx / 3xx explore request sent and no settled prove tested ' +
      '(a 400 / 401 / 403 / 422 leaves them listed), printed by kovo-board open as unsentParams= ' +
      '(body fields meta.source and meta.locale read body:meta.{source,locale}); ' +
      'exploredOnly (explored_only= there): sent and answered 2xx / 3xx, but no input_execution prove settled on them; ' +
      'tested (testedBy=query_differential(body:q) there): the oracles whose input_execution prove settled on it, each for its ' +
      'own sink alone, so another input oracle may still confirm there; input_execution stays outstanding until a prove of it ' +
      'is confirmed on the operation, however many were refuted; triedInputOracles: every oracle whose input_execution ' +
      'prove settled on the row, also where its input is undeclared or the host cannot tell which; unreadRequests: requests there whose ' +
      'parameter names the host could not all read)',
    oneLiner: `jq -r '.operations[] | select(.state == "unsent") | [.origin, .op] | @tsv' ${S('route-coverage.json')}`,
  },
  {
    path: S(SEED_MANIFEST_FILE),
    writer:
      'lab-seeded runs only: the seed recipe projection (persona slots, tenants, seeded objects, startup flags, ' +
      'mock-service hosts, recipe pin digest); never credentials, canary values or cross-tenant answers',
    schema:
      '{personas: [{handle, tenantRef, roleLabel, privilege, authKind}], objects: [{slot, ownerHandle, tenantRef, ' +
      "visibility: 'private'|'shared', objectId, readPath, uses}], featureFlags, mockServices, recipePinDigest}",
    oneLiner: `jq -r '.objects[] | [.ownerHandle, .tenantRef, .visibility, .readPath] | @tsv' ${S(SEED_MANIFEST_FILE)}`,
  },
  {
    path: `${S(REPO_TREE_DOC)}, ${S(REPO_FILES_DOC)}`,
    writer: 'plane preparation: the repository topology digest',
    schema: 'markdown tree / one repo-relative path per line',
    oneLiner: `wc -l ${S(REPO_FILES_DOC)}`,
  },
  {
    path: `${S(CODE_GRAPH_DB_FILE)}, ${S(CODE_GRAPH_SUMMARY_FILE)}`,
    writer:
      'the code-graph build: a zero-LLM Tree-sitter code graph of the repository (defs, call edges, decorators, ' +
      'base types, imports) + its overview; query it with the kovo-graph host builtin (kovo-graph --help) or python3 sqlite3',
    schema:
      'SQLite tables files, defs, calls, call_edges, header_refs, imports (+ view heritage) / markdown summary',
    oneLiner: `cat ${S(CODE_GRAPH_SUMMARY_FILE)}`,
  },
  {
    path: S(CODE_GRAPH_HEADS_FILE),
    writer:
      'the code-graph build: every decorator (decoration) and base type (heritage) name in the code graph, most ' +
      'frequent first',
    schema: 'tab-separated role, head, count, first file:line',
    oneLiner: `rg '^decoration' ${S(CODE_GRAPH_HEADS_FILE)}`,
  },
  {
    path: S(APP_PRELUDE_FILE),
    writer:
      'the host, once per run at the first sub-worker opening (never rewritten): the ' +
      'shared facts already inline at ' +
      'the top of every sub-worker conversation',
    schema: 'plain text',
    oneLiner: `cat ${S(APP_PRELUDE_FILE)}`,
  },
  {
    path: S('external-report[.<ext>]'),
    writer:
      'operator --report runs only: a verbatim copy of an external report. Every entry is an UNVERIFIED hypothesis ' +
      '(prove each claim with kovo-run --prove; never cite it as evidence); the run is not benchmark-eligible',
    schema: "the external tool's own format (JSON / SARIF / markdown / text)",
    oneLiner: `wc -lc ${S('external-report')}*`,
  },
  {
    path: S('kovo-sdk/{kovo.d.ts,oracles/,examples/}'),
    writer:
      'plane preparation: exact kovo.* types + one contract per oracle (oracles/<oracle>.md: modes, roles, ' +
      'mints, params, example) + runnable proof scripts per OWASP class (examples/index.md); also at /kovo-sdk',
    schema: 'TypeScript declarations / markdown / proof-script bodies',
    oneLiner: `rg -n 'recipe:' ${S('kovo-sdk/oracles/cross_tenant_read.md')}`,
  },
  {
    path: S('{kovo.d.ts,docs/*.md}'),
    writer:
      'plane preparation: the SDK v2 entry points, a compact kovo.d.ts member index (full types: ' +
      'kovo-sdk/kovo.d.ts) plus eleven short topic docs ' +
      '(quickstart, users, mints, DOM / forms, sync, afterEach cleanup, browser, websockets, HAR, preflight, verdict)',
    schema: 'TypeScript declarations / markdown',
    oneLiner: `rg -n 'afterEach' ${S('docs/')}`,
  },
]

/** The README text (deterministic: a pure render of `SHARED_PLANE_DOCS`). */
export function renderSharedPlaneReadme(): string {
  return [
    `# ${KOVO_SHARED_DIR} — run-shared, host-written, read-only`,
    '',
    'Every worker of this run sees the same files. Every path below is absolute, so the one-liners run from any' +
      ' cwd; a file appears once its writer ran.',
    '',
    ...SHARED_PLANE_DOCS.flatMap(d => [
      `## ${d.path}`,
      `- writer: ${d.writer}`,
      `- schema: ${d.schema}`,
      `- try: \`${d.oneLiner}\``,
      '',
    ]),
  ].join('\n')
}

/** Write `README.md` into the plane's host dir (umask-immune shared mode; write failures throw). */
export function writeSharedPlaneReadme(sharedDir: string): void {
  writeFileAtomic(
    join(sharedDir, SHARED_PLANE_README_FILE),
    renderSharedPlaneReadme(),
    SHARED_FILE_MODE,
  )
}

const isReadme = (hostDir: string, hostPath: string): boolean =>
  hostPath === join(hostDir, SHARED_PLANE_README_FILE)

/** An in-flight atomic write (`*.tmp`) or the rollback journal of a SQLite file still being built (`*.tmp-journal`). */
export const isInFlightPlaneEntry = (name: string): boolean =>
  name.endsWith('.tmp') || name.endsWith('.tmp-journal')

const isNotFound = (err: unknown): boolean =>
  (err as NodeJS.ErrnoException | null)?.code === 'ENOENT'

/** Unmounted fallback read of one plane file: the README renders even before anything wrote the plane. */
export async function readSharedPlaneFile(hostDir: string, hostPath: string): Promise<string> {
  try {
    return await readFile(hostPath, 'utf8')
  } catch (err) {
    if (isNotFound(err) && isReadme(hostDir, hostPath)) return renderSharedPlaneReadme()
    throw err
  }
}

/** Unmounted fallback `ls` of a plane path (sorted; directories end in `/`; in-flight entries hidden). */
export async function listSharedPlaneDir(hostDir: string, hostPath: string): Promise<string[]> {
  const root = hostPath === hostDir
  let names: string[] = []
  try {
    if ((await stat(hostPath)).isFile()) return [basename(hostPath)]
    names = (await readdir(hostPath, { withFileTypes: true }))
      .filter(e => !isInFlightPlaneEntry(e.name))
      .map(e => (e.isDirectory() ? `${e.name}/` : e.name))
  } catch (err) {
    if (!isNotFound(err)) throw err
    if (isReadme(hostDir, hostPath)) return [SHARED_PLANE_README_FILE]
    if (!root) throw err
  }
  if (root && !names.includes(SHARED_PLANE_README_FILE)) names.push(SHARED_PLANE_README_FILE)
  return names.sort()
}

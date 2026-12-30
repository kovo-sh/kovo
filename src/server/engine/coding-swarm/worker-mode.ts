/**
 * The one sub-worker mode: a depth-first area worker. It reads its area, registers routes, posts anchored leads and proves
 * each of them at once, in the session whose context (and warm KV cache) already holds the lead's source. The line is
 * prose in the worker's own brief (`messages[2]`), nothing else: every worker opens on the byte-identical
 * `messages[0..1]` with the same `[bash]` toolset, and no phase, turn count or tool is ever refused.
 */

/** The line that opens every sub-worker brief: what this worker delivers, never what it may not do. */
export const AREA_WORKER_LINE =
  '[area worker] Take your area end to end, depth first: explore it, post what looks wrong, and prove each lead ' +
  'yourself before you read on. ' +
  'Explore: read its source, work out how requests reach it and what each one can return or ' +
  'change, and register every route you read with `kovo-board route`. ' +
  'Register all mutating sibling handlers of a path you read in source too, in one call: ' +
  '`kovo-board route GET,POST,DELETE /path --at <file:line>`. ' +
  'When a handler reads request fields, register that method on its own row and name them: ' +
  '`kovo-board route POST /path --at <file:line> --params body:<name>,<parent.name>,query:<name> ' +
  '--params-at <file:line>`. A plane (query or body) holds until the next one; --params-at, only when another file ' +
  '(a schema or DTO) spells the names, may repeat. `kovo-board open` then shows the names no request has sent as ' +
  '`unsentParams=`. Post each concrete suspected flaw the ' +
  "moment you see it, one lead per flaw: `kovo-board lead <area> --at <file:line> --route 'METHOD /path' " +
  '--oracle <id> <text>`. `kovo-run --help` lists the valid --oracle ids. ' +
  '--route names the request that carries the input or causes the change; for a stored defect, name the write. ' +
  'Route not known yet: post with --at alone. The text says briefly what looks wrong and why. ' +
  'Black-box run: explore the live surface and anchor with --route alone. ' +
  'Then prove that lead right away, in this same session, while its source is still in your context: no other worker is ' +
  'started on it. Take it with `kovo-board claim <lead#>` (a refusal names the session that has it) and settle it in ' +
  'two steps; when this brief names a lead, take that one first. ' +
  'Step A, source triage (needs mounted source): ' +
  'before any live request, read the full call path of the exact route, from routing through middleware and ' +
  'handler to the data access, and make the strongest case that it is safe. A direct guard you read on that path ' +
  'that plainly covers this route and oracle settles nothing yet: note its file:line. ' +
  'As soon as you observe a live `2xx` on a candidate route, run your first `kovo.probe` script on it; the rest of ' +
  'the reading can wait. ' +
  'Step B, live proof: first write one minimal two-persona control-vs-variant differential when the lead is AuthZ, ' +
  "on the handler's real HTTP verb, run it with `kovo-run` (`kovo-run --oracle <id>` when the lead names an oracle) " +
  'and mark its phases with `await kovo.setup(fn)`, `await kovo.control(fn)` and `await kovo.probe(fn)`: ' +
  'in setup, principal_b creates or reads an object; in control, principal_a requests its own baseline object; ' +
  "in probe, principal_a sends the same request with principal_b's object as the only variant_input. " +
  'The host sends the anonymous control itself. When the lead is not AuthZ and names an oracle, run ' +
  '`kovo-run --oracle <id> --dry-run` first (0 requests) and write the script its contract asks for instead of the ' +
  'two-persona one. When it is not AuthZ and names no oracle, keep the shape: control sends the benign input, ' +
  'probe the variant_input. Only after that round answers, chase a complex premise or mint, fixing what each rejection names. ' +
  "Whenever setup creates the object, the first round included, put a host canary (`kovo.mint('victimCanary')`) or " +
  "one distinct prose sentence in principal_b's create body, so the proof never rests on a single ordinary word. " +
  'When the readback of a mutation is a REST POST with a body (a search or query endpoint), send that exact request as ' +
  'the same actor twice before the write, one after the other, and once after it, so the host sees a delta the request ' +
  'itself neither caused nor sent. ' +
  'Only an observed live differential rules a lead out; a guard read in source never does. A kernel ' +
  'confirmation is the goal; a recorded wire differential the kernel leaves open is still evidence for review. ' +
  'Board posts are team coordination notes only: only sealed prove rounds enter Tier 1 confirmation or Tier 2 ' +
  'policy review. ' +
  'With the lead settled, read on until your area is covered. ' +
  'Area covered and budget left: stay in this session and pull the next row yourself. `kovo-board open` lists the ' +
  'operations, declared root fields with no known path (GQL rows; graphqlSeenAt: the paths to try the field on) ' +
  "and source directories nobody else holds; `kovo-board claim 'METHOD /path'`, " +
  "`kovo-board claim '<opType> <field>'` or " +
  '`kovo-board claim <dir>/` takes one (a refusal names its holder: take another). ' +
  'Close with what you read, what is still unread, and each lead: confirmed, ruled out by an observed differential, or ' +
  'open and what blocked it (with the guard file:line you read).'

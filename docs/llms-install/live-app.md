# Testing a live app, last resort (Kovo install guide reference)

Read this only when a lab cannot run the app. It belongs to step 4 of
`kovo guide`.

Kovo tests apps in this order. Move down only when the step above failed:

1. A local lab with fakes (Kovo's sign-in and email fakes, Emulate).
2. A local lab with some real services in test mode (`.kovo/lab.json`).
3. A live deployment: staging, or production only if there is no staging and the user explicitly allows it.

Propose step 3 only after you tried steps 1 and 2 and they failed; tell the user why.

The first `kovo scan --origin <url> --json` against a live app (any URL that is not a lab Kovo booted) starts
nothing. It returns `needs_human` (exit 3) with `data.question`. Write that question to the user word for word, in
full, and wait for their own answer. Never answer it yourself, never guess staging or production, and never infer
permission from earlier messages. The question ends with a second choice, which you also relay word for word:

> Should Kovo ask you about every risky request (review all), or approve the low-risk ones itself and ask you only
> about the rest (auto)?

Wait for the user's own answer. Never pick review or auto yourself, and never take it from earlier messages. Auto
still asks the user before any request that may delete data, send email or text messages, make a payment, or change
an account, role or permission. Then record their answers with the matching `remediation` command (`--approvals
review` for "review all", `--approvals auto` for "auto"):

- staging: `kovo target confirm <url> --environment staging --owner-confirmed --approvals review|auto --json`
- production: `kovo target confirm <url> --environment production --owner-confirmed --approvals review|auto
  --staging-unavailable "<the user's reason>" --json`. Replace the placeholder with the user's own reason why staging
  is not available.

A confirmation recorded before Kovo asked about approvals is not enough: the next scan asks the question again.

A live app must be a public HTTPS name without a port (such as `https://staging.example.com`). Kovo answers any other
live URL, such as `http://127.0.0.1:5173`, with `usage` (exit 8) before asking: run that app in Kovo's lab instead.

Run `kovo scan --origin <url> --json` again afterwards. Kovo keeps one confirmed app: confirming another URL replaces
it, so a new URL asks again. With auto, `kovo runs inspect <run-id> --json` lists every request Kovo approved itself
in `data.autoApproved` (with `decidedBy` and `riskLevel`); show that list to the user after the run. Live scans
default to 10 requests per second (`--max-rps`) and the quick spend preset ($10, unless the user picks another).
Production scans run read-only and refuse `--tier 3`; on staging Kovo may create and change test data. Sign in only
with test accounts made for the test, never the user's own real account.

On a live app only, a scan can stop with `data.hold.kind` `awaiting_approval`: Kovo wants to send a risky request to
the app, and each step is in `data.pendingApprovals`. Handle it like any scan stop (step 5): relay
`message` word for word, wait for the user's own answer, never approve a step or raise a budget on your own, then run
the matching command: `kovo runs approve <run-id> <approval-id> --json` (that one request, once; name several ids for several steps),
`kovo runs approve <run-id> <approval-id> --scope route --json` (only when the user also allows similar requests to
the same route for a while), or `kovo runs deny <run-id> <approval-id> --json`.
Show the user each step before you approve it, and name only steps they saw.

# What `docs/llms-install/live-app.md` must say

- The lab ladder; propose live only after the lab failed. «Propose step 3 only after you tried steps 1 and 2 and they failed»
- Relay the live question word for word. «Write that question to the user word for word»
- The approvals question. «Should Kovo ask you about every risky request (review all)»
- Never pick review or auto. «Never pick review or auto yourself»
- Auto still asks before destructive requests. «Auto still asks the user before any request that may delete data»
- Confirm commands for staging and production. «kovo target confirm <url> --environment staging --owner-confirmed --approvals review|auto --json» «--staging-unavailable "<the user's reason>"»
- A confirmation without approvals is not enough. «A confirmation recorded before Kovo asked about approvals is not enough»
- Live apps are public HTTPS names. «A live app must be a public HTTPS name without a port»
- One confirmed app; show auto-approved requests. «`data.autoApproved`»
- Live defaults and production limits. «10 requests per second (`--max-rps`)» «refuse `--tier 3`»
- Approval commands. «--scope route --json» «`kovo runs deny <run-id> <approval-id> --json`» «name several ids for several steps» «Show the user each step before you approve it, and name only steps they saw»

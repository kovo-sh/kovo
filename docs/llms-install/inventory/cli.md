# What the messages of the CLI must say

## Step 1: installer

- [stack-upgrade.mjs] On a git install, upgrading means re-running the installer it came from. «re-run the installer this Kovo came from»
- [guide.mjs] An answer that names the guide says that who has read it goes on. «go on without opening it again»

## Remote machine (SSH) key

- [openrouter-auth.mjs] A typed key: create it, run one line in their own terminal, and the agent notices. «then run this in your own terminal (not through the agent):» «It asks for the key without showing it and saves it to Kovo. » «Your agent notices when it is done.»
- [openrouter-auth.mjs] Fallback: the key in the shell profile, restart the agent. «=<key> to your shell profile»
- [openrouter-signin.mjs] The link that shows a code: open it anywhere, paste the code; a key never goes into the chat. «Open this link on any device, sign in or sign up, and approve Kovo: » «copy it and paste it here. The code may go into the chat; a key never may. »
- [signin-code.mjs] A key in place of a code is not used, and the user should delete it. «Kovo does not use keys from the chat, and sent it nowhere. » «others may have read it.»
- [cli.mjs] A user who forwards the sign-in port can force the other link. «when you forward the sign-in port yourself»

## Step 2: setup loop

- [agent-wait.mjs] The message of work in progress says what to run until it is over. «in the background if your tool can do that and tells you when it ends» «it ends as soon as there is something for you to do.» «do not end your turn: wait on it again, until it ends.»
- [agent-wait.mjs] While an agent waits, the user reads that it notices by itself, and what to write if nothing happens. «Your agent notices when it is done.» «If nothing happens in the chat within a minute, write there: continue the Kovo setup.»
- [runtime/windows-features.mjs] The waiting message while the dialog is open. «Waiting for you to approve the Windows permission prompt»
- [cli.mjs] The sign-in link stays valid for 15 minutes. «it continues in the background (15 minutes)»
- [overview-block.mjs] The answer says when to show it. «Agent: copy data.overview into your reply now.»
- [setup-envelope.mjs] The answer with the link, or the line for the key, tells the agent to write it out, and in which order with the wait. «Agent: the user cannot see the text above until you write it, all of it, with its link or command in full.» «start it first, » «and write the text last, as the end of your turn. Else write the text first, and only then run»
- [openrouter-signin.mjs] The waiting message repeats the link. «Waiting for the OpenRouter sign-in. Sign in and approve Kovo: »
- [openrouter-auth.mjs] OpenRouter rejected the key: sign in again or use another key. «OpenRouter rejected that key; sign in again or paste a different key.»
- [openrouter-auth.mjs] Per-cause fixes for low credit. «Add credit on OpenRouter at » «or run kovo setup --json --model-key and choose a higher limit when you approve Kovo.»
- [setup-kept-key.mjs] A refused key is named. «refused the key »
- [model-recheck.mjs] A refused key that Kovo could not test again: setup goes on and says why. «was refused before, and Kovo could not check whether it works again: »
- [model-providers.mjs] The answer that asks for the OpenRouter key names the other providers, once. «Kovo also works with » «: say so if you prefer one.»
- [model-providers.mjs] A provider nobody tested with a real account: the answer that saves its key says so. «Nobody has tested Kovo with a real »

## Supabase (reference)

- [lab-supabase-migrations.mjs] The boot failure that names the migration and the way on. «could not apply the app's migrations»

## Lab boot

- [lab-boot-reach.mjs] The unreachable-app message compares the two addresses. «inside Kovo, but »
- [lab-boot-diagnostics.mjs] Out of memory: fixes in order. «Fixes, in order: 1) make the lab build lighter»
- [lab-commit-offer.mjs] Offer to commit `.kovo/` once, only when git has new files there; never commit for the user. «Do you want to commit them, so that anyone can start the same lab? » «(and never commit for them)»

## Test accounts (reference)

- [persona.mjs] The missing-secret message tells the agent to relay the line. «The user (not the agent) runs the line below in their own terminal»
- [persona-sign-in-check.mjs] `inconclusive`: retry with a signed-in page. «Retry with a page only signed-in users can open»
- [persona-sign-in-check.mjs] `refused`: which origins plain HTTP sign-in works on. «Sign in through the lab origin (http://<service>:<port> on a local-lab project) or an HTTPS origin, »
- [persona-sign-in-check.mjs] `rejected`: fix, remove and add again. «The app refused these credentials: if the secret is wrong or expired, remove the persona and add it »
- [persona-sign-in-check.mjs] Other outcomes: check the sign-in page first. «--verify-path is a page only signed-in users can open»
- [persona-sign-in-check.mjs] Signed in, but the page refused the session: what was tried, and token accounts. «The sign-in itself worked, so the sign-in page and the secret are not the problem»
- [persona-sign-in-check.mjs] `inconclusive` for a login account: an API that ignores the session needs a token account. «a token account works»
- [persona-sign-in-check.mjs] A session the app refused, of an account in no Clerk organization while Clerk has them on: the likely cause, and how it joins one. «a new Clerk app treats such a user as signed out» «while `uses` of `vendors.clerk` in .kovo/lab.json does not list `organizations`»
- [persona-subscribe.mjs] A lab on the user's real Stripe test account is refused, with the reason. «only in its fake Stripe»

## Step 5: first scan

- [run-first.mjs] The question: the spend cap with the provider that is paid, how long the scan takes, and yes or no. «Kovo is ready for the first scan of this app. It spends at most $» «Shall I start it?» «offer only yes and no» «On a no, run nothing»
- [run-first.mjs] Say how long a scan takes. «It runs for up to » «25 minutes, and then Kovo checks what it found, which can take as long again.»
- [run-stop.mjs] The start of a scan, and a wait that is cut off, say the same. «When the user says stop, run » «ending the wait does not end the scan, which goes on spending.»
- [run-hold.mjs] The hold's commands (raise the cap, resume, stop keeping findings). «If the user agrees to the higher cap» «Stop the run (keeps its findings)»
- [setup-ready.mjs] The end of setup says that `kovo scan` has the question, and how to pass an amount the user has named. «Do not ask about a scan or a budget yourself» «pass it as `--budget-usd <amount>`»
- [setup-ready.mjs] The remote ready message points at the forward command. «Only if the user asks for the dashboard, give them the port-forward command in »

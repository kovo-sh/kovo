# What `docs/llms-install/own-stand-ins.md` must say

- When a stand-in is worth it, and when to leave the service off. «**Write one** when the app stores or shows data of that service per user or per team» «**Leave the service off**» «Never change app code for it.»
- How the app reaches it: its address settings and a lab name; Kovo's browsers do not open it, so the seed connects accounts. «Give the stand-in a plain service name» «let the lab's seed connect the accounts» «do not add the stand-in with `kovo lab address`»
- Only the calls the app makes, answered as the vendor documents them. «**Only the calls the app makes.**» «**Answers from the vendor's public documentation**»
- Refuse a wrong key; keep data per account. «**Refuse a wrong key.**» «Kovo then reports flaws the app does not have» «**Data per account.**»
- Stop signal, data over a restart, health check, made-up keys. «**React to the stop signal.**» «**Keep the data over a restart**» «**A health check,**» «**Made-up keys only.**»
- Tell the user what the stand-in does not cover. «**Tell the user what it does not cover.**»
- The example: consent, code, token, refresh; its locked-down service (`tests/guide-of-the-installed-version.test.mjs` runs the server). «Each works once.» «read_only: true» «cap_drop: [ALL]»

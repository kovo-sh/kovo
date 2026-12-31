# What `docs/llms-install/databases.md` must say

- One example per database: a health check over the network and a named volume. «The health check must pass only once the database takes writes from other containers.»
- Which databases keep data only in memory, need a memory setting, or cannot make the app's database. «DynamoDB Local and the Firestore emulator keep all data in memory by default» «SQL Server cannot make the app's database by itself»
- SQL Server's licence terms are the user's decision: ask before writing the line. «only the user can decide that, so ask before you write that line»
- The Firestore emulator is empty after a restart: boot with `--force`, which runs the seed again. «`kovo lab boot --force --json`»
- Kovo runs Firestore itself; an emulator of the app's own is only for what that lacks. «**Kovo runs Firestore itself: turn it on as "Firestore" in `kovo guide firebase` says» «asks without a token»

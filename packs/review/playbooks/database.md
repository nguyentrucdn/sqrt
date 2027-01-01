title: database rules
classes: A9 A1
mode: own
files: (?i)(\.sql|\.rules|rules\.json)$|(^|/)supabase/|firebase\.json$|\.prisma$
words: (?i)supabase|row level security|create policy|allow (read|write)|firestore|"\.(read|write)"|postgrest|hasura|pocketbase
---
Some apps let the browser talk to the database directly. Then the rules in the database are the only protection.

1. Find out whether that is the case here: a Supabase, Firebase, PostgREST, Hasura or PocketBase client in browser code.
2. List each table or collection with private data. For each, find its rules.
3. Look for (A9): a table without row level security; a rule that is always true; a rule that only checks for a login but not for the owner; a write rule that lets someone change the owner or their own role; a function that runs with the owner's rights and does not check the caller; a storage bucket open to everyone; a secret service key used in browser code.

Data meant to be public, such as published posts, may be readable by everyone. Writing should not be. Later migrations can repair earlier ones, so check whether a later file changes the same table.

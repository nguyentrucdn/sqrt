title: who may do what
classes: A1 A2 A3 A4 A5 A7 A8
mode: own
words: (?i)route|router|controller|@(get|post|put|patch|delete|request)mapping|app\.(get|post|put|patch|delete)|urlpatterns|handlefunc|resources? :|\[http(get|post|put|delete)|graphql|router\(|resolver|endpoint|doGet|doPost|\$_(GET|POST|REQUEST)|server\.(get|post)|"use server"
---
Find requests that let someone do or see what they should not.

1. Find how this app names its routes and how it checks who is asking: middleware, filters, decorators, base classes, a gateway file. Learn this first. A check may sit far from the route.
2. For each route that reads or changes data, answer three questions from the code:
   - Is a login needed (A3)? Public pages, login, sign-up, password reset, health checks and signed webhooks usually need none.
   - If it is an admin action, is the role checked on the server (A2)?
   - If it takes an ID, is the record tied to the person asking (A1)? Look for the owner in the query, a comparison after loading, or a policy class.
3. Also look for: a second way in that skips the login check (A4); request bodies saved whole, so someone can set their own role or price (A5); tokens that are not verified, never expire or stay valid after logout (A7); changes made by cookie alone with no protection against other sites (A8).

Report a route only after you have looked for the check where this app normally puts it. Quote the line that does the unsafe thing, such as the query without an owner.

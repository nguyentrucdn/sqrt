# Access Map and Two-User Test Implementation Plan

**Goal:** `sqrt access ./my-app --url http://localhost:3000` proves whether one user can open another user's data in an app running on this computer.

**Architecture:** `internal/access` builds a map of routes from framework packs, an OpenAPI file and, if set up, the AI. The user corrects the map in `sqrt-access.json`. `internal/probe` plans requests and judges the answers; only `internal/guard` sends them, and only to this computer.

**Classes:** A1, A2, A3.

**Spec:** [release-1.md](../design/release-1.md) section 9a, [architecture.md](../design/architecture.md) sections 3, 4 and 9.

## Constraints

- Only loopback addresses, checked when connecting. No redirect is followed. The address comes from the command line, never from a file in the app.
- Reading only, unless `--allow-writes` is given. Even then, only routes for which the user wrote a body. Nothing is ever deleted.
- Passwords and tokens come from fixed environment variables. They are never saved, printed or sent to the AI. Response contents are not printed either.
- Content is compared, not only status codes.
- CONFIRMED needs both a proven leak and a map the user confirmed. Otherwise LIKELY.
- Everything not tested is listed with its reason.

## Decisions that differ from the design

- The map is `sqrt-access.json`, not `.yml`. The standard library has no YAML reader, and a home-made one would be a source of mistakes.
- Framework packs are `framework.json` for the same reason.
- `--allow-writes` tests changes only. It does not create items: the user makes one as user A.

## Tasks

- [x] **1. Map.** Read, check, save and merge. Guess who should have access, and mark it as a guess.
- [x] **2. Framework packs.** Express and similar, Next.js, Flask and FastAPI, Django, Spring, Rails, Laravel, ASP.NET, Go. Routes, prefixes, mounted routers, and login, admin and owner checks.
- [x] **3. OpenAPI and AI.** Routes from an OpenAPI file. AI adds routes the packs missed, each with a checked quote.
- [x] **4. Local client.** `guard.Local(url)`.
- [x] **5. Test.** Log in or use ready-made sessions; find an item that only A can list; ask for it as B and without login; compare with a request for an item that does not exist.
- [x] **6. Command.** `sqrt access`, with a log of each request.
- [x] **7. Prove it.** Small apps in Go, JavaScript, Python, Java and Ruby, each with vulnerable and fixed routes. A framework pack for a new language, without changing Go code.

## Review focus

1. Any way to make it contact another computer, or send a password somewhere unexpected.
2. Pages that answer 200 with an error, a login form or an empty shell.
3. Items that are meant to be shared or public.
4. Requests that change data although they look like reading.
5. Route files written in ways the packs do not expect: the map must not silently look complete.

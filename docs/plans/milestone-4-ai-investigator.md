# AI Investigator Implementation Plan

**Goal:** `sqrt scan` can ask an AI to look for problems fixed rules miss, in any language, and shows only findings whose quote really exists.

**Architecture:** A new stage after the fixed checks. `internal/ai` runs one short conversation for each playbook. The AI gets three read-only tools and one tool to propose a finding. A fixed evidence checker accepts or rejects each proposal. All traffic goes through `internal/guard`. Playbooks are text files in packs.

**Classes:** A9 and A10, plus review for A, B, G, H, I and L. A9 also gets a fixed check, so it works without AI.

**Spec:** [release-1.md](../design/release-1.md) section 9, [architecture.md](../design/architecture.md).

## Constraints

- No AI set up means no AI, and everything else still works. AI review is never a required check.
- AI can only add. The core forces its findings to `AI SUSPECTED`, never malicious or known-exploited, so it cannot rate above MEDIUM.
- "AI found nothing" is never shown as a pass. The report says how many files it opened.
- Secrets are removed before sending. If the secrets check could not finish, your own code is not sent at all. Files that normally hold secrets are never sent.
- Keys come from environment variables and are never saved, shown or put in an error.
- Consent: once at setup, then once for each of your own projects. Without a terminal, `--ai on` is needed.
- Standard library only, as everywhere in this project, so the API is called over plain HTTPS.

## Verified facts (2027-01-01)

| Question | Answer |
|---|---|
| Anthropic API | `POST /v1/messages`, header `anthropic-version: 2026-10-21`. Tool calls come as `tool_use` blocks; all results go back in one user message |
| When to run a tool | Only when `stop_reason` is `tool_use`. `max_tokens`, `refusal` and `schema_enforcement_failed` can leave a call half written |
| History | Append only. Changing earlier messages is an error on current models |
| Security topics | Safety systems may decline (`refusal`). Current models accept `fallbacks: "default"` with beta `server-side-fallback-2026-07-01`, which retries on another model |
| Default model | `claude-opus-5-6`. It needs 30-day data retention, so setup says so |
| Compatible services | `POST {base}/chat/completions`. Arguments arrive as a JSON string. Ollama silently drops text beyond its context size, so a prompt count that is too small means the AI did not see everything |

## Tasks

- [x] **1. Network.** `guard.AI(baseURL)` returns a client for one address: https anywhere, or http on this computer only. POST only, no redirects, size and time limits. Errors never contain the key.
- [x] **2. Providers.** `internal/ai/provider`: one request and response shape, with Anthropic and compatible adapters. Retries for busy services. Each reply is classed as tools, done, cut off or declined.
- [x] **3. Reading safely.** `internal/ai/view`: list, read and search inside the snapshot. Removes secrets, shows hidden characters, refuses secret files, and remembers which lines were shown.
- [x] **4. Evidence checker.** File exists, quote was shown to the AI and is at that line (or at exactly one other place, which corrects the line), class belongs to the playbook, every field filled, no links or download commands in the advice.
- [x] **5. Playbooks.** `packs/review/playbooks/*.md`: access, skipped steps, outside input, database rules, memory, AI features, hidden behaviour. Each says its classes, mode and which files make it relevant. `--pack` folders can add more; their findings name the pack.
- [x] **6. Investigator.** Runs the relevant playbooks, shares a token limit (default 300,000), keeps partial results, and reports files opened, tokens used and proposals rejected.
- [x] **7. Command.** `sqrt setup --ai`, `--ai on|off`, `--ai-tokens`, consent questions, model name in the report.
- [x] **8. Two fixed checks.** Database rules (A9): Supabase tables without row level security, rules that let everyone in, and open Firebase rules. Text that tells AI reviewers to stay silent (I4).
- [ ] **9. Prove it.** Vulnerable and fixed samples in several languages. Run with a real model, publish finds, false alarms and misses. README, all suites, commit.

## Review focus

1. A target that talks the AI into silence, into false findings, or into writing harmful advice.
2. Secrets or key material reaching the service, including through search results, file names and fixed findings.
3. A quote that exists but was never shown, appears twice, or spans hidden characters.
4. A service that is slow, returns rubbish, declines, or drops half the conversation.
5. Huge, strange or hostile repositories: links, pipes, binary files, one-line files, patterns that are slow to search.

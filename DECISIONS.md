# Design decisions

Each entry: what we chose, the alternative, and why.

| # | Decision | Alternative rejected | Why |
|---|---|---|---|
| 1 | Hand-written agent loop (`app/agent/core.py`) | LangChain / LangGraph | Every step is visible and explainable; simple composable patterns beat hidden abstraction. |
| 2 | Tools served by an MCP server over stdio | Direct Python calls | Decouples capabilities from reasoning; a reviewer can audit tools alone. |
| 3 | One real provider, Groq, behind a small `complete()` interface; `FakeLLM` for tests (Anthropic, Ollama and the keyless demo planner were removed) | Several providers kept around | Only Groq is used, so the others were dead code to maintain. The interface stays, so a new provider is one class, and tests and evals stay deterministic and free via FakeLLM. |
| 4 | Pydantic models are the single source for LLM tool schemas AND validation (`extra="forbid"`) | Trusting raw model JSON | Hallucinated/malformed calls are rejected and the error is fed back so the model can self-correct. |
| 5 | Access decisions (who may use which tool, whose data a query may touch) in deterministic code | Letting the LLM decide | Correct, explainable, testable. The model surfaces the result, never makes the decision. |
| 6 | Writes that change store state on behalf of the admin (`resolve_request`) need a one-click Confirm; default-deny, atomic resolve | Console prompt / fail-open | Governance must fail closed. Only an exact `approve` runs the action; a conditional `UPDATE` stops double confirmation. |
| 7 | Injection defense = delimiters + sentence-level quarantine + gate on writes | Detector only | Defense in depth: even a fully fooled model cannot write without a human (proven in `test_customer_written_injection_is_quarantined_for_admin` and eval tasks i01-i02). |
| 8 | PostgreSQL + pgvector + HNSW, SQLAlchemy repository | Separate vector DB; in-memory cosine | One store, real ANN index, honest scale story. SQLite is a dev/test fallback only (brute-force cosine in Python). |
| 9 | Chunks of 150 words with 25 overlap | ~400-token chunks | MiniLM truncates at 256 tokens; bigger chunks would be silently cut (known pitfall from the Auditor project). |
| 10 | Same embedder for docs and queries via `EmbeddingProvider`; hash embedder for tests | Mixed/real model in tests | Mismatched embedders silently break retrieval; the fake keeps tests offline. |
| 11 | Bounded everything: `MAX_STEPS`, `LIMIT`, pagination + `more_available`, 4,000-char tool results | Dump data into the prompt | Correct at scale; no runaway loops; no context blowups. |
| 12 | Stateless API; conversation + pending approvals stored in DB | In-process dicts | Horizontally scalable; approvals survive restarts. |
| 13 | Audit rows written in their own transaction, emails masked, secrets redacted | `print()` / verbatim logs | Auditability without leaking PII; tokens, latency and cost per call. |
| 14 | Resolving a request records `status=resolved` + note + who/when on the same row | Deleting the request | The history stays auditable and customers can see the outcome. |
| 15 | Customers creating a request needs NO confirmation; admin resolving does | Confirm everything | Creating a request is low-risk, reversible and own-scope; asking the customer to confirm would be noise. |
| 16 | DB tests: delete+reseed per test, not rollback | Transaction rollback | Tools commit in their own sessions exactly like production. |
| 17 | `alembic` 0001 delegates to `init_schema` | Hand-written DDL | One schema definition shared with tests; later migrations should be real diffs. |
| 18 | Evals use scripted "compromised" models for injection tasks | Only well-behaved scripts | Measures OUR defenses assuming the model is fooled. Tool-selection accuracy excludes injection tasks (they attempt writes by design). |
| 19 | Login with scrypt-hashed passwords and signed expiring tokens (stdlib only); role re-read from the DB on every request | A framework or JWT library | Fewer dependencies, every line explainable; role changes apply immediately. Login attempts are throttled. |
| 20 | Role checks (`authz.py`) run in code before any tool, and the model is only shown the tools its role may use | Telling the model "only admins may resolve" | A prompt is a request, not a control. A fooled model still cannot exceed the user's role. |
| 21 | Identity (`actor_id`, `actor_role`) is injected by the server from the login; tool schemas have no user/customer id field (`extra="forbid"`) | Letting the model pass or ask for an id | The bot never asks "What is your ID?", and a fooled model cannot act as someone else. |
| 22 | Answers are plain text, short, and `strip_markdown` runs on every reply | Trusting the model's formatting | The chat shows plain text; stray asterisks and tables looked broken. |

| 23 | Domain: FreshCart grocery store with exactly two roles, customer and admin | Access-governance demo with four roles | Everyone understands a shop; two roles make the least-privilege story obvious. |
| 24 | Obvious attacks (privilege escalation, other people's personal data, prompt/SQL injection, bulk deletes, price fraud) are rejected by `security.py` BEFORE the model sees them; flagged in the audit log; 3 flags in 10 minutes lock the chat | Asking the model to refuse politely | No tokens spent, nothing to argue with, no clarifying questions, and admins get a Security alerts view. |
| 25 | Admin privacy by construction: admin-facing repository functions select a whitelist (request id, category, order id, issue text, status, date, customer FIRST NAME) | Filtering personal fields in the prompt or after the query | Email, phone, address and payment data are never loaded into the admin chat, so they cannot leak. Covered by `test_admin_request_views_never_contain_personal_data` and the `privacy_leaks` eval metric. |
| 26 | Prices and stock come from the database; stock is decremented with a guarded `UPDATE` | Trusting client prices | Customers cannot change prices; two shoppers cannot buy the last unit. |
| 27 | Off-topic questions get a fixed reply before the model (not a flag), plus a prompt scope rule and a code-output guard | Letting the model answer anything, or treating off-topic as an attack | Coding help is harmless but not the store's business; flags and alerts are for real attacks. Three layers because a keyword list is easy to phrase around |
| 28 | Old tool results are dropped from the history each turn | Replaying the whole conversation | The model answered "request 1 still open" from a lookup made minutes earlier. Data changes, so it must look again |
| 29 | Resolving a refund updates the order (cancel and restock, or refunded) and writes a customer notification in the same transaction | Updating only the request | The customer's Orders screen must agree with the request; one transaction means they cannot disagree |
| 30 | Customers place orders from chat behind their own Confirm card; the confirmer must be the requester and the role must be allowed to run the tool | Letting the model order directly | Money action: a human click is the control, the model only proposes |
| 31 | Policy search is hybrid (vector score plus keyword overlap, title weighted) | Vector only | The cheap hash embedder ranked "refund policy" below unrelated documents; keywords rescue exact-topic questions |
| 32 | Vendor restocking is two confirmed steps (send, then mark received); receiving is a guarded `UPDATE` that raises stock once | One combined step or automatic stock increase | "Sent" and "arrived" are different events; the guard stops a delivery being booked twice |
| 33 | Tool schemas are inlined (no `$ref`) and a malformed tool call gets one corrective retry | Trusting the provider to resolve references | A model used `product_name`/`quantity` for a nested item and the provider rejected the call |
| 34 | The seed moves PostgreSQL id sequences to `MAX(id)` | Letting sequences start at 1 | Explicit seeded ids made the next insert collide on Postgres (found by CI, invisible on SQLite) |

## Known limits / next steps
- Injection detection is pattern-based; a determined attacker can rephrase. The approval gate is the real backstop.
- The hash embedder is lexical, not semantic; use `EMBEDDING_PROVIDER=minilm` for real semantics.
- The malicious-request filter is regex-based; a rephrased attack still reaches the model, where role checks and privacy-minimal tools are the backstop.
- Auth is demo-grade (shared demo password, in-memory login throttle, tokens die on restart without SECRET_KEY). Production would use SSO/OIDC.
- Next: real IdP integration, rate limits, payments, a re-ranker.

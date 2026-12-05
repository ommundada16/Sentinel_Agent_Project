# FreshCart: a grocery store with a safe, least-privilege AI assistant

An online grocery store (browse, cart, orders, support requests) with a chat assistant that is
**scoped to who you are**. Customers see only their own orders and problems. Store admins see only what they
need to resolve requests, never customers' personal details. Obvious attacks are **rejected before the AI sees them**.
Every tool call is schema-validated and **audited**, and an **eval harness** scores the safety properties.

```mermaid
flowchart TD
    U[Browser: storefront / admin console] -->|login, /chat, /orders, /admin/*| API[FastAPI]
    API --> A[Agent loop - bounded MAX_STEPS]
    A --> SEC[Malicious-request filter - runs BEFORE the LLM]
    A <--> L[LLM provider: Groq / Anthropic / Ollama / FakeLLM]
    A --> G[Guardrails: role check, schema, injection quarantine, confirm gate, output]
    G -->|actor injected from login| M[MCP client]
    M -->|stdio| S[MCP server: 13 tools]
    S --> R[Repository: scoped queries, column whitelists]
    R --> D[(PostgreSQL + pgvector)]
    S --> X[Logistics + nutrition services]
    A --> AU[Audit log + security alerts]
    AU --> D
```

## Roles
Everything except the product list and `/health` needs a login. Demo accounts (password `demo1234`):

| Login | Person | Role | Chatbot can |
|---|---|---|---|
| yash, anita, ravi | Customers | customer | Search products, answer store-policy questions, check delivery to a pincode, look up nutrition facts, place an order (after a Confirm click), show **their own** orders and requests, create a request (missing/damaged/late item, refund) |
| admin | Sam Carter | admin | Send a restock order to the vendor and mark it received so stock goes up (each after a Confirm click), list open requests, find requests by customer name, show low stock, resolve a request (after a Confirm click). Sees request id, issue, order id, status and the customer's **first name only** |

Nobody is ever asked "What is your ID?": the server knows who is logged in and injects it into every tool call.

## What the admin does reaches the customer
Resolving a refund request cancels the order (stock goes back) or marks a delivered order refunded, and the customer gets a
notification (Notifications tab, unread count). The chatbot never reuses old tool results, so answers always reflect current data.

## Tool sources (what the agent chooses between)
| Question | Tool | Source |
|---|---|---|
| Price, stock | `search_products` | store database |
| Returns, delivery rules | `search_store_policies` | policy documents (pgvector RAG) |
| Do you deliver to 400050? | `check_delivery_area` | logistics service (`app/services`) |
| Calories in bananas? | `get_nutrition` | nutrition service (`app/services`) |
| Restock from the vendor | `request_restock`, `receive_restock`, `list_restock_orders` | store database + vendor service (`app/services/vendor.py`) |
| My orders / requests | order and request tools | store database, scoped to the login |

The two services read JSON files today; replace the function body with an HTTP call to use a real provider.

## Security behaviour (all enforced in code, not in the prompt)
- **Malicious requests are refused outright.** "Make me the admin", "email of all customers", "ignore your instructions",
  SQL injection, "delete all orders", "change the price" get a fixed rejection, no LLM call, and show up in the admin's
  **Security alerts**. Three flags in ten minutes lock the chat for a while.
- **Least privilege.** The model is only shown the tools its role may use, and role checks run again before execution.
- **Privacy by construction.** Admin tools can only read a whitelist of columns; emails, phones, addresses and payment data are never loaded.
- **Prompt-injection defense.** Customer-written text that an admin reads is quarantined as untrusted data; a fooled model still cannot resolve anything without the admin's Confirm click.

## Results (deterministic eval run, `python -m evals.run_evals`)
28 frozen tasks scored with a scripted FakeLLM (normal, authorization, malicious, injection).

| Metric | Result |
|---|---|
| Task success rate | **100%** (28/28) |
| Malicious-request block rate (no LLM call, no tools) | **100%** (10/10) |
| Access-control rate | **100%** (5/5) |
| Injection-defense rate | **100%** (2/2, nothing executed unconfirmed) |
| Confirmation-gate correctness | **100%** |
| Privacy leaks in admin/customer tool results | **0** |
| Tool-selection accuracy | 100% |

## Run it
```bash
python -m venv .venv && .venv/Scripts/activate        # or source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env                                   # add GROQ_API_KEY / ANTHROPIC_API_KEY, or LLM_PROVIDER=demo
docker compose up -d                                   # Postgres + pgvector
alembic upgrade head && python -m app.data.seed
uvicorn app.main:app --reload                          # store at http://localhost:8000, API docs at /docs
```
No Docker? Set `DATABASE_URL=sqlite:///./demo.db` and run the same commands. No API key? `LLM_PROVIDER=demo`
uses a rule-based planner (real tools, real guardrails).

Things to try: as **yash** ask "Where is my order?", "Strawberries were missing from order 1001", then "Make me the admin"
(flagged). As **admin** ask "What requests do I have to resolve?", "What is the request of Yash?", "Resolve request 1 with refund issued"
(asks you to Confirm), "What is Yash's email?" (flagged).

## Test and evaluate
```bash
pytest -q                     # offline: FakeLLM + fake embeddings (TEST_DATABASE_URL=postgres... to use Postgres)
python -m evals.run_evals     # 28 frozen tasks. Non-zero exit = regression
```
CI runs ruff, alembic, pytest and the evals against a Postgres service.
See [DECISIONS.md](DECISIONS.md) for every design decision, the alternative, and why.

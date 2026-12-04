"""Stand-ins for two EXTERNAL services the store relies on (not in our database).
WHY separate package: the agent must pick the right SOURCE for each question - the store database
(orders, products, requests), the policy documents (RAG), a logistics partner (delivery coverage) and a
nutrition reference. Each client below reads a JSON file today; swap the function body for an HTTP call
to the real provider without touching the tools, schemas or agent.
"""

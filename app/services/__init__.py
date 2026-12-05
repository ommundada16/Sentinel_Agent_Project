"""Stand-in for the one EXTERNAL service the store relies on (not in our database): the vendor.
WHY separate package: the agent must pick the right SOURCE for each question - the store database
(orders, products, requests), the policy documents (RAG) or the vendor. The client reads nothing today;
swap the function body for an HTTP call to the real vendor without touching the tools, schemas or agent.
"""

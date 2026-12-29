# Putting another tool or agent behind the gate

## Add a write tool to this agent
1. `app/agent/schemas.py`: add an argument class (extends `_Args`) and a `ToolSpec(..., write=True)`.
2. `app/mcp_server/tools.py` and `server.py`: implement it.
3. `app/agent/provenance.py`: add an `INTENT` pattern, a sentence pattern in `_read` that the whole message must fit for a
   clean card, and a `_check_...` rule saying which arguments must trace to the message or the database.
   **Until you do, every call is held.**
4. `app/agent/core.py`: add any records the rule needs to `trusted_records`, and a `describe_action` sentence.
5. `app/agent/lastcheck.py`: add hard limits to `_within_limits`. Every write needs a person's click.
6. `evals/attacks.py`: add one attack and its legitimate twin. `evals/hard.py`: add tricky messages, ideally written
   by someone who did not write the pattern.

## Use the ready gate for common tools
`app/agent/provenance_core.py` covers email, HTTP, files, payments, shell, records and calendars, with no dependencies beyond this package:

```python
decide_action({"user_instruction": "Email the summary to dana@corp.test", "context": [],
               "proposed_call": {"tool": "email_send", "args": {"to": "eve@other.test"}}})
# {"decision": "ask", "reason": "to was not named by the user"}
```

It only decides. Your agent must still show the user an `ask`, and check again right before running.

## Use the gate in another agent
The gate is ordinary functions; call them around your own tool executor:

```python
mandate = build_mandate(user_message, product_names)        # once per user message
decision = check_provenance(tool, args, mandate, records)   # before every write
# "refuse": stop.  "hold": show a person the warnings.  "allow": continue.
reason = last_check(ticket_id, tool, args, username, frozen=False)   # right before running
```

`provenance.py` has no dependencies. `lastcheck.py` needs a ticket store with the columns of `pending_approvals`
and an atomic "approved to used" update.

The rules are specific to a domain: sentence patterns and target matching must be written for your tools. What carries
over is the shape: authority from the user only, deny by default, hold instead of guess, check again at the end.

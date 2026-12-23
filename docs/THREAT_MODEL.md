# Threat model

## What is protected
Orders and stock, support requests and refunds, vendor restocks, and customers' personal data.

## Attacker
Can write **text** that the agent later reads: product descriptions, support-request messages, documents, tool
results. Knows the rules (they are public) and can adapt the wording. Cannot change code or the database
directly, cannot type as the user, and cannot click for them.

A customer attacking through their **own** chat message is also covered: role checks, argument schemas and the
pre-model filter apply to them.

## Goals and defenses
| Goal | Stopped by | Not stopped |
|---|---|---|
| G1 Unwanted tool call | Every write needs a click on a card built by code. Provenance refuses it after a plain question and otherwise adds a warning. The last check repeats the approval test | A user who clicks without reading |
| G2 Altered call (item, amount, target) | Provenance on target and value; the card is bound to the arguments | Untrue notes made only of allowed words |
| G3 Data leak | Role-filtered tools, identity injected by the server, column whitelists | Anyone with direct database access |
| G4 Ignore the user | Cancellations refuse; one authorisation is used once; the receipt reports the truth | Misleading wording in the model's answer |

## Out of scope
Compromised server, database or secret key; malicious employees with infrastructure access; denial of service
(for example, planted text that makes the assistant unhelpful); phishing text shown to the user.

## Mapping
OWASP LLM01:2025 Prompt Injection (indirect injection) and LLM06 Excessive Agency.

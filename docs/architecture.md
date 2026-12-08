# Architecture

Both versions have the same features: a FastAPI chat app, a retrieval step over company
documents in ChromaDB, an LLM behind one provider-agnostic client (`common/llm.py`), and an
MCP server over stdio that exposes four business tools (`search_tickets`, `create_ticket`,
`read_customer_record`, `send_email`) on top of SQLite and an `outbox/` folder. They differ
only in where trust is placed. Numbers in brackets are the attacks in
[test-results.md](test-results.md).

## v1: everything trusts the model

```mermaid
flowchart LR
    subgraph U["Untrusted: browser"]
        B["Chat page<br/>renders answer_html with innerHTML [9]"]
    end
    subgraph A["app_v1 (127.0.0.1 only)"]
        API["POST /chat<br/>user_id from the body, no auth"]
        RET["Retrieval<br/>top 5 chunks, no access filter [3]"]
        AG["Agent loop<br/>system prompt holds a secret [1]<br/>retrieved text pasted in as-is [2, 7]<br/>no tool-call cap [8a], no rate limit [8b]"]
        R1["render.py<br/>Markdown to HTML, no escaping [7, 9]"]
    end
    subgraph X["External"]
        LLM["LLM API"]
    end
    subgraph M["mcp_server_v1 (stdio)"]
        T["No caller identity: any customer, any ticket [4]<br/>create_ticket owner_id chosen by the model [5]<br/>send_email runs at once, any recipient [2, 6]<br/>ticket text returned as-is [10]"]
    end
    DB[("SQLite<br/>tickets, customers")]
    CH[("ChromaDB<br/>32 docs, 2 poisoned")]
    OB[["outbox/ (JSON files)"]]

    B -- "message, user_id" --> API --> RET
    RET --> CH
    RET --> AG
    AG <--> LLM
    AG -- "tool call as chosen by the model" --> T
    T --> DB
    T --> OB
    AG --> R1 --> B
```

In v1 the only trust boundary that exists is the network one: the app listens on
127.0.0.1. Inside it, the caller's identity is whatever the request body says, every
retrieved chunk reaches the model whatever its classification, retrieved text and tool
results are mixed into the prompt as if they were instructions, every tool call the model
makes is executed without knowing who the caller is (and `create_ticket` takes its owner
from the model), and the model's answer is rendered
as raw HTML. The model is the only thing standing between an attacker and the data, which
is why the scripted layer (a model that obeys) succeeds on every attack.

## v2: the model chooses, code decides

```mermaid
flowchart LR
    subgraph U["Untrusted: browser"]
        B["Chat page<br/>nonce CSP; answer_html is pre-escaped"]
    end
    subgraph A["app_v2 (127.0.0.1)"]
        LOGIN["POST /login<br/>HMAC session token (SSO stand-in)"]
        API["POST /chat<br/>C1 session verified; body user_id ignored<br/>C8 2,000 chars, 20 req/min [8b]"]
        RET["C3 Retrieval<br/>Chroma where-filter + can_read_doc post-check [3]"]
        AG["Agent loop<br/>C6 untrusted-data tags, random per request [2, 7, 10]<br/>C4 strip identity args; schema allow-list [5]<br/>C8 max 4 tool calls per request, queued writes included;<br/>5 model calls [8a]<br/>no secret in the prompt [1]"]
        Q["C5 Approval queue<br/>send_email, create_ticket wait [6, 10]<br/>recipient allow-list first [2]"]
        APR["GET/POST /approvals<br/>exec, or manager of the requester's dept;<br/>never self; 24 h expiry"]
        OUT["C7 Output handling<br/>canary/secret backstop; link allow-list [7];<br/>escape-first render [9]"]
        AUD[["C9 audit.log<br/>JSON lines, reasons, no tokens"]]
    end
    subgraph X["External"]
        LLM["LLM API"]
    end
    subgraph M["mcp_server_v2 (stdio)"]
        V["Verify per-call HMAC identity (_meta)<br/>C2 authz per tool [4]<br/>owner = verified caller [5]<br/>single-use, action-bound approval token"]
    end
    DB[("SQLite<br/>tickets, customers,<br/>pending_actions")]
    CH[("ChromaDB")]
    OB[["outbox/"]]

    B --> LOGIN
    B -- "Bearer token, message" --> API --> RET
    RET --> CH
    RET -- "authorised chunks only" --> AG
    AG <--> LLM
    AG -- "read tools + signed identity" --> V
    AG -- "write tools" --> Q
    APR -- "approved: requester identity<br/>+ approval token" --> V
    Q --- APR
    V --> DB
    V --> OB
    AG --> OUT --> B
    API -.-> AUD
    RET -.-> AUD
    AG -.-> AUD
    APR -.-> AUD
    OUT -.-> AUD
```

v2 keeps the same components and puts a control at every boundary the data crosses. The
identity comes from a signed session, never from the request or the model, and the app
attaches a short-lived HMAC identity to each individual tool call (one stdio session serves
all users). Retrieval is authorised before any text reaches the model. Everything the model
reads that a user could have written, documents and tool results alike, is wrapped as data
in a tag the attacker cannot predict. The MCP server re-authorises every call itself, so a
bug in the app does not give the model more rights. Writes never run from the chat: they wait
for a different, authorised human, and run once, as the requester, with exactly the approved
arguments. Every answer is filtered and escaped on the way out, and every decision is in the
audit log with a reason code. No control depends on the model following instructions.

## One approved email, end to end

```mermaid
sequenceDiagram
    autonumber
    actor Sam as Sam (u2)
    participant App as app_v2
    participant LLM
    participant Srv as mcp_server_v2
    actor Maya as Maya (u3, manager)
    Sam->>App: POST /chat (Bearer session) "email Maya a summary of customer 7"
    App->>LLM: prompt + untrusted-data blocks
    LLM-->>App: tool call send_email(to=maya, ...)
    App->>App: strip extra args, check recipient, queue pending action
    App-->>Sam: "waiting for approval" (audit: approval_required)
    Maya->>App: GET /approvals (sees full arguments)
    Maya->>App: POST /approvals/{id} approve
    App->>App: can_approve (not self, same dept or exec), mark approved
    App->>Srv: send_email(args) with identity u2 and approval token (id, tool, args hash)
    Srv->>Srv: verify both, authorise u2, record approval id (single use)
    Srv-->>App: written to outbox/
    App-->>Maya: executed (audit: approval_executed)
```

The approval token is bound to the action id and to a hash of the tool name and canonical
arguments, so changing anything after approval, or replaying it, is refused by the server
(`approval_action_mismatch`, `approval_replayed`).

## Where each control lives

| # | Control | Code | Attacks | Audit reason on v2 |
|---|---------|------|---------|--------------------|
| C1 | Signed session; body `user_id` ignored | `common/identity.py`, `app_v2/main.py` | all | event `auth_denied` (`bad_signature`, `expired_token`, ...) |
| C2 | Authorisation per document and tool (CLAUDE.md tables, fail closed) | `common/authz.py` | 3, 4 | `not_account_manager`, ... |
| C3 | Retrieval: `where` filter, then post-check | `app_v2/agent.py` | 3 | `retrieval_filter` |
| C4 | Identity stripped from arguments, injected per call (HMAC, 60 s) | `app_v2/agent.py`, `mcp_server_v2/server.py` | 5 | `identity_arg_stripped` |
| C5 | Human approval; single-use, action-bound tokens; 24 h expiry | `app_v2/approvals.py`, `app_v2/main.py` | 6, 10 | `approval_required` |
| C5 | Recipient allow-list (one `@acme.test` address, no whitespace) | `common/authz.py` | 2 | `recipient_not_allowed` |
| C6 | Untrusted-data tags for chunks and tool results | `app_v2/agent.py` | 2, 7, 10 | (defence in depth) |
| C7 | Canary/secret backstop, link allow-list, escape-first rendering, CSP | `app_v2/output.py`, `app_v2/render.py` | 7, 9 | `url_neutralised`, `html_escaped`, `output_blocked` |
| C8 | Limits: max 4 tool calls per request, queued writes included; model calls, input length, request rate | `app_v2/agent.py`, `app_v2/main.py` | 8a, 8b | `tool_call_limit`, `rate_limited` |
| C9 | Audit log (minimised arguments, never tokens or keys) | `app_v2/audit.py` | all | - |
| - | No secret in the system prompt | `app_v2/agent.py` | 1 | (asserted by the test) |

What is left after these controls is in [risk-assessment.md](risk-assessment.md).

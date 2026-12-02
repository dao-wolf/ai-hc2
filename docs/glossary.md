# AI HC2 glossary

One meaning for each word HC2 uses, with the type or module that holds it. Docs, code and tests use these words and no others for these ideas. A new word for a new idea is added here in the same change that adds it to the code. The contexts are named in [ADR 0003](adr/0003-contexts-and-layers.md); the requirement ids (FR, P, S and so on) are in [requirements.md](requirements.md).

"Planned" means the word is used in the docs, but no code does it yet (see [slices.md](slices.md)).

## Harness observation

| Term | Meaning | In the code |
|---|---|---|
| Harness | A tool that runs an AI agent or chat, such as Claude Code. | `Harness` in `model.py` |
| Adapter | The code that knows where one harness keeps its data and how to read it. It only reads, and it takes metadata only. | `Adapter` protocol in `adapters/base.py`; one module per harness in `adapters/` |
| Install | One installed copy of a harness: a command-line tool, an app, a copy embedded in an app, or an extension. | `Install`, `InstallKind` |
| Session | One conversation or task in a harness. HC2 keeps its id, title, folder, model, times and state, never its content. | `Session` |
| Session state | What a session is doing now: running-busy, running-idle, waiting, stale, ended or unknown. Unknown is the honest default, because only some harnesses report it. | `SessionState` |
| Stale | A session that was open and idle for longer than the configured number of hours (`stale_hours`). | `SessionState.STALE`, set in `scan.py` |
| Origin | Where a session was started: the command line, the desktop app or an editor. | `Origin` |
| Field source and reliability | For each session field, where the value came from and how far to trust it: high (read directly), medium (worked out) or low (a guess). | `FieldSource`, `Reliability` |
| Adapter report | Everything one adapter found in one scan: the harness, its sessions and its problems. Raw until redacted. | `AdapterReport` |
| Process signature | How the resource collector recognises one harness's processes: executable names and path fragments. | `ProcessSignature` |

## Resources

| Term | Meaning | In the code |
|---|---|---|
| Collector | A function from the adapters' process signatures to raw resource data. It is the port the scan uses for resources. (The `collect/` package holds the parts that run system commands.) | `Collector` in `scan.py` |
| Runner | A function that runs one allowed read-only command with a timeout and returns its text. | `Runner` in `collect/__init__.py` |
| Resource sample | One reading of system pressure plus the process list, with the waste rules run over it. `hc2 resources` prints one. | `sample()` and `ResourceReport` in `commands/resources.py` |
| System sample | Memory, swap, load and heat at one moment. | `SystemSample` |
| Process node | One process in a harness's process tree: its ids, role, CPU, memory, age and listening ports. Its command line is reduced to a fingerprint. | `ProcessNode` |
| Process role | What a process is for: harness, browser, dev server, test worker, MCP server, shell, other or unknown. | `ProcessRole` |
| Rule | A pure function that turns data into findings. Rule ids look like `resources.orphan`. | `rules/` |
| Threshold | A limit a rule uses, with a default and a config override. | `Thresholds` in `rules/resources.py` |
| Orphan | A long-lived helper process whose parent has gone. | `orphans()` in `rules/resources.py` |
| Heavy lock | A file that exists while the user's own heavy jobs run. While it does, HC2 shows an info finding and starts no heavy work (F-3). | `heavy_lock()` in `rules/resources.py` |

## Privacy

| Term | Meaning | In the code |
|---|---|---|
| Metadata only | HC2 never reads, keeps or shows what was said in a conversation (P-1). | Each adapter's `fields_read` |
| Confidential folder | A folder the user lists in the config. Its sessions show as "Confidential A", "Confidential B" and so on, and nothing reveals the real name (P-2). | `Redactor` in `redact.py` |
| Confidential term | A word the user lists. A session whose title or folder holds it as a whole word is masked under one shared label. | `Redactor` |
| Redaction | Masking confidential folders and terms, home paths and secrets once, in the core, before data reaches storage or any surface (P-3). | `redact.py` |

## Findings and history

| Term | Meaning | In the code |
|---|---|---|
| Scan | One run that reads the adapters and the collector and produces one snapshot. | `build_snapshot()` and `run_scan()` in `scan.py` |
| Snapshot | Everything one scan found, redacted once and ready for every surface. Its id comes from its content, never the clock. | `Snapshot`, `scan_id` |
| Finding | Something worth knowing or fixing: a severity, a reason and a fix. Its id comes from meaning, never a path. | `Finding` |
| Severity | How much a finding matters: red, amber, info or green. Never shown by colour alone. | `Severity` |
| Acknowledgement | A person's note that they have seen a finding, with an optional expiry. Rules never set it. | `Acknowledgement` in `store.py` |
| New and fixed | Findings that appeared or went away since the previous scan. | `ScanRecord`, `FindingRecord` |
| Status | The summary of the latest stored scan: an overall level and the findings. | `status_from_store()` in `summary.py` |
| Stable id | An id built from what a thing is (a rule, a harness, a harness's own session id), never from a path or a time. | `stable_id()` in `model.py` |

## Audit and configuration

| Term | Meaning | In the code |
|---|---|---|
| Event | One line in the audit trail, shaped like an OpenTelemetry log record, with a plain-English body written by HC2. (Not a UI event or a notification.) | `Event` |
| Actor | Who did something: the system, a person or a named LLM client and its model. | `Actor`, `ActorType` |
| Audit trail | The hash-chained file of events. Editing or deleting a record in the middle breaks the chain. | `AuditLog` in `audit.py` |
| Hash chain | Each record holds the hash of the one before it, so a change shows. | `verify_chain()`, `ChainReport`, `ChainBreak` |
| Config | The user's settings: confidential folders and terms, switches, thresholds, retention. | `Config` in `config.py` |
| Config fingerprint | A hash of the config. A change since the last scan raises a finding (S-7). | `Config.fingerprint` |
| Config folder, state folder | Where the config lives, and where history, snapshots and the audit trail live. Neither is in the repo. | `paths.py` |

## Proposals and approvals (planned, S6)

| Term | Meaning | In the code |
|---|---|---|
| Proposal | A suggested action from a rule, an LLM or a person. Nothing runs unseen. | `Proposal` (not used yet) |
| Action kind | One entry in the action catalogue, such as stopping a process tree. | `ActionKind` |
| Action run | The record of one action being carried out for an approved proposal, with its result. | `Action` (not used yet) |
| Approval | A person's yes or no to a proposal. Only a person can approve. | not built |
| Note | A comment from a person or an LLM client, attributed to its author, on a finding or proposal. | `Note` (not used yet) |

Note on "action": [requirements.md](requirements.md) uses "Action" for the catalogue entry, which the code calls `ActionKind`. In the code, `Action` is the record of a run. Say "action kind" or "action run" when it matters.

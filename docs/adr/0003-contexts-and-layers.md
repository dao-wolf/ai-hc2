# ADR 0003: Bounded contexts and layers

Status: proposed, 2 Dec 2026. It is accepted when the maintainer merges it.

Context: the code has grown past its first slice (see [slices.md](../slices.md) for what is built and what is planned), but no document says how it divides into parts or which way those parts may depend on each other. Without that, every new slice decides for itself where it plugs in. This ADR records how the code is divided today, the direction dependencies must run, and adds a test that stops that direction from drifting. The terms are defined in the [glossary](../glossary.md).

## Contexts

A bounded context is a part of HC2 with its own words and its own rules. Where two contexts meet, one side converts the other's data into its own types.

| Context | What it is for | Where it lives today |
|---|---|---|
| Scan | One pass over all the sources: it starts the adapters and the collector, joins what they report and returns a single snapshot that is already redacted. | `scan.py` |
| Harness observation | Knows where each harness keeps its data, and turns what it finds into harnesses, installs and sessions. | `adapters/`, and `Harness`, `Install`, `Session` in `model.py` |
| Resources | Looks at the machine: processes, memory and heat. Applies the waste rules and their limits. | `collect/`, `rules/resources.py`, `commands/resources.py`, `ProcessNode` and `SystemSample` in `model.py` |
| Privacy | Decides what may be shown: it hides confidential folders and terms, home paths and anything that looks like a secret. | `redact.py` |
| Findings and history | Keeps what each scan found, tells what is new or fixed since the last one, and holds acknowledgements. | `store.py`, `summary.py`, `Finding` in `model.py` |
| Audit | A tamper-evident record of what HC2 did: one chained line per event. | `audit.py`, `Event` and `Actor` in `model.py` |
| Configuration | The user's settings, a fingerprint that shows when they change, and where the config and state folders are. | `config.py`, `paths.py` |

The slices that are not built yet (the proposals flow, the API, MCP server and web UI, version and docs checks, repository health) add contexts of their own. Each one adds a row here and names its ports before its code is written.

## How the contexts relate (the context map)

```mermaid
flowchart LR
  OBS[Harness observation]
  RES[Resources]
  PRI[Privacy]
  SCN[Scan]
  FND[Findings and history]
  AUD[Audit]
  CFG[Configuration]
  OBS -- "raw facts through the Adapter port" --> SCN
  RES -- "raw facts through the Collector" --> SCN
  SCN -- "everything passes the Redactor first" --> PRI
  PRI -- "redacted snapshot" --> SCN
  SCN -- "records the scan" --> FND
  SCN -- "appends events" --> AUD
  CFG -. "read by" .-> SCN
  CFG -. "thresholds" .-> RES
```

- Raw facts, real paths included, come into Scan only through an adapter or the collector. The adapter is where one harness's file format becomes HC2's types: this is the anti-corruption layer, and nothing past it knows a harness format.
- Privacy is a gate on the way out: Scan redacts before anything is stored or shown (P-3).
- Every context currently takes its types from `model.py`, which is therefore a shared kernel. Splitting it by context is left until it gets in the way.

## Layers

| Layer | Holds | Modules today |
|---|---|---|
| 1 Domain | Types, rules that must always hold, and pure functions | `model`, `errors`, `text`, `rules/` |
| 2 Use cases | What HC2 does: scan, redact, summarise, configure | `scan`, `redact`, `summary`, `config` |
| 3 Adapters | Everything that touches the outside: harness files, system commands, SQLite, the audit file, the command line | `adapters/`, `collect/`, `commands/`, `store`, `audit`, `paths`, `_fs`, `cli`, `__main__` |

## Decisions

| # | Decision | Chosen | Why | Rejected |
|---|---|---|---|---|
| 1 | Contexts | The seven above, named in the code's own words. | They match the modules and the slices, and each has a clear owner of its rules. | One "core" context; one context per harness. |
| 2 | Direction | Dependencies point inwards: adapters may import use cases and the domain, use cases may import the domain, and the domain imports nothing from the other layers. | The inside can then be tested without a harness, a database or a command, and replacing an outside tool means rewriting only the adapter that talks to it. | Letting each module import what it needs. |
| 3 | Ports | A use case states what it needs from the outside as a small interface of its own (today the `Adapter` protocol, the `Collector` and `Runner` function types and the `Clock`). An adapter meets that need and converts the tool's formats into HC2's types, so no outside format reaches the core. | The scan can run on fakes, and a new harness changes only its own adapter. | Calling the tool's library or command from inside the use case. |
| 4 | Names | Names of vendors, agent harnesses and AI models appear only in `adapters/`. Docstrings may use them as examples. The domain and use cases also import no third-party package and none of `sqlite3`, `subprocess`, `socket`, `ssl`, `urllib`, `http` or `sched`. | The inside stays about HC2's own words, so S8 (more harnesses) adds adapters and changes nothing else. | Checking by review only. |
| 5 | The check | `tests/test_layers.py` fails on an import that points outwards and is not on its list of exceptions, on inner-layer code that breaks decision 4, and on a new top-level module that has no layer. The list is a register: an entry is deleted in the same change that fixes its import, and the test fails if a fixed one is left behind. | A rule that no tool checks is forgotten, and a register in the test keeps the exceptions visible. | A new linter dependency (S-5 asks for the standard library first). |
| 6 | Existing exceptions | Fixed one at a time. Each fix is a plain move that the existing tests already cover, and deletes its entry from the register. | Each change stays easy to review. | One large rewrite. |
| 7 | New code | Each new slice states its context and its ports in its own ADR or slice row before the first line of code. A new top-level module is given a layer in `tests/test_layers.py`. | The structure is decided on purpose, not by accident. | Deciding while coding. |

## What the layers do not cover

- `tests/` and `scripts/` are not product code. A script may name a vendor, harness or model, but keeps every such name together at its boundary, away from the code that does the work.
- Ordinary standard-library modules (`json`, `re`, `pathlib` and the like) are used directly. Only the modules listed in decision 4 count as reaching outside the process.
- Documentation, example config, fixtures and images hold no program logic and are out of scope.

## The register

The exceptions are in `tests/test_layers.py`, as pairs of the importing and the imported module. That list is the only record of them, so this ADR does not repeat it.

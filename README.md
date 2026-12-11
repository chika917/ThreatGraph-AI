# ThreatGraph AI

**Connecting the dots. Exposing the threats.**

ThreatGraph AI is a graph-powered cybersecurity investigation platform built on **[Relate](https://relatedb.ai)**, the embedded openCypher graph database. It ingests raw security logs, turns every event into connected graph data, runs Cypher detection rules that reconstruct a multi-stage intrusion, and gives analysts an interactive attack graph, an evidence timeline and an evidence-grounded AI assistant. Every finding traces back to the exact log lines it rests on.

> Built for the **Relate by Neo4j Hackathon 2026**. Runs locally on Windows. All data is synthetic.

> 🎬 **Demo video (1:49):** `[TODO: YOUTUBE LINK — replace before submission]`

![Dashboard](docs/screenshots/01-dashboard.png)

---

## Relate at a glance

| | |
|---|---|
| **Relate mode** | **Directory-based store**, opened in-process with `relate.connect("data/graph_db")` from the `relate-db` Python package. No database server, no Docker. |
| **Store location** | `data/graph_db/` inside the project folder (override with `THREATGRAPH_DB_PATH`). |
| **What the graph models** | Security telemetry as connected evidence: every log `Event` is linked to the `User`, `Host`, `IP`, `Domain` and `Process` it mentions; entity-to-entity relationships (`LOGGED_INTO`, `SPAWNED`, `CONNECTED_TO`, `RESOLVES_TO`, …) are derived with Cypher; and each `Detection` finding links to its supporting events (`EVIDENCE`) and affected entities (`AFFECTS`). See [Graph data model](#graph-data-model). |
| **Setup** | [Installation (Windows)](#installation-windows), then [Launch](#launch). |
| **First run** | The app starts with an empty store. Click **Load Demo Scenario** to generate, ingest and analyse the synthetic dataset (a few seconds): 2,066 events → 2,629 nodes, 9,041 relationships, 6 findings. |
| **Check it yourself** | [Inspect the store](#inspect-the-store) with the official `relate` CLI, read-only, even while the app is running. |

**Why a directory store rather than `:memory:` or a single `.rl` file?**

- **Persistent, unlike `:memory:`.** An in-memory database disappears when the process exits. Ingested evidence, findings and detection runs must survive restarts.
- **Transparent on disk.** The store is an ordinary folder (`manifest.json`, `nodes/`, `relationships/`, `wal/`) that is easy to find, back up, or delete to start over.
- **Inspectable alongside the app.** The `relate` CLI can open the directory with `--read-only` while ThreatGraph holds the writer (verified with Relate 1.6.0), so judges can check what the app shows against raw Cypher.
- **No need for a single-file bundle.** A `.rl` file is convenient when a database has to be shipped as one file. This project regenerates its data deterministically and does not ship a database, so we chose the form that is easiest to inspect. (ThreatGraph has not been tested with a `.rl` store.)

---

## Contents

- [Relate at a glance](#relate-at-a-glance)
- [The problem](#the-problem)
- [The solution](#the-solution)
- [Who it is for](#who-it-is-for)
- [Core features](#core-features)
- [How Relate is used and why](#how-relate-is-used-and-why)
- [Graph data model](#graph-data-model)
- [Detection capabilities](#detection-capabilities)
- [AI investigation capabilities](#ai-investigation-capabilities)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Installation (Windows)](#installation-windows)
- [Configuration](#configuration)
- [Using ThreatGraph AI](#using-threatgraph-ai)
- [Persistent store](#persistent-store)
- [Inspect the store](#inspect-the-store)
- [Testing](#testing)
- [Known limitations](#known-limitations)
- [Screenshots](#screenshots)
- [Licence and acknowledgements](#licence-and-acknowledgements)

---

## The problem

An intrusion never shows up as one alert. It is a chain: a phishing document runs PowerShell, the implant beacons out, a password spray succeeds, an admin account moves laterally, data leaves the network. Each link lives in a different log - authentication, process, firewall, DNS - and in a flat log tool they look like thousands of unrelated rows.

Analysts spend their time joining those rows by hand: *which host is this IP? which user ran that process? did the same account touch the file server later?* Every answer is another search. Meanwhile, AI assistants that "summarise the incident" can produce confident text that no log supports.

## The solution

ThreatGraph AI stores security telemetry as a graph in Relate, where those joins are the data model rather than a manual chore:

1. **Ingest** - auth, process (Sysmon-style), firewall and DNS logs are parsed, validated and loaded; the original line of every event is kept byte-for-byte.
2. **Connect** - each event becomes a node linked to the users, hosts, IPs, domains and processes it mentions; entity-to-entity relationships are derived with Cypher and remember which events support them.
3. **Detect** - six Cypher rules find the attack stages. Each finding stores its exact query and parameters and links to its supporting events, so it can be re-run and verified.
4. **Investigate** - an interactive attack graph, an attack timeline and a detections view let an analyst follow the intrusion from phishing to exfiltration in a few clicks.
5. **Explain** - an AI assistant answers questions using only evidence retrieved from Relate, and every identifier it cites is checked against the graph before it is shown.

Throughout, **observed facts and inferences are kept separate**: a relationship read from a log record is never presented in the same way as a correlation the logs do not prove.

## Who it is for

- **SOC analysts and incident responders** triaging and scoping an intrusion.
- **Threat hunters** who want to pivot across entities instead of across log searches.
- **Security leads** who need an evidence-backed account of what happened and what to do next.

## Core features

| Area | What you get |
|---|---|
| One-click demo | Generates ~2,000 realistic events with a hidden intrusion, ingests them into Relate and runs every rule in a few seconds. |
| Dashboard | KPIs, the reconstructed attack chain (stage by stage), confirmed findings, telemetry volume, and *control checks* showing legitimate admin activity the rules correctly did **not** flag. |
| Detections | Six rule-based findings with severity, MITRE ATT&CK mapping, "why it triggered", affected entities, observed vs inferred evidence, every supporting log line, and the exact Cypher (re-runnable, read-only). |
| Attack graph | Interactive canvas of users, hosts, IPs, domains, processes, events and findings, laid out as a kill chain. Click to inspect, double-click to expand neighbours, switch between attack-path, detection and entity views. |
| Timeline | Every cited event by stage and time, with filters (severity, category, host, time range, detection) and drill-down to the raw record. |
| AI investigation | Evidence-grounded Q&A and an incident report (Markdown/PDF export). Requires an Anthropic API key - see [Configuration](#configuration). |

---

## How Relate is used and why

### Why a graph database for security investigations

Investigation questions are relationship questions: *Who logged on to this host, from where, and what did they run? Which external IP did that process's host talk to? What else is reachable from the compromised account?* In tables each hop is a join over large event sets. In a graph each hop is a traversal, and multi-hop questions ("from the phishing workstation, through the stolen admin account, to the exfiltration destination") are a single Cypher pattern.

Relate fits this project particularly well:

- **Embedded, single-binary, no server** - the whole investigation database is a local directory. A judge or analyst runs it on a laptop with `pip install`, no cluster, no Docker.
- **Real openCypher** - the detection rules use variable-length path traversal, `datetime`/`duration` arithmetic for time windows and statistical aggregations (`stDev`, `percentileCont`); the control checks use `EXISTS {}` subqueries.
- **Persistent and transactional** - ingestion and detection results are written in transactions, survive restarts, and uniqueness constraints keep re-ingestion idempotent.

### The persistent store

ThreatGraph AI uses a **directory-based Relate store** at `data/graph_db/` (configurable with `THREATGRAPH_DB_PATH`). It is opened through the `relate-db` Python package (`relate.connect(path)`); no separate server process runs.

Relate allows one writable connection per database, and its connections are thread-affine, while Streamlit serves each browser session on its own thread. ThreatGraph therefore wraps the database in a small `GraphStore` (`threatgraph/db/store.py`): one dedicated worker thread owns the only connection, every query is submitted to it, and only plain Python values cross threads. On first open it creates uniqueness constraints (`Event.id`, `Detection.id`, `User.name`, `Host.name`, `IP.address`, `Domain.name`, `Process.guid`) and indexes on `Event.type`, `Event.source` and `Event.ts`.

### How the demo graph is created

**Load Demo Scenario** runs the full pipeline against the persistent store:

1. **Generate** (`threatgraph/data/generator.py`, fixed seed) two days of corporate activity for 28 hosts and 31 accounts - logons, process launches, firewall connections, DNS - with one intrusion woven in and deliberate noise: 10 malformed records, a duplicate line and a blank line. Files are written to `data/sample_logs/` (`auth.jsonl`, `process.jsonl`, `network.csv`, `dns.jsonl`). An answer key is written alongside for the test suite; the app never reads it.
2. **Parse** each source with fault-tolerant parsers. Bad records are rejected with a reason, never guessed at; the raw line of every good record is kept.
3. **Extract** events, entities and event-to-entity links, de-duplicated in memory.
4. **Load** everything in **one transaction** with batched, parameterised `UNWIND … MERGE` statements, then **derive** entity relationships in Cypher (below).
5. **Detect**: run the six rules and store each finding as a `:Detection` node linked to its evidence.

Result: 2,066 events, 2,629 nodes and about 9,000 relationships. Loading again is idempotent. **Reset demo data** (after a confirmation step) empties the graph and removes only the log files the demo generated; the schema is kept.

### From log events to graph nodes

Every log record becomes an `:Event` node holding its fields, its timestamp and its original raw line. It is linked to the entities it mentions:

```
(:Event)-[:ON_HOST]->(:Host)        (:Event)-[:BY_USER]->(:User)
(:Event)-[:FROM_IP]->(:IP)          (:Event)-[:TO_IP]->(:IP)
(:Event)-[:CREATED]->(:Process)     (:Event)-[:PARENT]->(:Process)
(:Event)-[:QUERIED]->(:Domain)      (:Event)-[:RESOLVED_TO]->(:IP)
```

Entity-to-entity relationships are then **derived in Cypher** from those events. Each one records aggregates (counts, bytes, first/last seen) and the **IDs of the events it was derived from**, so every edge in the graph is traceable to log records:

```cypher
MATCH (e:Event {type: 'network_connection'})-[:ON_HOST]->(h:Host), (e)-[:TO_IP]->(ip:IP)
WITH h, ip, e ORDER BY e.ts
WITH h, ip, count(e) AS c, sum(e.bytes_out) AS out_b, sum(e.bytes_in) AS in_b,
     collect(DISTINCT e.dst_port) AS ports, min(e.ts) AS first, max(e.ts) AS last, collect(e.id) AS ids
MERGE (h)-[r:CONNECTED_TO]->(ip)
SET r.count = c, r.bytes_out = out_b, r.bytes_in = in_b, r.ports = ports,
    r.first_seen = first, r.last_seen = last, r.event_ids = ids
```

The same pattern produces `LOGGED_INTO`, `AUTHENTICATED_TO`, `SPAWNED`, `RAN_ON`, `EXECUTED`, `HAS_IP`, `RESOLVED` and `RESOLVES_TO`.

### How users, hosts, IPs, domains and processes connect

```
(:User)-[:LOGGED_INTO]->(:Host)          (:IP)-[:AUTHENTICATED_TO]->(:Host)
(:User)-[:EXECUTED]->(:Process)          (:Process)-[:SPAWNED]->(:Process)
(:Process)-[:RAN_ON]->(:Host)            (:Host)-[:HAS_IP]->(:IP)
(:Host)-[:CONNECTED_TO]->(:IP)           (:Host)-[:RESOLVED]->(:Domain)
(:Domain)-[:RESOLVES_TO]->(:IP)
```

This is what lets the investigation cross log sources: the password spray came *from* `10.10.1.114` (auth log); `WS-014` *has* that IP (firewall/DNS logs); `WS-014` is where the phishing document *spawned* PowerShell (process log).

### How Cypher reconstructs the attack path

The attack path is not drawn by hand. It is the set of stored relationships that are supported by the events the findings cite as evidence, from the moment the attack began:

```cypher
MATCH (d:Detection)-[:EVIDENCE]->(e:Event)
WHERE d.id IN $detections
MATCH (e)-[l1]->(a)
MATCH (e)-[l2]->(b)
MATCH (a)-[r]->(b)
WHERE (r.event_ids IS NOT NULL AND e.id IN r.event_ids)
   OR (type(r) = 'HAS_IP' AND e.source IN ['network', 'dns'] AND type(l1) = 'ON_HOST' AND type(l2) = 'FROM_IP')
   OR (type(r) = 'RESOLVES_TO' AND type(l1) = 'QUERIED' AND type(l2) = 'RESOLVED_TO')
WITH a, r, b, collect(DISTINCT e.id) AS eids, collect(DISTINCT d.id) AS dets,
     min(e.ts) AS first_cited, max(e.ts) AS last_cited
RETURN ...
```

On the demo data this returns the full chain - Outlook → Word → PowerShell → implant on `WS-014`, beaconing to the C2 server, the spray from `WS-014`'s IP to `DC-01`, `adm-jchen` logging on to three servers, PsExec, 7-Zip and rclone on `FS-01`, and the upload to the exfiltration server - in tens of milliseconds. Graph traversal is also used directly by detection: the blast-radius rule follows `HAS_IP|AUTHENTICATED_TO|CONNECTED_TO*1..4` paths from compromised hosts to separate what the attacker *touched* from what is merely *reachable*.

### How detections connect to supporting events

Each finding is stored in the graph next to the data it describes:

```
(:Detection)-[:EVIDENCE]->(:Event)                 every log record the finding rests on
(:Detection)-[:AFFECTS]->(:User|:Host|:IP)         every entity it implicates
(:DetectionRun)                                    when the rules ran, and any rule errors
```

A `:Detection` also stores its rule's exact Cypher and parameters. On the Detections page, **Re-run this query** executes that statement again through a read-only guard, so anyone can reproduce a finding from the graph.

### How the interactive graph enables investigation

The attack graph is drawn from these queries, never from a static picture:

- **Attack path** view lays the evidence-backed chain out as a kill chain, one column per stage in the order it happened.
- **Detection** view shows exactly what one finding rests on, including context from before the attack.
- **Entity** view opens any user, host, IP or domain and its neighbours.
- Clicking a node shows its properties, relationships, the findings that reference it and its events (with raw log lines); double-clicking pulls its neighbours from Relate. Clicking a relationship shows the events it was derived from.
- Nodes referenced by a finding carry a severity border and icon; others are neutral, so suspicious and benign entities are distinguishable at a glance.

### Why observed and inferred relationships are separated

Firewall and DNS logs record hosts and IPs - never processes. So when PowerShell's decoded command contains the C2 domain and the host starts beaconing two seconds later, the logs **prove** the command line names the domain, but they do **not** prove PowerShell opened the connection.

ThreatGraph keeps those apart everywhere:

- **Observed** relationships are stored in Relate and derived from log records (solid red edges for the attack path).
- **Rule-derived links** are recorded on the finding with a label: `COMMAND_LINE_NAMES` (observed - the text is in the log) versus `LIKELY_INITIATED` or `TIMING_ONLY_CANDIDATE` (inferred). Inferred links are **never written into the graph as relationships**; they are drawn as dashed amber edges and labelled "Inferred - not directly observed".
- The same labels appear on the Detections page, in the graph inspector, on the timeline, in the AI assistant and in exported reports.

An analyst therefore always knows which statements they can defend with a log line and which they still need to verify.

---

## Graph data model

```mermaid
graph LR
  Event -->|ON_HOST| Host
  Event -->|BY_USER| User
  Event -->|FROM_IP / TO_IP| IP
  Event -->|CREATED / PARENT| Process
  Event -->|QUERIED| Domain
  Event -->|RESOLVED_TO| IP
  User -->|LOGGED_INTO| Host
  IP -->|AUTHENTICATED_TO| Host
  User -->|EXECUTED| Process
  Process -->|SPAWNED| Process
  Process -->|RAN_ON| Host
  Host -->|HAS_IP| IP
  Host -->|CONNECTED_TO| IP
  Host -->|RESOLVED| Domain
  Domain -->|RESOLVES_TO| IP
  Detection -->|EVIDENCE| Event
  Detection -->|AFFECTS| Host
  Detection -->|AFFECTS| User
  Detection -->|AFFECTS| IP
```

| Label | Key | Notable properties |
|---|---|---|
| `Event` | `id` (e.g. `AUTH-000212`) | `ts`, `source`, `type`, `summary`, `raw` (original line), `src_file`, `line_no`, type-specific fields |
| `User` | `name` | `domain` |
| `Host` | `name` | |
| `IP` | `address` | `is_internal`, `version` |
| `Domain` | `name` | |
| `Process` | `guid` | `name`, `image`, `command_line`, `pid`, `host`, `user` |
| `Detection` | `id` (e.g. `BEACON-82F9A132`) | `rule_id`, `severity`, `title`, `explanation`, `cypher`, `params_json`, evidence lists, `evidence_links_json` |
| `DetectionRun` | `id` | `started_at`, `finished_at`, per-rule counts, errors |

---

## Detection capabilities

Six deterministic Cypher rules. Thresholds are named parameters stored with every finding.

| Rule | Detects | Logic (defaults) | MITRE ATT&CK |
|---|---|---|---|
| **TG-R1** Brute force / password spray then success | Repeated failed logons followed by a success from the same source | ≥5 failures from one IP to one host within 30 min before a success; ≥3 accounts = spray; critical if admin privileges follow | T1110.003, T1110.001, T1078 |
| **TG-R2** Lateral movement | One account reaching several hosts quickly from one source | ≥3 distinct hosts within 60 min via network/RDP logons; corroborated with PsExec and privilege events | T1021.002, T1570, T1078 |
| **TG-R3** Suspicious process chain | Office apps spawning shells or LOLBins | e.g. `winword.exe → powershell.exe`; descendants scanned for encoded commands, hidden windows, download cradles, discovery and LSASS dumping (critical) | T1566.001, T1204.002, T1059.001, T1003.001 |
| **TG-R4** C2 beaconing | Regular, low-volume callbacks to an external IP | ≥20 connections, interval coefficient of variation ≤0.35, average ≤5 KB out - interval statistics computed in Cypher | T1071.001, T1573 |
| **TG-R5** Data exfiltration | Large, upload-heavy transfers to external destinations | ≥500 MB out and ≥10× more out than in (critical ≥1 GB); archiver staging found | T1048, T1567.002, T1560.001 |
| **TG-R6** Blast radius | What the compromise touched vs what it can reach | Seeds from the other rules; confirmed access vs graph reachability (`*1..4` hops); cached-credential exposure | TA0008, TA0006, TA0010 |

On the demo data the rules produce **six findings** (five critical, one high) and reconstruct the intrusion stage by stage: initial access → execution → command and control → credential access → lateral movement → collection → exfiltration.

**Precision matters too.** The data includes legitimate activity that looks suspicious - administrators running PowerShell, admins logging on to servers, a 9.5 GB internal backup, users mistyping passwords, frequent SaaS traffic. None of it is flagged. The dashboard's *Control checks* panel measures each of those against the same thresholds, live, to show why. A benign-only dataset produces zero findings (covered by the tests).

---

## AI investigation capabilities

> **The AI assistant is optional and requires your own Anthropic API key** (see [Configuration](#configuration)). Without a key, the AI page explains how to enable it and **every other feature works normally**.
>
> **Verification status:** the AI integration is covered by automated tests that use a **mocked Anthropic client** (no network calls, no API spend). **The live Anthropic API integration has not yet been verified with a real request**; a one-request smoke test script is included for that purpose (`scripts/ai_smoke_test.py`).

What it does:

- **Evidence-grounded answers.** Before each question the app retrieves from Relate the findings (with observed and inferred evidence kept apart), the attack-path relationships, the attack timeline, the original log lines and the control checks - about 11,600 tokens of evidence on the demo data - and sends only that. Entities named in a question add their details. The **Evidence supplied to Claude** tab shows exactly what is sent.
- **Labelled claims.** The model must return structured JSON in which every statement is `confirmed`, `inferred` or `hypothesis` and lists the finding IDs, event IDs and entities it rests on.
- **Validation before display.** Every cited ID must be in the evidence supplied **and** exist in Relate; every user, host, IP, domain, process, event ID and timestamp mentioned - including in prose - is checked against the graph. A "confirmed" claim with any problem is shown as **PARTLY VERIFIED**; with no valid evidence, as **UNSUPPORTED**; failed references are struck through with the reason. Valid references open the finding, timeline event or graph node.
- **Prompt-injection resistance.** Log content is treated as untrusted data and fenced off; delimiter tags inside log lines are neutralised; instruction-like text in logs is reported, not followed. The assistant has no tools: it cannot run commands or modify the graph. Disruptive recommendations must carry a "before acting" warning.
- **Incident report.** Executive summary, timeline, initial access, execution and persistence, credential compromise, lateral movement, collection and exfiltration, affected users/hosts/IPs, confirmed findings (taken from Relate, not from AI text), inferences and uncertainties, containment and follow-up - exportable as **Markdown** or **PDF**.
- **Refusal handling.** Anthropic's server-side refusal fallback (`fallbacks="default"`) can re-run a request on Anthropic's recommended fallback model when a safety classifier declines it for a category that has one; otherwise the refusal stands. Any fallback is shown to the analyst with its refusal category. It can be disabled with `THREATGRAPH_AI_FALLBACK=off`.
- Default model: `claude-opus-5-5`.

---

## Architecture

```
            Load Demo Scenario
                   |
   synthetic logs (auth, process, network, dns)       data/sample_logs/
                   |
   parsers -> extractor -> loader (one transaction, UNWIND ... MERGE)
                   |
   +------------------------------------------------+
   |  Relate (embedded, persistent)  data/graph_db/ |
   |  events, entities, derived relationships,      |
   |  detections + EVIDENCE / AFFECTS links         |
   +------------------------------------------------+
        ^           ^              ^             ^
   detection    investigate     dashboard      AI evidence
   rules (6)    graph/timeline  KPIs/controls  retrieval -> Claude -> validation
        \___________|______________|_____________/
                         Streamlit UI
   Dashboard | Detections | Attack graph | Timeline | AI investigation
```

| Package | Responsibility |
|---|---|
| `threatgraph/db` | `GraphStore` (single-writer worker thread), schema, ingestion and derivation Cypher |
| `threatgraph/data` | Seeded synthetic dataset generator |
| `threatgraph/ingest` | Parsers, entity extraction, transactional loader |
| `threatgraph/detection` | Six rules, process attribution (observed vs inferred), engine, control checks |
| `threatgraph/investigate` | Attack-path, detection and entity graph views; stages; timeline |
| `threatgraph/ai` | Evidence retrieval, prompts, schemas, Anthropic client, validation, report export |
| `threatgraph/viz`, `threatgraph/ui`, `views/` | Graph component (vis-network), charts, theme, pages |

---

## Technology stack

- **Graph database:** Relate 1.6.0 (`relate-db`), embedded openCypher, persistent directory store
- **Language:** Python (tested on 3.13, Windows 11)
- **UI:** Streamlit 1.68 (multipage, custom bidirectional component)
- **Graph visualisation:** vis-network 9.1.2 (bundled with `pyvis`, loaded offline)
- **Charts:** Plotly 7.2
- **AI:** Anthropic Python SDK 2.19 (Claude API), structured outputs
- **Reports:** fpdf2 2.8 (PDF), Markdown
- **Data:** pandas
- **Testing:** pytest, Streamlit AppTest; manual browser verification in Microsoft Edge

---

## Installation (Windows)

Requirements: Windows 10/11, **Python 3.11 or newer** (developed and tested with Python 3.13), Git.

```powershell
git clone https://github.com/chika917/ThreatGraph-AI.git
cd ThreatGraph-AI
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
```

The Relate engine ships inside the `relate-db` package; no separate database server or Docker is needed. (The `relate` CLI is optional and not required to run the app; it is only used to [inspect the store](#inspect-the-store).)

## Configuration

Configuration is read from environment variables or a `.env` file in the project folder. `.env` is git-ignored.

```powershell
Copy-Item .env.example .env
```

| Variable | Default | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY` | *(empty)* | Enables the AI assistant. Leave empty to run without AI. |
| `THREATGRAPH_CLAUDE_MODEL` | `claude-opus-5-5` | Claude model for the assistant |
| `THREATGRAPH_AI_TIMEOUT_S` | `180` | Request timeout (seconds) |
| `THREATGRAPH_AI_FALLBACK` | `default` | `default` = Anthropic's server-side refusal fallback; `off` = none |
| `THREATGRAPH_DB_PATH` | `data/graph_db` | Relate database directory |
| `THREATGRAPH_SAMPLE_DIR` | `data/sample_logs` | Where demo logs are written |
| `THREATGRAPH_QUERY_TIMEOUT_S` | `30` | Per-statement Cypher timeout |

### For judges: using your own Anthropic API key

1. Create an API key at [console.anthropic.com](https://console.anthropic.com) → **API Keys**. The account needs API credit. A Claude Pro/Max subscription or a Claude Code login is **not** an API credential.
2. Put it in `.env`: `ANTHROPIC_API_KEY=sk-ant-...`
3. Restart the app. The sidebar shows **AI assistant: ready**.

Each question sends roughly 12k input tokens of evidence; costs are billed to the key's account. To check the live integration with exactly one request first:

```powershell
python scripts\ai_smoke_test.py          # dry run, no request
python scripts\ai_smoke_test.py --yes    # one billed request on a temporary database
```

---

## Using ThreatGraph AI

### Launch

```powershell
.\.venv\Scripts\Activate.ps1
streamlit run app.py
```

Open http://localhost:8501.

### Load the demo scenario

Click **Load Demo Scenario** (dashboard or sidebar). Within a few seconds the app generates the logs, ingests them into Relate and runs all six rules. The dashboard then shows the attack chain and the confirmed findings. **Reset demo data** clears the graph and the generated logs (it asks for confirmation).

### Review detections and evidence

Open **Detections** (or **Open evidence** on a finding card). For each finding: why it triggered, affected entities, observed evidence, inferred evidence (labelled), every supporting event with its original log line, and the exact Cypher with a read-only **Re-run** button.

### Explore the attack graph

Click **Explore attack graph** (or **Attack graph** in the sidebar).

- **Attack path** shows the chain as stage columns. Red edges are observed; dashed amber edges are inferred.
- Click a node to inspect it; **double-click** (or **Expand**) to load its neighbours from Relate; click an edge to see the events behind it.
- Switch to **Detection** to see one finding's subgraph, or **Entity** to start from any user, host, IP or domain.
- **Display** toggles inferred links, supporting events, finding nodes, surrounding context and the layout.

### Follow the timeline

Open **Timeline**. Every event a finding cites is plotted by stage and time; repeated activity (e.g. 77 beacon connections) is grouped. Filter by severity, category, host, time range or finding; click a mark or row to see its raw record, the findings that cite it and links into the graph.

### Use the AI assistant (requires an API key)

Open **AI investigation**. Pick a suggested question (for example *"What happened in this attack?"*) or type your own; optionally focus on one finding. Answers group statements into **Confirmed**, **Partly verified**, **Inferred**, **Hypotheses** and **Unsupported**, list recommendations with risk warnings, and link verified references to the finding, timeline event or graph entity. **Ask the assistant** on any finding opens it pre-focused.

### Generate an incident report (requires an API key)

On **AI investigation → Incident report**, click **Generate incident report**, review it, then download **Markdown** or **PDF**. Validation notes (anything rejected) are included in the report.

---

## Persistent store

- **Created automatically.** On first launch ThreatGraph creates `data/graph_db/` and applies its uniqueness constraints and indexes. There is nothing to set up by hand.
- **Populated by Load Demo Scenario.** The store starts empty. **Load Demo Scenario** writes the synthetic logs to `data/sample_logs/`, ingests them into Relate in one transaction, and stores the six findings as `:Detection` nodes linked to their evidence.
- **Intentionally git-ignored.** `data/graph_db/` and `data/sample_logs/` are listed in `.gitignore`, so a fresh clone has no `data/` folder. A live store is binary, changes on every run and holds writer-lock files while the app is open, so it does not belong in Git history.
- **Deterministically regenerated.** The repository ships the synthetic-data generator (`threatgraph/data/generator.py`) rather than the generated files. It uses a fixed seed (`1337`) and fixed dates (23–24 November 2026), so every load rebuilds the same dataset: 2,066 events, 2,629 nodes, 9,041 relationships and the same six findings. Only the detection-run timestamp differs. Loading again is idempotent.
- **Survives restarts.** Everything is written transactionally to disk. Stop the app (`Ctrl+C`) and start it again: the graph, the findings and the last detection run are still there, with no reload needed. This was verified on a fresh clone with a hard stop and restart.
- **Starting over.** Use **Reset demo data** in the app, or stop the app and delete the `data/graph_db/` folder; it is recreated empty on the next launch.

## Inspect the store

The store can be queried directly with the official [Relate CLI](https://relatedb.ai), independently of ThreatGraph. Install it (optional):

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://relatedb.ai/install.ps1 | iex"
```

(macOS/Linux: `curl -sSfL https://relatedb.ai/install.sh | bash`.) Open a new terminal and check `relate --version` (tested with 1.6.0). Then, from the project folder, after **Load Demo Scenario**:

```powershell
# Node counts by label
relate query "MATCH (n) RETURN labels(n)[0] AS label, count(*) AS n ORDER BY n DESC" --database data/graph_db --read-only --mode table

# Relationship count
relate query "MATCH ()-[r]->() RETURN count(r) AS relationships" --database data/graph_db --read-only --mode table

# The six stored findings
relate query "MATCH (d:Detection) RETURN d.rule_id AS rule, d.severity AS severity, d.title AS title ORDER BY rule" --database data/graph_db --read-only --mode table
```

Expected: `Event 2066 · Process 441 · IP 40 · User 31 · Host 28 · Domain 16 · Detection 6 · DetectionRun 1`, `9041` relationships, and findings `TG-R1` to `TG-R6` (five critical, one high).

`--read-only` never modifies the store and works while the app is running. The CLI prints a one-line notice about anonymous usage metrics; `relate telemetry off` disables it.

---

## Testing

```powershell
python -m pytest -q
```

**234 tests** cover the graph store (threading, transactions, timeouts, read-only guard), the generator, parsers (duplicates, missing fields, malformed records), ingestion and persistence, Cypher reconstruction of the attack against the generator's answer key, every detection rule with positive and negative cases and a benign-only dataset, the graph views and attack-path correctness, the timeline, performance budgets, the AI layer (retrieval, configuration, missing key, rate limits and API failures, refusals and fallback, fabricated references and identifiers, prompt injection in log data, observed vs inferred labelling, report generation and export) and the Streamlit UI (every page on empty, demo and benign data; navigation; AI-disabled mode).

All AI tests use a **mocked Anthropic client** - the suite makes no network calls and spends no API credit. The live API integration is **not** exercised by the test suite and has not yet been verified (see the smoke test above).

---

## Known limitations

- **Live Claude integration not yet verified.** It is implemented with the official Anthropic SDK and tested against a mocked client only.
- **Synthetic data, demo scale.** The dataset is generated (documentation-range IPs and `example` domains) at ~2,000 events. The AI evidence pack includes at most 45 raw log lines and lists the remaining cited events by ID.
- **Fixed log formats.** The parsers understand this project's auth, Sysmon-style process, firewall CSV and DNS formats; other sources need a parser.
- **Heuristic identifier checks in AI prose.** Validation recognises identifiers by pattern and context; an invented username written as a plain word with no cue may not be flagged unless the model also lists it as an entity. IPv6 addresses in prose are not checked.
- **Single user, local.** Relate allows one writer per database, so one app instance owns the store at a time. There is no authentication; run it locally.
- **Session-only AI history.** Conversations and reports live in the browser session and are cleared when the demo is reloaded or reset.
- **Fonts** load from Google Fonts when online and fall back to system fonts offline. PDF export uses built-in Latin-1 fonts.

---

## Screenshots

All screenshots are from the running application on the synthetic demo dataset.

| | |
|---|---|
| **Dashboard - attack chain and findings** ![](docs/screenshots/01-dashboard.png) | **Attack graph - kill-chain layout with node inspector** ![](docs/screenshots/02-attack-graph.png) |
| **Attack timeline** ![](docs/screenshots/03-timeline.png) | **Detection with evidence** ![](docs/screenshots/04-detection-evidence.png) |
| **Observed vs inferred evidence** ![](docs/screenshots/05-observed-vs-inferred.png) | **Reproducing a finding with its Cypher** ![](docs/screenshots/06-cypher-reproduction.png) |
| **AI assistant without a key (setup guidance)** ![](docs/screenshots/07-ai-assistant-setup.png) | **Evidence supplied to Claude, retrieved from Relate** ![](docs/screenshots/08-ai-evidence-pack.png) |

**AI output previews.** The two images below show the AI interface populated with **mocked responses from the project's test client - they are not live Claude output** and are labelled as such in the image.

| | |
|---|---|
| ![](docs/screenshots/09-ai-answer-PREVIEW.png) | ![](docs/screenshots/10-incident-report-PREVIEW.png) |

---

## Licence and acknowledgements

Released under the [MIT Licence](LICENSE).

- **[Relate](https://relatedb.ai)** - the embedded graph database at the heart of the project (Relate by Neo4j Hackathon 2026).
- **Streamlit**, **Plotly**, **vis-network** (via pyvis), **pandas**, **fpdf2** and the **Anthropic Python SDK**.
- MITRE ATT&CK® technique identifiers are used for reference.
- Built with the help of **Claude Code** (Anthropic) as an AI pair programmer.

All data in this repository is synthetic. IP addresses use reserved documentation ranges and domains use `example.*`; any resemblance to real people or systems is coincidental.

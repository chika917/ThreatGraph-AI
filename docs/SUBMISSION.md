# ThreatGraph AI - Submission Pack

Working notes for the Relate by Neo4j Hackathon submission: screenshot list, demo-video script, Devpost text and the GitHub publication checklist.

**Honesty rule for every asset:** the live Anthropic API integration has **not** been verified (no API credit was available). Any AI answer or report shown must either come from a real API call made later, or be shown with the label *"Demonstration preview - mocked responses, not live Claude output"*.

---

## 1. Screenshots

Captured from the running app on the synthetic demo dataset (Edge, 1440 px wide) and stored in `docs/screenshots/`.

| # | File | Shows | Source |
|---|---|---|---|
| 1 | `01-dashboard.png` | KPIs, reconstructed attack chain, first finding | Real app |
| 2 | `01b-dashboard-findings.png` | Dashboard incl. finding cards (taller) | Real app |
| 3 | `02-attack-graph.png` | Kill-chain graph, `powershell.exe` inspected | Real app |
| 4 | `03-timeline.png` | Attack timeline swim lanes + filters | Real app |
| 5 | `04-detection-evidence.png` | Beaconing finding: why it triggered, entities, evidence | Real app |
| 6 | `05-observed-vs-inferred.png` | "Inferred - not directly observed" tab | Real app |
| 7 | `06-cypher-reproduction.png` | Exact Cypher + read-only re-run result | Real app |
| 8 | `07-ai-assistant-setup.png` | AI page without a key (setup guidance) | Real app |
| 9 | `08-ai-evidence-pack.png` | Evidence retrieved from Relate for Claude | Real app |
| 10 | `09-ai-answer-PREVIEW.png` | AI answer with labelled claims | **Mocked - banner burned in** |
| 11 | `10-incident-report-PREVIEW.png` | Incident report | **Mocked - banner burned in** |

Recommended Devpost gallery order: 1, 3, 4, 6, 5, 7, 9, then 10 and 11 (keep their banners).

If API credit becomes available later, replace 10 and 11 with real captures (AI investigation → "What happened in this attack?", and Incident report → Generate) and remove the PREVIEW files.

---

## 2. Two-minute demo video script

Target length 2:00. Record at 1440×900 or 1920×1080, browser zoom 100%, sidebar open. Start from an empty graph (**Reset demo data** first). Speak at a calm pace; each scene lists what to click and what to say.

| Time | On screen | Narration |
|---|---|---|
| **0:00-0:12** Intro | Title card "ThreatGraph AI - Connecting the dots. Exposing the threats." then the empty dashboard | "An intrusion is never one alert. It's a chain hidden across auth, process, firewall and DNS logs. ThreatGraph AI puts those logs into a Relate graph, so the chain becomes visible." |
| **0:12-0:24** Load the scenario | Click **Load Demo Scenario**; the progress box runs | "One click generates two days of realistic corporate activity with one intrusion hidden inside it, loads two thousand events into an embedded Relate database, and runs six Cypher detection rules - in a few seconds." |
| **0:24-0:40** Dashboard | Scroll slowly: KPIs → attack chain → first findings | "The dashboard reconstructs the attack stage by stage, only from events the findings cite: initial access, execution, command and control, credential access, lateral movement, collection, exfiltration. Six confirmed findings, five critical." |
| **0:40-0:50** Six detections | Click **Detections**; show the table of six | "Each finding comes from a deterministic Cypher rule: password spray, lateral movement, a malicious Office process chain, C2 beaconing, two gigabytes exfiltrated, and the blast radius." |
| **0:50-1:12** Attack graph | **Explore attack graph** → hover the stage headers → click `powershell.exe` → point at the dashed amber edge → double-click `WS-014` | "Here is the attack path straight from the graph: relationships in Relate that are backed by the evidence. Phishing document, PowerShell, the implant, beaconing, the spray from the same workstation's IP, the admin account moving to three servers, and the upload. Red edges are observed in logs. This dashed edge is an inference: network logs never record which process opened a connection, so we never present it as fact. Double-click to pull neighbours from Relate." |
| **1:12-1:27** Timeline | **Timeline** → click the long C2 bar → click a lateral-movement mark | "The timeline shows how it unfolded. Seventy-seven beacon connections collapse into one row. Every mark opens its original log line and links back to the finding and the graph." |
| **1:27-1:42** Evidence behind a detection | **Detections** → select the beaconing finding → *Inferred* tab → *Cypher query* → **Re-run** | "For every finding: why it triggered, the observed evidence, what is only inferred, every supporting event - and the exact Cypher that produced it. Re-run it, read-only, and get the same result. Nothing here is a black box." |
| **1:42-1:55** AI investigation | **AI investigation** → *Evidence supplied to Claude* tab; then cut to `09-ai-answer-PREVIEW.png` and `10-incident-report-PREVIEW.png` with on-screen caption **"Demonstration preview - mocked responses, not live Claude output"** | "The AI assistant is grounded in Relate: this is exactly the evidence it receives. Every claim must cite findings and events, and every ID, host and username is checked against the graph before it's shown. Shown here with mocked responses - bring your own Anthropic key to run it live. It also writes an exportable incident report." |
| **1:55-2:00** Close | Dashboard or title card with repo URL | "ThreatGraph AI. Connecting the dots. Exposing the threats." |

Production notes:

- Keep the mocked-preview caption on screen for the whole AI segment. Do not describe mocked output as Claude's answer.
- If you obtain API credit before recording, you can show a real answer instead; then drop the caption and say nothing about mocks.
- Hide the mouse pointer while narrating over static shots; zoom (not crop) on the graph if text is small.
- Total narration ≈ 300 words, which fits two minutes at a natural pace.

---

## 3. Devpost submission text

### Project title
ThreatGraph AI

### Tagline
Connecting the dots. Exposing the threats.

### Short description
A graph-powered cybersecurity investigation platform that turns raw security logs into a Relate graph, detects a multi-stage intrusion with Cypher, and lets analysts explore the attack path, timeline and evidence, with an AI assistant that must cite verified evidence.

### Full description

**Inspiration.** Real intrusions don't arrive as one alert. A phishing document, an encoded PowerShell command, a beaconing implant, a password spray, an admin account hopping across servers and a 2 GB upload all leave traces in different logs. Analysts spend hours manually joining those traces. We wanted a tool where those joins are the data model.

**What it does.** ThreatGraph AI ingests authentication, process, firewall and DNS logs into a persistent Relate graph. Every log record becomes an event node connected to the users, hosts, IPs, domains and processes it mentions, and entity relationships are derived in Cypher while remembering the events behind them. Six Cypher detection rules then reconstruct the intrusion: password spray followed by success, lateral movement, a malicious Office process chain, C2 beaconing, data exfiltration and blast-radius analysis. Every finding is stored in the graph, linked to its supporting events, and keeps its exact Cypher so it can be re-run.

Analysts investigate through:
- a dashboard with the reconstructed attack chain and "control checks" proving legitimate admin activity isn't flagged;
- an interactive attack graph laid out as a kill chain, where they can inspect any node, expand neighbours from Relate and switch between attack-path, finding and entity views;
- an attack timeline with filters and drill-down to the original log lines;
- a detections view with observed evidence, inferred evidence, supporting events and reproducible Cypher;
- an AI investigation assistant and incident report generator (Markdown/PDF) that answers only from evidence retrieved from Relate and validates every identifier it cites.

**Problem and solution.** The problem is fragmentation: attack evidence is spread across log sources, and AI summaries can sound confident without proof. The solution is a graph where cross-source relationships are explicit and traceable, detections that are reproducible queries rather than opaque scores, a strict separation between what the logs prove and what is inferred, and an AI layer that is forced to cite - and is checked against - the graph.

**Observed vs inferred.** Network logs never say which process opened a connection. When PowerShell's decoded command names the C2 domain and beaconing starts seconds later, ThreatGraph records the command-line reference as *observed* but the process-to-connection link as *inferred*. Inferred links are never written into the graph as relationships; they are drawn dashed and labelled everywhere, including in AI answers and reports.

### How we built it / technologies used
- **Relate 1.6** (embedded openCypher graph database, persistent directory store) via the `relate-db` Python package
- **Python 3.13**, **Streamlit** (multipage UI + custom bidirectional graph component)
- **vis-network** (interactive graph, bundled offline via pyvis), **Plotly** (timeline and charts)
- **Anthropic Python SDK** (Claude API with structured JSON output), **fpdf2** (PDF reports), pandas
- **pytest** + Streamlit AppTest (234 automated tests), Microsoft Edge for manual browser testing

### How we use Relate
- **Persistent embedded store** (`data/graph_db/`) opened in-process - no server to install. A single-writer worker thread owns Relate's one writable connection so the multi-threaded Streamlit UI can use it safely.
- **Ingestion** in one transaction with parameterised `UNWIND … MERGE`, uniqueness constraints and indexes, so loading is idempotent; each event keeps its original raw log line.
- **Derived relationships** (`LOGGED_INTO`, `AUTHENTICATED_TO`, `SPAWNED`, `RAN_ON`, `EXECUTED`, `HAS_IP`, `CONNECTED_TO`, `RESOLVED`, `RESOLVES_TO`) built in Cypher with counts, time spans and the supporting event IDs.
- **Detection in Cypher**: time windows with `datetime`/`duration`, beacon-interval statistics with `stDev` and `percentileCont`, variable-length traversal (`*1..4`) for blast radius, and `EXISTS {}` subqueries in the control checks.
- **Findings in the graph**: `(:Detection)-[:EVIDENCE]->(:Event)` and `-[:AFFECTS]->(entity)`, with the rule's Cypher stored for read-only reproduction.
- **Attack-path reconstruction**: one Cypher query returns the stored relationships supported by the findings' evidence from the start of the attack - the whole chain in tens of milliseconds - and drives the interactive graph, the timeline and the AI evidence pack.

### AI tools used
- **Claude Code** (Anthropic) was our AI pair programmer throughout: architecture, implementation, tests and browser verification.
- **Anthropic Claude API** is integrated into the product as the investigation assistant (default model `claude-opus-5-5`, structured outputs, server-side refusal fallback). It is optional and needs the user's own API key. **The integration is covered by tests with a mocked client; it has not yet been verified against the live API** because no API credit was available during the hackathon. Screens showing AI answers are labelled as mocked previews.

### Challenges we ran into
- **Concurrency with an embedded database.** Relate allows one writable connection per database and its connections are thread-affine, while Streamlit runs each session on its own thread. We built a small store with a dedicated worker thread that owns the connection and serialises all queries.
- **Keeping inference out of the evidence.** It is easy to draw a line from PowerShell to the C2 IP; it is wrong to present it as a fact. We separated observed from inferred links in the data model and every view.
- **Traceability.** Derived relationships had to remember which events produced them, and findings had to store their own Cypher, so any edge or finding can be traced to raw log lines and reproduced.
- **Subtle data bugs.** Python's `ipaddress.is_private` treats documentation ranges as private (which would have hidden the attacker's infrastructure); a `null` in a Cypher `SET +=` silently deletes a property. Both were caught by tests.
- **A readable attack graph.** A generic force layout of 30+ nodes is unreadable on a projector; we built a kill-chain layout with one column per attack stage, ordered by when each stage began.
- **Trustworthy AI output.** We validate every finding ID, event ID, host, IP, domain, process, username and timestamp the model mentions against both the evidence supplied and the graph, downgrading claims that fail.

### Accomplishments we're proud of
- The whole intrusion is reconstructed by Cypher from raw logs, and checked automatically against the generator's answer key.
- Zero false positives on deliberately suspicious-looking legitimate activity and on a benign-only dataset.
- Every finding, edge and AI claim traces to log lines in the graph.
- 234 automated tests; runs on a laptop with `pip install`.

### What we learned
- Graph modelling changes the questions you can ask: "what did this account touch after the compromise?" becomes one traversal instead of a series of searches.
- An embedded graph database makes a serious investigation tool portable - no infrastructure for judges or analysts to stand up.
- Honest uncertainty is a feature: analysts trust a tool more when it says "inferred - verify this" than when it overstates.
- For AI in security, grounding and validation matter more than eloquence.

### What's next for ThreatGraph AI
- Verify and tune the live Claude integration; add streaming answers.
- Parsers for real-world sources (Windows Event Log, Sysmon XML, Zeek, cloud audit logs) and continuous ingestion.
- More detection rules (persistence, privilege escalation, Kerberoasting) and rule authoring in the UI.
- Saved investigations, analyst annotations and case export.
- Multi-user deployment using Relate's Bolt server.

### Built with
`relate` · `cypher` · `python` · `streamlit` · `vis-network` · `plotly` · `anthropic` · `claude` · `pandas` · `fpdf2` · `pytest`

---

## 4. GitHub publication checklist

- [ ] Decide the commit author email (see "Approval needed" in the final report) before pushing.
- [ ] Review and commit the Phase 6 files (`README.md`, `LICENSE`, `.gitignore`, `docs/`).
- [ ] Create a **public** GitHub repository (e.g. `ThreatGraph-AI`) and push `main`.
- [ ] Add topics: **`relate`** (required) and **`relate-neo4j-hackathon`**; suggested extras: `cybersecurity`, `graph-database`, `cypher`, `threat-detection`, `incident-response`, `streamlit`, `claude`.
- [ ] Set the repository description: "Graph-powered cybersecurity investigation on Relate - connecting the dots, exposing the threats."
- [ ] Replace `<your-account>` in the README clone URL.
- [ ] Confirm the README renders (screenshots, the Mermaid diagram).
- [ ] Never commit `.env` (it is git-ignored and contains your key).

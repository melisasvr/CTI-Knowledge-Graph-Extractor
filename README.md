# CTI Knowledge Graph Extractor

An ontology-grounded knowledge graph pipeline for cybersecurity threat intelligence. Raw threat reports, incident logs, or CVE advisories go in; a validated, typed graph of adversaries, tools, vulnerabilities, and infrastructure comes out.

## Overview

| Layer | Technology | Role |
|---|---|---|
| Extraction | Groq LLM via `langchain-groq` | Reads raw text, proposes entities and relationships |
| Ontology enforcement | Pydantic (`schema.py`) | Rejects any entity type, relationship type, or source→target pairing outside the defined schema, e.g., an `IPAddress --USES--> Malware` edge is dropped even though both entity types individually exist |
| Local graph prototyping | NetworkX + PyVis | Fast, in-memory graph construction and interactive visualization no server required |
| Persistent graph store | Neo4j via `langchain_community.graphs.Neo4jGraph` | Durable, queryable storage; idempotent `MERGE`-based loading |
| Natural-language querying | LangChain `GraphCypherQAChain` | Ask questions in plain English, answered via auto-generated Cypher against the live graph |
| Dashboard | Streamlit (`app.py`) | Ties the whole pipeline together in a single interactive UI |

## Project Structure

| File | Purpose |
|---|---|
| `app.py` | Streamlit dashboard: paste text, extract, visualize, push to Neo4j, run Cypher Q&A |
| `schema.py` | Ontology definitions: entity types, relationship types, allowed source→target pairs, Pydantic validation |
| `extractor.py` | Prompts the Groq LLM and parses/validates its JSON output into a `KnowledgeGraphExtraction` |
| `graph_builder.py` | Builds a `networkx.DiGraph` from a validated extraction and renders it as interactive PyVis HTML |
| `neo4j_loader.py` | Loads entities/relationships into Neo4j via idempotent `MERGE`, builds the Cypher Q&A chain |
| `requirements.txt` | Python dependencies install with `pip install -r requirements.txt` before running anything below |
| `sample_input.txt` | Example threat report (ALPHV_BlackCat / LockBit / CVE-2024-21626) used as the dashboard's default text |
| `README.md` | This file |

## Installation

```bash
git clone <this-repo>   # or copy the project files into a directory
cd cti_kg
pip install -r requirements.txt
```

`requirements.txt` (included in this project) pins: `streamlit`, `langchain`, `langchain-core`, `langchain-community`, `langchain-groq`, `neo4j`, `networkx`, `pyvis`, and `pydantic`. Install it before running `app.py` or `extractor.py` — none of the scripts will import successfully without it.

### Credentials

| Requirement | Needed for | Where to get it |
|---|---|---|
| Groq API key | All extraction (required) | https://console.groq.com/keys |
| Neo4j instance | Persistent storage + Cypher Q&A (optional) | Free tier at https://neo4j.com/cloud/aura/ |

The Groq key can be entered directly in the Streamlit sidebar, or set as an environment variable:

```bash
export GROQ_API_KEY="your-key-here"
```

## Running the Dashboard

```bash
streamlit run app.py
```

1. Paste threat report text into the input box (or use the pre-filled sample).
2. Click **Extract Knowledge Graph**. Groq extracts entities and relationships; `schema.py` validates every edge against the ontology, dropping and listing any that violate it.
3. Explore the results across three tabs:
   - **Graph View (NetworkX)** interactive PyVis visualization, color/shape-coded by entity type
   - **Raw JSON** the validated extraction, downloadable
   - **Neo4j + Cypher QA** push the graph to Neo4j and ask natural-language questions over it

## Running Extraction Without Streamlit

```bash
python3 extractor.py
```

Runs the extractor against the built-in sample text and prints the validated JSON output plus any ontology warnings to the console. Useful for quick testing or scripting outside the dashboard.

## Ontology Reference

**Entity types:** `ThreatActor`, `Vulnerability`, `Malware`, `AttackPattern`, `IPAddress`, `Domain`, `SystemAsset`

**Allowed relationships (source → target):**

| Relationship | Valid source | Valid target |
|---|---|---|
| `USES` | ThreatActor | Malware, AttackPattern |
| `TARGETS` | ThreatActor | SystemAsset |
| `ASSOCIATED_WITH` | ThreatActor | IPAddress, Domain |
| `EXPLOITS` | Malware, AttackPattern | Vulnerability |
| `COMMUNICATES_WITH` | Malware | IPAddress, Domain |
| `AFFECTS` | Vulnerability | SystemAsset |

- Any relationship outside this table, including a valid relationship type applied to an invalid entity-type pair, is rejected by `KnowledgeGraphExtraction.validate_edges()` and excluded by `.valid_relationships()`, regardless of how confidently the LLM proposed it.

## Verified Test Cases

The following inputs have been run end-to-end through the pipeline (Groq extraction → ontology validation → NetworkX graph) and confirmed to produce correctly typed entities, correctly directed edges, and appropriate ontology warnings where relevant.

### 1. Single actor, full attack chain
```
On June 12, the threat syndicate ALPHV_BlackCat conducted a series of coordinated attacks targeting enterprise cloud environments. The threat actor utilized T1059.001 - PowerShell to execute encoded scripts on victim networks, ultimately exploiting CVE-2024-21626 to perform container breakout on Linux Kernel host systems. Once host access was established, the group deployed LockBit ransomware to encrypt critical file systems. During exfiltration, the malware established command-and-control communications with the malicious domain update-service-check.com and IP address 198.51.100.42.
```
Result: 7 entities, 9 valid relationships, no ontology warnings. (This is the default sample loaded in the dashboard.)

### 2. Multiple actors sharing infrastructure
```
Security researchers observed two distinct groups, APT41 and FIN7, leveraging shared infrastructure during a campaign in March. APT41 used Cobalt Strike beacons communicating with 45.33.12.90, while FIN7 deployed Carbanak malware that also reached out to the same IP. Both actors were associated with the domain secure-update-portal.net. FIN7 targeted Point-of-Sale Systems in the retail sector, exploiting CVE-2023-4863 to gain initial access through a compromised Chrome rendering component on employee workstations.
```
Result: 8 entities, 11 valid relationships, no ontology warnings. Confirms correct entity deduplication — both actors correctly resolve to the *same* shared IP and domain nodes rather than creating duplicates.

### 3. Privilege escalation via named technique
```
The ransomware group Scattered Spider gained initial access via T1566.004 - Spearphishing Voice, socially engineering an IT helpdesk employee. This technique exploited CVE-2023-29357 to escalate privileges on a Windows Server domain controller. Once inside, the group deployed BlackCat ransomware to encrypt the Finance File Server. Command-and-control traffic was observed reaching out to payload-delivery-net.com and IP address 91.219.238.11.
```
Result: 8 entities, 10 valid relationships, no ontology warnings. Confirms the AttackPattern (not the actor) is correctly linked as the entity that exploits the CVE, and that Vulnerability→SystemAsset (`AFFECTS`) is kept distinct from Actor→SystemAsset (`TARGETS`).

### 4. Sparse input/ontology guardrail test
```
An unnamed actor exploited a flaw in Apache Struts (CVE-2017-5638) to compromise a customer database server. No malware or C2 infrastructure was identified in this incident.
```
Result: 3 entities, 2 valid relationships, **1 ontology warning**. The LLM proposed `ThreatActor --EXPLOITS--> Vulnerability`, which is not a permitted pairing (`EXPLOITS` is only valid from `Malware` or `AttackPattern`). The edge was correctly dropped and surfaced as a warning rather than silently admitted — demonstrating the validation layer catching a plausible-sounding but ontologically invalid claim. `CVE-2017-5638 --AFFECTS--> customer database server` and `unnamed actor --TARGETS--> customer database server` were retained as valid.

If you want the ontology to permit `ThreatActor --EXPLOITS--> Vulnerability` directly (for cases like #4 where no intermediate Malware/AttackPattern is named), add that pairing to `ALLOWED_EDGES` in `schema.py`.

## Neo4j Loading Notes
- `neo4j_loader.py` uses `MERGE`, not `CREATE`, so re-running extraction on an updated version of the same report is idempotent existing nodes and edges are matched rather than duplicated.
- Cypher relationship *types* cannot be parameterized; `load_into_neo4j` groups relationships by type and interpolates the type name directly into the query string. This is safe from injection because the type name is constrained to values from the closed `RelationshipType` enum, never from raw LLM or user text.
- If your Neo4j instance has the APOC plugin installed, set `use_apoc=True` when calling `load_into_neo4j` for dynamic multi-labeling (e.g. `:ThreatActor:Entity`). Otherwise, nodes receive a single `:Entity` label with a `type` property — this is the default and works on Neo4j AuraDB Free, which does not include APOC.
- The default target database name is `neo4j`, matching AuraDB Free's default. If your instance uses Aura Professional or self-hosted Neo4j with a custom database name, pass `database=<your-db-name>` explicitly.

## Contributing
- Contributions are welcome! Here's how to get started:
1. Fork the repository on GitHub
Clone your fork locally
- `git clone https://github.com/your-username/cti-knowledge-graph-extractor`

2. Create a branch for your feature or fix
- `git checkout -b feature/your-feature-name`
3. Make your changes and test them locally
- Commit with a clear message
- `git commit -m "Add: brief description of your change."`

3. Push and open a Pull Request

## License
- This project is licensed under the MIT License.
```
Copyright (c) 2026 Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including, without limitation, the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT, OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

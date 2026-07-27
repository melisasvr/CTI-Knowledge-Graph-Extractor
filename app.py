"""
app.py
------
Streamlit dashboard for the Cybersecurity Knowledge Graph Extractor.

Flow:
  1. Analyst pastes/uploads raw threat-report text.
  2. Groq LLM (via LangChain) extracts entities/relationships under the
     strict ontology defined in schema.py.
  3. Result is rendered as an interactive graph (NetworkX + PyVis).
  4. Optionally, the analyst pushes the graph into Neo4j and asks
     natural-language questions over it (LangChain GraphCypherQAChain).

Run with:
    streamlit run app.py
"""

import json
import streamlit as st
import streamlit.components.v1 as components

from schema import KnowledgeGraphExtraction
from extractor import extract_knowledge_graph
from graph_builder import build_networkx_graph, graph_to_pyvis_html, graph_summary

st.set_page_config(page_title="CTI Knowledge Graph Extractor", layout="wide")

SAMPLE_TEXT = (
    "On June 12, the threat syndicate ALPHV_BlackCat conducted a series of "
    "coordinated attacks targeting enterprise cloud environments. The threat "
    "actor utilized T1059.001 - PowerShell to execute encoded scripts on "
    "victim networks, ultimately exploiting CVE-2024-21626 to perform "
    "container breakout on Linux Kernel host systems. Once host access was "
    "established, the group deployed LockBit ransomware to encrypt critical "
    "file systems. During exfiltration, the malware established "
    "command-and-control communications with the malicious domain "
    "update-service-check.com and IP address 198.51.100.42."
)

if "extraction" not in st.session_state:
    st.session_state.extraction = None
if "warnings" not in st.session_state:
    st.session_state.warnings = []
if "neo4j_graph" not in st.session_state:
    st.session_state.neo4j_graph = None
if "qa_chain" not in st.session_state:
    st.session_state.qa_chain = None

# ---------------------------------------------------------------------------
# Sidebar: credentials / config
# ---------------------------------------------------------------------------
with st.sidebar:
    st.header("⚙️ Configuration")

    groq_api_key = st.text_input("Groq API Key", type="password", value="")
    groq_model = st.selectbox(
        "Groq model",
        ["llama-3.3-70b-versatile", "llama-3.1-8b-instant", "mixtral-8x7b-32768"],
        index=0,
    )

    st.divider()
    st.subheader("Neo4j (optional)")
    neo4j_url = st.text_input("Neo4j URI", value="neo4j+s://<your-instance>.databases.neo4j.io")
    neo4j_user = st.text_input("Neo4j Username", value="neo4j")
    neo4j_password = st.text_input("Neo4j Password", type="password", value="")
    use_apoc = st.checkbox("APOC available on server?", value=False)

    st.divider()
    if st.session_state.extraction:
        st.subheader("📊 Graph Stats")
        g = build_networkx_graph(st.session_state.extraction)
        for k, v in graph_summary(g).items():
            st.caption(f"{k}: {v}")

# ---------------------------------------------------------------------------
# Main: input + extraction
# ---------------------------------------------------------------------------
st.title("🕸️ Cybersecurity Threat Intelligence Knowledge Graph Extractor")
st.caption(
    "Ontology-grounded extraction: ThreatActor, Vulnerability, Malware, "
    "AttackPattern, IPAddress, Domain, SystemAsset — powered by Groq + LangChain."
)

col_input, col_actions = st.columns([3, 1])
with col_input:
    text_input = st.text_area(
        "Paste threat report / incident log / CVE advisory text:",
        value=SAMPLE_TEXT,
        height=200,
    )
with col_actions:
    st.write("")
    st.write("")
    extract_clicked = st.button("🔍 Extract Knowledge Graph", type="primary", use_container_width=True)
    st.button(
        "↺ Load sample text",
        use_container_width=True,
        on_click=lambda: st.session_state.update({"_sample": True}),
    )

if extract_clicked:
    if not groq_api_key:
        st.error("Please provide a Groq API key in the sidebar.")
    elif not text_input.strip():
        st.error("Please paste some report text to analyze.")
    else:
        with st.spinner("Calling Groq LLM and validating against ontology..."):
            try:
                extraction, warnings = extract_knowledge_graph(
                    text_input, groq_api_key=groq_api_key, model=groq_model
                )
                st.session_state.extraction = extraction
                st.session_state.warnings = warnings
                st.success(
                    f"Extracted {len(extraction.entities)} entities and "
                    f"{len(extraction.valid_relationships())} valid relationships."
                )
            except Exception as e:
                st.error(f"Extraction failed: {e}")

# ---------------------------------------------------------------------------
# Results: tabs for Graph View / Raw JSON / Neo4j
# ---------------------------------------------------------------------------
if st.session_state.extraction:
    extraction: KnowledgeGraphExtraction = st.session_state.extraction

    if st.session_state.warnings:
        with st.expander(f"⚠️ {len(st.session_state.warnings)} ontology warning(s) (edges dropped)"):
            for w in st.session_state.warnings:
                st.warning(w)

    tab_graph, tab_json, tab_neo4j = st.tabs(
        ["🕸️ Graph View (NetworkX)", "📄 Raw JSON", "🗄️ Neo4j + Cypher QA"]
    )

    with tab_graph:
        g = build_networkx_graph(extraction)
        html = graph_to_pyvis_html(g)
        components.html(html, height=680, scrolling=True)

        legend_cols = st.columns(7)
        legend = [
            ("ThreatActor", "🔴"), ("Vulnerability", "🟠"), ("Malware", "🟣"),
            ("AttackPattern", "🔵"), ("IPAddress", "🟢"), ("Domain", "🟢"), ("SystemAsset", "⚪"),
        ]
        for col, (label, emoji) in zip(legend_cols, legend):
            col.markdown(f"{emoji} **{label}**")

    with tab_json:
        st.json(json.loads(extraction.model_dump_json()))
        st.download_button(
            "Download extraction.json",
            data=extraction.model_dump_json(indent=2),
            file_name="extraction.json",
            mime="application/json",
        )

    with tab_neo4j:
        st.write(
            "Push the validated graph into Neo4j (idempotent MERGE), then ask "
            "natural-language questions answered by an auto-generated Cypher query."
        )
        push_col, clear_col = st.columns(2)
        with push_col:
            if st.button("⬆️ Push to Neo4j", use_container_width=True):
                if not neo4j_password:
                    st.error("Please provide the Neo4j password in the sidebar.")
                else:
                    with st.spinner("Loading into Neo4j..."):
                        try:
                            from neo4j_loader import load_into_neo4j, build_cypher_qa_chain

                            graph = load_into_neo4j(
                                extraction,
                                url=neo4j_url,
                                username=neo4j_user,
                                password=neo4j_password,
                                use_apoc=use_apoc,
                            )
                            st.session_state.neo4j_graph = graph
                            st.session_state.qa_chain = build_cypher_qa_chain(
                                graph, groq_api_key=groq_api_key, model=groq_model
                            )
                            st.success("Graph pushed to Neo4j successfully.")
                        except Exception as e:
                            st.error(f"Neo4j load failed: {e}")

        with clear_col:
            if st.button("🗑️ Clear Neo4j graph", use_container_width=True):
                if st.session_state.neo4j_graph:
                    from neo4j_loader import clear_graph
                    clear_graph(st.session_state.neo4j_graph)
                    st.info("Cleared all Entity nodes from Neo4j.")
                else:
                    st.warning("No active Neo4j connection yet -- push first.")

        st.divider()
        question = st.text_input(
            "Ask a question about the graph (requires a successful push above):",
            placeholder="Which malware exploited CVE-2024-21626?",
        )
        if st.button("Ask") and question:
            if not st.session_state.qa_chain:
                st.error("Push to Neo4j first to enable Q&A.")
            else:
                with st.spinner("Generating Cypher and querying Neo4j..."):
                    try:
                        result = st.session_state.qa_chain.invoke({"query": question})
                        st.write("**Answer:**", result.get("result", result))
                    except Exception as e:
                        st.error(f"Query failed: {e}")
else:
    st.info("Paste a report above and click **Extract Knowledge Graph** to begin.")
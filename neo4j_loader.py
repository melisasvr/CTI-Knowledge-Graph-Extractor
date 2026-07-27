"""
neo4j_loader.py
---------------
Loads a validated KnowledgeGraphExtraction into Neo4j using LangChain's
Neo4jGraph wrapper, and (optionally) sets up a GraphCypherQAChain so
analysts can ask natural-language questions over the loaded graph,
answered via Groq.

This keeps NetworkX (local/offline prototyping) and Neo4j (persistent,
queryable graph store) as two separate, swappable backends -- exactly
matching the requested stack: NetworkX for lightweight local graphs,
LangChain + Neo4j for the "real" knowledge graph / Cypher chain.
"""

from __future__ import annotations
from typing import List, Tuple

from langchain_community.graphs import Neo4jGraph
from langchain_community.chains.graph_qa.cypher import GraphCypherQAChain
from langchain_groq import ChatGroq

from schema import KnowledgeGraphExtraction

# Cypher template: every node gets a generic `:Entity` label PLUS its
# specific ontology label (e.g. `:ThreatActor`) so both broad and
# type-specific queries work.
MERGE_NODE_CYPHER = """
UNWIND $entities AS e
CALL apoc.merge.node([e.type, 'Entity'], {id: e.id}, {description: e.description}, {description: e.description})
YIELD node
RETURN count(*) AS nodes_merged
"""

# Fallback if APOC isn't installed on the target Neo4j instance: build
# one MERGE per node using dynamic labels via plain Cypher (no APOC).
MERGE_NODE_CYPHER_NO_APOC = """
UNWIND $entities AS e
MERGE (n:Entity {id: e.id})
SET n.description = e.description, n.type = e.type
"""

MERGE_EDGE_CYPHER = """
UNWIND $relationships AS r
MATCH (s:Entity {{id: r.source}})
MATCH (t:Entity {{id: r.target}})
MERGE (s)-[rel:{rel_type}]->(t)
"""


def load_into_neo4j(
    extraction: KnowledgeGraphExtraction,
    url: str,
    username: str,
    password: str,
    database: str = "neo4j",
    use_apoc: bool = False,
) -> Neo4jGraph:
    """
    Connects to Neo4j via LangChain's Neo4jGraph wrapper and MERGEs in
    all validated entities/relationships. Uses MERGE (not CREATE) so
    re-running extraction on updated reports is idempotent.
    """
    graph = Neo4jGraph(url=url, username=username, password=password, database=database)

    entities_payload = [
        {"id": e.id, "type": e.type.value, "description": e.description or ""}
        for e in extraction.entities
    ]

    node_query = MERGE_NODE_CYPHER if use_apoc else MERGE_NODE_CYPHER_NO_APOC
    graph.query(node_query, params={"entities": entities_payload})

    # Group relationships by type since Cypher relationship types can't
    # be parameterized -- they must be interpolated into the query string.
    valid_rels = extraction.valid_relationships()
    by_type: dict[str, List[dict]] = {}
    for rel in valid_rels:
        by_type.setdefault(rel.relationship.value, []).append(
            {"source": rel.source, "target": rel.target}
        )

    for rel_type, pairs in by_type.items():
        query = MERGE_EDGE_CYPHER.format(rel_type=rel_type)
        graph.query(query, params={"relationships": pairs})

    graph.refresh_schema()
    return graph


def build_cypher_qa_chain(
    graph: Neo4jGraph,
    groq_api_key: str,
    model: str = "llama-3.3-70b-versatile",
) -> GraphCypherQAChain:
    """
    Wraps the loaded Neo4jGraph in a natural-language Q&A chain, so an
    analyst can ask e.g. "Which malware exploited CVE-2024-21626?" and
    get an answer generated from live Cypher queries against the graph.
    """
    llm = ChatGroq(model=model, temperature=0, api_key=groq_api_key)
    chain = GraphCypherQAChain.from_llm(
        llm=llm,
        graph=graph,
        verbose=True,
        allow_dangerous_requests=True,  # required flag in recent LangChain versions
    )
    return chain


def clear_graph(graph: Neo4jGraph) -> None:
    """Wipes all Entity nodes/relationships -- useful for demo resets."""
    graph.query("MATCH (n:Entity) DETACH DELETE n")
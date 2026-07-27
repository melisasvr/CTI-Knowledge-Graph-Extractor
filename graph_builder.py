"""
graph_builder.py
----------------
Builds a lightweight local NetworkX graph from a validated
KnowledgeGraphExtraction, and renders it as an interactive PyVis HTML
widget (used by the Streamlit dashboard).
"""

from __future__ import annotations
from typing import Dict
import networkx as nx
from pyvis.network import Network

from schema import KnowledgeGraphExtraction, EntityType

# Distinct colors per entity type so the graph is readable at a glance.
NODE_COLORS: Dict[str, str] = {
    EntityType.THREAT_ACTOR.value: "#e74c3c",   # red
    EntityType.VULNERABILITY.value: "#f39c12",  # orange
    EntityType.MALWARE.value: "#8e44ad",        # purple
    EntityType.ATTACK_PATTERN.value: "#2980b9", # blue
    EntityType.IP_ADDRESS.value: "#16a085",     # teal
    EntityType.DOMAIN.value: "#27ae60",         # green
    EntityType.SYSTEM_ASSET.value: "#7f8c8d",   # gray
}

NODE_SHAPES: Dict[str, str] = {
    EntityType.THREAT_ACTOR.value: "star",
    EntityType.VULNERABILITY.value: "triangle",
    EntityType.MALWARE.value: "diamond",
    EntityType.ATTACK_PATTERN.value: "hexagon",
    EntityType.IP_ADDRESS.value: "dot",
    EntityType.DOMAIN.value: "dot",
    EntityType.SYSTEM_ASSET.value: "square",
}


def build_networkx_graph(extraction: KnowledgeGraphExtraction) -> nx.DiGraph:
    """Builds a directed graph, silently dropping any relationship that
    fails ontology validation (source/target type mismatch or dangling
    reference)."""
    g = nx.DiGraph()

    for entity in extraction.entities:
        g.add_node(
            entity.id,
            type=entity.type.value,
            description=entity.description or "",
        )

    for rel in extraction.valid_relationships():
        g.add_edge(rel.source, rel.target, relationship=rel.relationship.value)

    return g


def graph_to_pyvis_html(g: nx.DiGraph, height: str = "650px") -> str:
    """Renders the NetworkX graph as a self-contained HTML string via PyVis,
    suitable for st.components.v1.html()."""
    net = Network(
        height=height,
        width="100%",
        directed=True,
        bgcolor="#0e1117",
        font_color="white",
        notebook=False,
        cdn_resources="in_line",
    )
    net.barnes_hut(gravity=-3000, central_gravity=0.3, spring_length=150)

    for node_id, attrs in g.nodes(data=True):
        node_type = attrs.get("type", "SystemAsset")
        net.add_node(
            node_id,
            label=node_id,
            title=f"{node_type}: {attrs.get('description', '')}",
            color=NODE_COLORS.get(node_type, "#95a5a6"),
            shape=NODE_SHAPES.get(node_type, "dot"),
            size=22,
        )

    for src, tgt, attrs in g.edges(data=True):
        net.add_edge(src, tgt, label=attrs.get("relationship", ""), arrows="to")

    return net.generate_html()


def graph_summary(g: nx.DiGraph) -> Dict[str, int]:
    """Quick stats block for the dashboard sidebar."""
    type_counts: Dict[str, int] = {}
    for _, attrs in g.nodes(data=True):
        t = attrs.get("type", "Unknown")
        type_counts[t] = type_counts.get(t, 0) + 1
    return {
        "total_nodes": g.number_of_nodes(),
        "total_edges": g.number_of_edges(),
        **{f"count_{k}": v for k, v in type_counts.items()},
    }
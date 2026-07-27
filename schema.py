"""
schema.py
---------
Strict ontology definitions for the Cybersecurity Knowledge Graph Extractor.
These Pydantic models double as:
  1. A structured-output contract for the LLM (via LangChain's
     `with_structured_output` / JSON mode).
  2. A validation layer so anything that doesn't match the allowed
     entity types / relationship types is rejected before it ever
     reaches NetworkX or Neo4j.
"""

from __future__ import annotations
from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# Allowed entity (node) types
# ---------------------------------------------------------------------------
class EntityType(str, Enum):
    THREAT_ACTOR = "ThreatActor"
    VULNERABILITY = "Vulnerability"
    MALWARE = "Malware"
    ATTACK_PATTERN = "AttackPattern"
    IP_ADDRESS = "IPAddress"
    DOMAIN = "Domain"
    SYSTEM_ASSET = "SystemAsset"


# ---------------------------------------------------------------------------
# Allowed relationship (edge) types
# ---------------------------------------------------------------------------
class RelationshipType(str, Enum):
    USES = "USES"
    TARGETS = "TARGETS"
    ASSOCIATED_WITH = "ASSOCIATED_WITH"
    EXPLOITS = "EXPLOITS"
    COMMUNICATES_WITH = "COMMUNICATES_WITH"
    AFFECTS = "AFFECTS"


# Enforces "which source type can point at which target type via which edge"
# so a malformed / hallucinated edge (e.g. IPAddress --USES--> Malware) is
# rejected even if the LLM produces valid enum values individually.
ALLOWED_EDGES = {
    RelationshipType.USES: {
        EntityType.THREAT_ACTOR: {EntityType.MALWARE, EntityType.ATTACK_PATTERN}
    },
    RelationshipType.TARGETS: {
        EntityType.THREAT_ACTOR: {EntityType.SYSTEM_ASSET}
    },
    RelationshipType.ASSOCIATED_WITH: {
        EntityType.THREAT_ACTOR: {EntityType.IP_ADDRESS, EntityType.DOMAIN}
    },
    RelationshipType.EXPLOITS: {
        EntityType.MALWARE: {EntityType.VULNERABILITY},
        EntityType.ATTACK_PATTERN: {EntityType.VULNERABILITY},
    },
    RelationshipType.COMMUNICATES_WITH: {
        EntityType.MALWARE: {EntityType.IP_ADDRESS, EntityType.DOMAIN}
    },
    RelationshipType.AFFECTS: {
        EntityType.VULNERABILITY: {EntityType.SYSTEM_ASSET}
    },
}


class Entity(BaseModel):
    id: str = Field(..., description="Normalized, unique entity identifier")
    type: EntityType
    description: Optional[str] = ""

    @field_validator("id")
    @classmethod
    def normalize_id(cls, v: str) -> str:
        v = v.strip()
        upper_prefixes = ("CVE-", "T10", "T1")
        if v.upper().startswith("CVE-"):
            return v.upper()
        if v.upper().startswith("T") and v[1:2].isdigit():
            return v  # keep MITRE ID casing/format as given (e.g. "T1059.001")
        return v


class Relationship(BaseModel):
    source: str
    relationship: RelationshipType
    target: str


class KnowledgeGraphExtraction(BaseModel):
    entities: List[Entity]
    relationships: List[Relationship]

    def validate_edges(self) -> List[str]:
        """Return a list of human-readable warnings for any relationship
        that violates the ontology's allowed source/target type pairing.
        Invalid relationships are NOT silently kept -- callers should drop
        them (see graph_builder.build_networkx_graph)."""
        warnings = []
        type_map = {e.id: e.type for e in self.entities}
        for rel in self.relationships:
            src_type = type_map.get(rel.source)
            tgt_type = type_map.get(rel.target)
            if src_type is None or tgt_type is None:
                warnings.append(
                    f"Dropped edge {rel.source} --{rel.relationship}--> {rel.target}: "
                    f"unknown endpoint (not declared in entities list)."
                )
                continue
            allowed_targets = ALLOWED_EDGES.get(rel.relationship, {}).get(src_type, set())
            if tgt_type not in allowed_targets:
                warnings.append(
                    f"Dropped edge {rel.source}({src_type.value}) --{rel.relationship.value}--> "
                    f"{rel.target}({tgt_type.value}): not permitted by ontology."
                )

        return warnings

    def valid_relationships(self) -> List[Relationship]:
        type_map = {e.id: e.type for e in self.entities}
        valid = []
        for rel in self.relationships:
            src_type = type_map.get(rel.source)
            tgt_type = type_map.get(rel.target)
            if src_type is None or tgt_type is None:
                continue
            allowed_targets = ALLOWED_EDGES.get(rel.relationship, {}).get(src_type, set())
            if tgt_type in allowed_targets:
                valid.append(rel)
        return valid
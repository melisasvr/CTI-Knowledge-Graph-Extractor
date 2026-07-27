"""
extractor.py
------------
Takes raw threat-report text and returns a validated KnowledgeGraphExtraction
using Groq's LLMs through LangChain.

Usage:
    from extractor import extract_knowledge_graph
    result, warnings = extract_knowledge_graph(text, groq_api_key="...")
"""

from __future__ import annotations
import json
import os
from typing import Tuple, List

from langchain_groq import ChatGroq
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from pydantic import ValidationError

from schema import KnowledgeGraphExtraction

SYSTEM_PROMPT = """You are an expert AI Threat Intelligence Specialist and Knowledge Graph Architect.
Extract entities and relationships from cybersecurity text into a STRICT ontology.

Entity Types (use EXACTLY these strings for "type"):
- ThreatActor
- Vulnerability
- Malware
- AttackPattern
- IPAddress
- Domain
- SystemAsset

Relationship Types (use EXACTLY these strings for "relationship"):
- USES            (ThreatActor -> Malware | AttackPattern)
- TARGETS         (ThreatActor -> SystemAsset)
- ASSOCIATED_WITH (ThreatActor -> IPAddress | Domain)
- EXPLOITS        (Malware | AttackPattern -> Vulnerability)
- COMMUNICATES_WITH (Malware -> IPAddress | Domain)
- AFFECTS         (Vulnerability -> SystemAsset)

Rules:
1. Only use the entity/relationship types listed above. Never invent new ones.
2. Normalize CVE IDs to upper-case (e.g. CVE-2024-21626).
3. Keep MITRE ATT&CK IDs as given, e.g. "T1059.001 - PowerShell".
4. Only extract relationships explicitly stated or directly implied by the text.
5. Every "source" and "target" in relationships MUST correspond to an "id" in the entities list.
6. Respond with ONLY valid JSON, no markdown fences, no commentary, matching this exact shape:

{{
  "entities": [
    {{"id": "...", "type": "...", "description": "..."}}
  ],
  "relationships": [
    {{"source": "...", "relationship": "...", "target": "..."}}
  ]
}}
"""

USER_PROMPT = "INPUT TEXT:\n{text}\n\nReturn ONLY the JSON object described above."


def _strip_code_fences(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith("```"):
        raw = raw.split("```", 2)
        # after split: ['', 'json\n{...}\n', ''] roughly
        raw = raw[1]
        if raw.lstrip().startswith("json"):
            raw = raw.lstrip()[4:]
    return raw.strip()


def extract_knowledge_graph(
    text: str,
    groq_api_key: str | None = None,
    model: str = "llama-3.3-70b-versatile",
    temperature: float = 0.0,
) -> Tuple[KnowledgeGraphExtraction, List[str]]:
    """
    Calls Groq (via LangChain's ChatGroq) to extract a schema-validated
    knowledge graph from raw text.

    Returns:
        (extraction, warnings) where `extraction` only contains entities
        that parsed successfully, and `warnings` lists any ontology
        violations (e.g. edges connecting disallowed type pairs) that were
        dropped during validation.
    """
    api_key = groq_api_key or os.environ.get("GROQ_API_KEY")
    if not api_key:
        raise ValueError(
            "No Groq API key provided. Pass groq_api_key= or set GROQ_API_KEY env var."
        )

    llm = ChatGroq(
        model=model,
        temperature=temperature,
        api_key=api_key,
    )

    prompt = ChatPromptTemplate.from_messages(
        [("system", SYSTEM_PROMPT), ("user", USER_PROMPT)]
    )
    chain = prompt | llm | StrOutputParser()

    raw_output = chain.invoke({"text": text})
    cleaned = _strip_code_fences(raw_output)

    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError as e:
        raise ValueError(
            f"LLM did not return valid JSON. Raw output was:\n{raw_output}"
        ) from e

    try:
        extraction = KnowledgeGraphExtraction(**data)
    except ValidationError as e:
        raise ValueError(f"LLM output failed ontology validation:\n{e}") from e

    warnings = extraction.validate_edges()
    return extraction, warnings


if __name__ == "__main__":
    sample = (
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
    ext, warns = extract_knowledge_graph(sample)
    print(ext.model_dump_json(indent=2))
    print("WARNINGS:", warns)
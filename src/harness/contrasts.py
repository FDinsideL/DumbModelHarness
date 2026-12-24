"""Project explicit owner-selected contrast links onto existing observations.

This module never calls a runner, infers a neighbor, or creates an expectation.
"""
from . import verify


def paired_rows(contract, proof):
    rows = {row["id"]: row for row in proof["cases"]}
    different = proof["binding"]["candidate"] != proof["binding"]["base"]
    result = []
    for source, case in contract.preserve_contrasts:
        row = rows.get(case, {})
        original = bool(row.get("base_observation") and row.get("reference_facets_digest"))
        observed = bool(row.get("candidate_observation"))
        state = (row["verdict"].lower() if observed else
                 "unknown" if different and original and row.get("verdict") == "UNKNOWN" else "not_measured")
        result.append({"source_id": source, "case_id": case,
                       "original_state": "pass" if original else "unknown",
                       "candidate_state": state})
    return result


def report(verification, contract):
    proof = verification.to_dict()
    if getattr(contract, "preserve_contrasts", ()):
        proof["coverage"]["preserve_contrasts"] = paired_rows(contract, proof)
        del proof["evidence_id"]
        proof["evidence_id"] = verify._hash(proof)
    return proof

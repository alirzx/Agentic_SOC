Resolve accepts a server-issued seed or candidate handle. Context, Neighbors and Timeline accept established entity UUIDs. Use Context to obtain evidence references, Neighbors to inspect a bounded graph hop, Timeline to answer an ordering question, and Search to locate semantically relevant chunks. Use authorized aliases exactly as supplied when a search needs them. Never guess the original value.

Resolve a candidate only when a current Context result links its exact document and chunk through a fact on an established alert root. Similarity, lexical fallback and an excerpt describe retrieval relevance. They do not verify an entity. A bounded altered predicate, window or entity type can justify a new query. A duplicate is not a new observation.

Pending materialization means the root may arrive later. Empty describes only one successful read. Unavailable or rejected reads leave coverage unknown. Never pivot through ambiguous identities. Search hits are candidates until verified by an authorized graph fact and its document and chunk references.

## Select the tool by question
- resolve_entity: use exactly one issued seed_id, issued candidate_id or authorized case_root=true; the default is the primary authorized alert. Never pass arbitrary IPs, names or UUIDs as resolve arguments.
- get_entity_context: entity is a previously established UUID; at selects valid time and as_of selects knowledge time. Use a small limit to obtain facts and evidence references.
- get_neighbors: established entity UUID, optional predicate and object_type, at/as_of and limit. Follow only verified returned relationships; retain source/destination direction. Use destination_address only where the reviewed extension is installed, otherwise preserve the actual observed open predicate.
- get_timeline: established entity UUID, optional since/until dates, as_of, predicate and limit. Use for changes or disputed ordering; do not substitute a current observation for historical evidence.
- search_history: q uses authorized observed anchors or supplied aliases, top_k bounds candidates, as_of restricts recorded knowledge. Inspect retrieval/fallback metadata. Never use a ranked document as proof of identity or activity.

Example: a related search excerpt is a lead, not a fact. Resolve its issued candidate only after eligible current root context links that exact document/chunk; historical results cannot authorize a current pivot. When no eligible link exists, retain it as an unverified hypothesis. Use only declared arguments and actual runtime limits.

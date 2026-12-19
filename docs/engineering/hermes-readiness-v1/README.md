# Agentic SOC runtime audit and Hermes migration readiness

Audit date: 2026-12-19 (Asia/Tehran). Source baseline: `4d0c47274e07c3fde88193ea698eb90ff3c6606e`. Personal and upstream main were verified at that SHA before branching. The audit branch is `audit/agent-runtime-hermes-readiness-v1`.

## Reading guide

- [Current architecture and execution entry points](architecture.md)
- [Agent inventory and migration boundaries](agents.md)
- [Invocation, context, memory and configuration](execution.md)
- [Privacy, knowledge, and tool compatibility](contracts.md)
- [Hermes qualification, priorities and estimate](qualification.md)
- [Validation and minor patch](validation.md)
- [Source index](source-index.md) — line-linked AST call candidates, prompt literal measurements and route inventory.

The evidence comes from tracked source, existing engineering documentation, Graphify navigation and synthetic local tests. Source defaults are distinct from effective deployment configuration. Server 55, production data, provider calls, and sibling repository runtime state were outside this qualification. The repository includes several overlapping generations of investigation code, so counting only the formal registry would understate the migration surface.

**Eight registered agents** in the versioned registry, plus separate operational workflows and optional evaluation entry points. The source index identifies 44 Python service/package invocation candidates, including wrapper internals, graph execution calls, diagnostic code and an injectable judge. The index also identifies the separate TypeScript lite CLI model path. These counts describe static call sites rather than executed remote requests.

SOC owns agent definitions, workflow decisions, authorization, privacy, memory, knowledge, evidence, validation and durable state. The proposed Hermes engine would execute narrowly authorized inference and bounded agent steps. The qualification matrix records hypotheses for a later pinned Hermes research phase. This sprint contains no Hermes implementation or deployment changes.

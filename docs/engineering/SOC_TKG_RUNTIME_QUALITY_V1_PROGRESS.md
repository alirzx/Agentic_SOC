# SOC and TKG runtime quality checkpoint

Updated December 7, 2026, Tehran.

Both development branches are `fix/soc-tkg-runtime-quality-v1`. SOC main starts at `cfc1a5a2` and its resumed development checkpoint was `a9399b2e`. TKG main starts at `1f93db7` and its resumed development checkpoint was `79eb9fd`. Current implementation checkpoints include TKG `8f7b187` and SOC `cb885392`, `72bfd292`, `aeaca1a5`, and `b60e2553`. Subsequent documentation and test commits are listed by Git history. Initial main and development heads matched on local, personal and origin. No stash or unrelated changes were detected. The untracked SOC migration 103 was preserved, tested and committed.

- Verified asserted-input inference generations, rollback and failure cooldown on native PostgreSQL 16 with pgvector. The work touched TKG migration 10010, the scheduled worker, the reasoning store and its integration test.
- Verified new automatic Projection V3, compatibility for V1 and V2, and the adjacent TKG adapter. Migration 103 applied in the complete SOC migration chain. Investigated historical 500 and 422 through read-only diagnosis with explicit scope.
- Reproduced all six Investigator failures, retained the SIEM execution stage, mocked its provider, and verified monotonic progress, successful and failed execution, timeout, cancellation and single finalization. Report guardrails distinguish institutional-memory similarity from TKG retrieval availability.
- Source-level waves executed on 10, 100, 500, 1,000 and 5,000 synthetic alerts. This checkpoint covers projection and canonical normalization. HTTP admission, isolated materialization, reconciliation and search visibility at that scale remain open.
- Existing deferred-job policy, model telemetry, deduplication, and queue fairness from the resumed branch were preserved. See the work package register for independently qualified and pending items.

Disposable local Docker resources created for this checkpoint were `soorin-runtime-v2-pg` and `soorin-runtime-v2-vector`, on loopback ports 55436 and 55437 with tmpfs. Existing local stacks and their persistent data were outside those fixtures. No production connection or deployment occurred.

The first GitHub run for 10010 exposed the backup manifest schema-version guard. The CLI schema count was raised to 111 with its runbook entry. Temporary test resources were used for migrations and regression tests only. Peak observed swap usage reached roughly 4 GiB of 4 GiB while local tests and compilation were active. A simultaneous isolated app, model image build and HTTP-to-search 5K run remains unqualified. The work package register records the remaining phases and prerequisites.

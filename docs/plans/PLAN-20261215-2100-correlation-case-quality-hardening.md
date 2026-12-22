# Correlation Case Quality Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Improve correlation and rebuild Case quality by removing cold-start state, blocking ambient identity-only merges, unifying active/rebuild decisions, correcting themes/titles, and hardening merge/TKG scoring.

**Architecture:** PostgreSQL remains authority for Case and alert ownership. `services/correlation` remains the calculator and automatic correlator; the API remains the canonical Case writer. This plan adds one typed evidence-family policy per service boundary, with a test-only parity gate, and rewrites the uncommitted pre-production migration chain `096`-`115` directly instead of adding a compensating `116` migration.

**Tech Stack:** Python 3.11/3.13, FastAPI, asyncpg, PostgreSQL, Pydantic, pytest, Next.js/React/TypeScript, Vitest.

**Specs:**
- `docs/ahmadi/case-review/default-tenant-correlation-review-and-remediation.md`
- `docs/ahmadi/case-review/agenticnotable-merge-pair-review.md`
- `docs/architecture/correlation-engine.md`

## Global Constraints

- Tenant isolation is mandatory in every SQL query and every merge/correlation decision.
- `alerts.case_id` and `aisoc_cases.alert_ids` must remain exactly consistent; Case projection tables are derived only.
- `correlation_observations`, `correlation_decisions`, `correlation_reassessment_queue`, and `correlation_observation_token_index` remain tenant-scoped ledger structures.
- Do not use preset IDs, preset names, ground-truth labels, or test dataset names in production code or production scoring.
- Do not edit `aisoc_schema_migrations` ledger rows manually. The current local ledger records the old uncommitted chain; validate the rewritten chain on a fresh database.
- Production has not applied migrations 096-115, so the source migrations may be consolidated before the first production commit.
- Do not restart or relaunch application services as routine validation follow-up.
- Preserve existing test style and run narrow pytest/Vitest commands only unless a task explicitly requires a broader suite.
- The live 80/67.5 merge findings are synthetic/local evidence and must not be presented as production benchmark metrics.

---

## Phase 0: Verified Current State

Live migration state verified from `aisoc_schema_migrations`:

- `096_correlation_rule_catalog.sql`
- `097_correlation_rule_catalog_seed.sql`
- `098_mitre_catalog.sql`
- `099_mitre_catalog_seed.sql`
- `100_correlation_dedup_hardening.sql`
- `101_correlation_evidence_and_search_windows.sql`
- `102_correlation_worker_status.sql`
- `103_case_merge_split.sql`
- `104_tkg_correlation_scope.sql`
- `105_case_entity_projection.sql`
- `106_case_entity_rebuild_queue_distinct.sql`
- `107_case_observation_trigger_guards.sql`
- `108_splunk_rule_context.sql`
- `109_connector_delete_hardening.sql`
- `110_correlation_streaming_reassessment.sql`
- `111_correlation_worker_runtime_config.sql`
- `112_tenant_correlation_rebuild.sql`
- `113_tenant_correlation_rebuild_hardening.sql`
- `114_correlation_rebuild_indexes.sql`
- `115_cases_list_sort_indexes.sql`

All 20 migration names are present in the current local development ledger, while the files 096-115 remain untracked in git. The current local ledger is evidence of the old chain only; it is not used as proof for the rewritten source chain. Every schema assertion in this plan must pass on a newly created database.

Relevant live table families:

- Rule/catalog: `correlation_rule_catalog`, `correlation_rule_identity_maps`, `correlation_rule_resolution_audits`, `correlation_rule_roles`, `mitre_*`.
- Observation/scoring: `correlation_observations`, `correlation_observation_token_index`, `correlation_decisions`, `correlation_reassessment_queue`.
- Worker/status: `correlation_worker_status`, `correlation_tenant_status`.
- Rebuild: `correlation_rebuild_jobs`, `correlation_rebuild_items`, `correlation_rebuild_phases`, `correlation_rebuild_archives`, `correlation_rebuild_alert_snapshots`, `correlation_tenant_controls`, `correlation_tenant_baselines`, `correlation_baseline_frequency`, `correlation_ambient_defaults`, `correlation_human_constraints`, `correlation_human_constraint_groups`, `correlation_human_constraint_group_members`.
- Merge/split: `case_merges`, `case_splits`, `case_merge_dismissals`, `case_merge_evidence`, `case_tkg_evaluations`.
- Case projection: `case_observation_members`, `case_entity_rebuild_queue`, `case_entities`, `case_entity_alerts`, `case_entity_observations`.
- Authority tables: `alerts`, `aisoc_cases`, `aisoc_case_comments`, `aisoc_case_tasks`.

Current live proof facts:

- AgenticNotable merge history: 0 active merge rows.
- AgenticNotable active merge dismissals: 0.
- Default baseline: 1 cold rebuild baseline row, 0 ambient defaults, 0 baseline-frequency rows.
- Live AgenticNotable 80 pairs:
  - `478f9e94-412c-46d6-8404-a47f896e39ba` -> `81097231-7865-4a49-894a-5ff61ce07ffd`
  - `9383a6da-d89f-4c4c-a6c9-9fecfda4d220` -> `ecd24e0b-6286-4aae-9bc7-e26c1b75f788`
  - `a927398c-4b4b-4677-be4f-caa280964bbc` -> `ff47d66e-f5f3-4123-a159-2bba11298a5e`
  - `e3fb09bc-efdd-4940-8498-ae2150801895` -> `bf8bedb9-cb5b-4d8d-82d7-01f3eda87161`
- Live host/process pair: `6e79b60b-0abc-4f3c-9d5f-96cd1490c88b` -> `c4c247e2-840e-4bbc-987e-dab96e54ad61`, score 67.5.

Baseline test results:

- Correlation narrow suite: 14 tests passed.
- API merge/rebuild suite: 20 tests passed.
- MergeTab Vitest suite: 3 tests passed, 2 tests failed before this plan.

---

## Task 1: Consolidate Existing Ambient-Identity Policy in the Scoring Core

**Files:**
- Modify: `services/correlation/app/_vendor/correlation_core.py`
- Modify: `services/api/app/_vendor/correlation_core.py`
- Create: `scripts/sync_vendored_correlation_core.py`
- Modify: `services/correlation/app/normalizer/extract_keys.py`
- Modify: `services/correlation/app/services/scoring.py`
- Modify: `services/correlation/app/services/active_case_candidates.py`
- Modify: `services/correlation/app/services/case_entity_projection.py`
- Modify: `services/api/app/services/dedup/alert_identity.py`
- Modify: `services/api/app/services/candidate_discovery.py`
- Modify: `services/api/app/services/case_merge/candidates.py`
- Modify: `services/api/app/services/case_merge/assessment.py`
- Test: `services/correlation/tests/test_extract_keys.py`
- Test: `services/correlation/tests/test_shared_scoring_core.py`
- Test: `services/correlation/tests/test_active_case_candidates.py`
- Test: `services/correlation/tests/test_case_entity_projection.py`
- Test: `services/api/tests/test_case_merge_assessment_outcomes.py`
- Test: `services/api/tests/test_correlation_core_parity.py`
- Test: `services/api/tests/test_correlation_identity_policy_parity.py`

**Existing definitions that must be reused, moved, or extended rather than duplicated:**

- `SYSTEM_SIDS` in `services/correlation/app/normalizer/extract_keys.py` already owns system SID values. Move it into the pure scoring core and re-export it from `extract_keys.py` for compatibility.
- `_AMBIENT_USERS` in `services/api/app/services/dedup/alert_identity.py` already owns part of the API account list. Remove this private set and call `is_ambient_account()` from the API vendored core.
- `_GENERIC_TKG_ENTITY_VALUES` is a generic graph-value filter. Keep its non-account values and call the account policy separately.
- `AMBIENT_KINDS` remains a weak token-kind set; it is not repurposed into an account-value set.
- `PLACEHOLDERS` remains in `extract_keys.py`; raw placeholder filtering still precedes account classification.

**Canonical pure-core additions:**

```python
SYSTEM_SIDS: frozenset[str]
AMBIENT_USER_IDENTITIES: frozenset[str]


def normalize_account_identity(value: str) -> str:
    """Normalize UPN/down-level/system accounts to their comparable name."""


def account_evidence_state(value: str) -> Literal["ambient", "machine", "ordinary"]:
    """Return policy state without assigning a correlation score."""


def is_ambient_account(value: str) -> bool:
    """Return true when account_evidence_state(value) is ambient."""
```

`AMBIENT_USER_IDENTITIES` contains `administrator`, `admin`, `root`, `system`, `local system`, `local service`, `network service`, `localsystem`, `localservice`, `networkservice`, `anonymous`, and `guest`. `SYSTEM_SIDS` is a distinct SID-only set.

`normalize_account_identity()` performs the transformations currently repeated in UPN alias and scoring code: trim, casefold, remove `DOMAIN\\`, remove `@domain`, and collapse surrounding whitespace. `account_evidence_state()` checks `AMBIENT_USER_IDENTITIES` and `SYSTEM_SIDS`, returns `machine` for an account ending in `$`, otherwise returns `ordinary`.

`extract_keys.py` re-exports `SYSTEM_SIDS`, preserving callers that already import it there. Do not create `AMBIENT_ACCOUNT_NAMES`, `account_policy.py`, or a second API account-policy module.

`services/correlation/app/_vendor/correlation_core.py` is the source copy. `scripts/sync_vendored_correlation_core.py` copies it to `services/api/app/_vendor/correlation_core.py` and supports `--check`; the parity test prevents drift without creating a production import across service boundaries.

**Evidence-family contract:**

```python
class EvidenceFamily(StrEnum):
    ASSET = "asset"
    IDENTITY = "identity"
    PROCESS = "process"
    NETWORK = "network"
    TECHNIQUE = "technique"


@dataclass(frozen=True)
class EvidenceFamilyResult:
    family_weights: Mapping[EvidenceFamily, int]
    ambient_tokens: tuple[str, ...]
    supporting_tokens: tuple[str, ...]
    unresolved_tokens: tuple[str, ...]

    @property
    def positive_family_count(self) -> int:
        return sum(1 for weight in self.family_weights.values() if weight > 0)

    @property
    def positive_families(self) -> tuple[EvidenceFamily, ...]:
        return tuple(
            family for family, weight in self.family_weights.items() if weight > 0
        )


def classify_evidence_families(
    shared_tokens: Sequence[str],
    *,
    token_weights: Mapping[str, int] | None = None,
    resolved_asset_tokens: AbstractSet[str] = frozenset(),
) -> EvidenceFamilyResult:
    """Classify weighted tokens without assigning Case identity or score."""
```

Family mapping:

- `host`, `domain` -> ASSET.
- `user` -> IDENTITY only when not ambient.
- `process_guid`, `hash`, `file`, `registry`, `command` -> PROCESS weight 2/3.
- `process`, `process_name` -> PROCESS weight 1; never sufficient alone for STRONG.
- `url`, public IP, and resolved private IP -> NETWORK weight 1/2.
- unresolved private IP -> no positive NETWORK weight and records the token in `unresolved_tokens`.
- Technique/tactic/kill-chain evidence is supplied separately by the caller and classified as TECHNIQUE; it is not inferred from token prefixes that do not exist in observation token storage.

- [ ] **Step 1: Write failing policy and parity tests**

```python
def test_correlation_account_policy_reuses_system_sids():
    assert account_evidence_state("S-1-5-18") == "ambient"


def test_account_aliases_share_one_ambient_identity():
    assert normalize_account_identity(r"DOMAIN\Administrator") == "administrator"
    assert normalize_account_identity("Administrator@domain.example") == "administrator"
    assert is_ambient_account("Administrator@domain.example") is True


def test_host_plus_administrator_has_only_one_positive_family():
    result = classify_evidence_families(
        ("host:win-dc-974", "user:administrator"),
        token_weights={"host:win-dc-974": 2, "user:administrator": 1},
    )
    assert result.positive_families == (EvidenceFamily.ASSET,)
    assert result.positive_family_count == 1


def test_private_ip_without_resolution_is_not_positive():
    result = classify_evidence_families(
        ("ip:192.168.12.46",), token_weights={"ip:192.168.12.46": 2}
    )
    assert EvidenceFamily.NETWORK not in result.positive_families
    assert result.unresolved_tokens == ("ip:192.168.12.46",)


def test_process_guid_has_stronger_process_weight_than_process_name():
    guid = classify_evidence_families(
        ("process_guid:host|abc",), token_weights={"process_guid:host|abc": 3}
    )
    name = classify_evidence_families(
        ("process:powershell.exe",), token_weights={"process:powershell.exe": 2}
    )
    assert guid.family_weights[EvidenceFamily.PROCESS] > name.family_weights[EvidenceFamily.PROCESS]
```

Add an API test that verifies the two vendored core files are byte-identical and that both return the same account policy and family result for UPN, down-level, SID, machine, ambient, and ordinary accounts.

- [ ] **Step 2: Verify the tests fail before implementation**

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\correlation'
poetry run pytest tests/test_extract_keys.py tests/test_shared_scoring_core.py tests/test_active_case_candidates.py tests/test_case_entity_projection.py -q
Pop-Location
Push-Location 'd:\Programming\Agentic_SOC\services\api'
poetry run pytest tests/test_correlation_core_parity.py tests/test_correlation_identity_policy_parity.py tests/test_case_merge_assessment_outcomes.py -q
Pop-Location
```

Expected: FAIL because the pure-core helpers and sync/check script do not yet exist.

- [ ] **Step 3: Move, not copy, existing account policy values**

- Move `SYSTEM_SIDS` from `extract_keys.py` into the canonical pure core; re-export it from `extract_keys.py` for compatibility.
- Remove `_AMBIENT_USERS` from `dedup/alert_identity.py`; call the pure core's `is_ambient_account()` instead.
- Keep `AMBIENT_KINDS` as the weak-token-kind set, not an account-value list.
- Do not expand `_GENERIC_TKG_ENTITY_VALUES` as a substitute for account policy; `graph_evidence_entities()` calls `is_ambient_account()`.

- [ ] **Step 4: Implement and synchronize the pure-core policy**

Implement the helpers and family classification in `services/correlation/app/_vendor/correlation_core.py`, then run:

```powershell
Push-Location 'd:\Programming\Agentic_SOC'
python scripts/sync_vendored_correlation_core.py
Pop-Location
```

Update `extract_keys.py`, correlation scoring, active-case scoring, Case entity projection, candidate discovery, API dedup, merge scoring, and TKG graph filtering to consume the pure-core policy. Replace local UPN/down-level splitting in `correlation_core.alias_group()`, `services/correlation/app/services/scoring.py::_alias_group()`, and `services/api/app/services/candidate_discovery.py::_alias_group()` with `normalize_account_identity()`. Use the same helper in `case_entity_projection.py::_normalize()` for `user` rows so database candidate indexes and in-memory scorers compare identical values.

- [ ] **Step 5: Re-run policy, parity, and focused tests**

```powershell
Push-Location 'd:\Programming\Agentic_SOC'
python scripts/sync_vendored_correlation_core.py --check
Pop-Location
Push-Location 'd:\Programming\Agentic_SOC\services\correlation'
poetry run pytest tests/test_extract_keys.py tests/test_shared_scoring_core.py tests/test_active_case_candidates.py tests/test_case_entity_projection.py -q
Pop-Location
Push-Location 'd:\Programming\Agentic_SOC\services\api'
poetry run pytest tests/test_correlation_core_parity.py tests/test_correlation_identity_policy_parity.py tests/test_case_merge_assessment_outcomes.py -q
Pop-Location
```

Expected: PASS.

---

## Task 2: Enforce Evidence Families in Pair Scoring and Active-Case Attachment

**Files:**
- Modify: `services/correlation/app/services/scoring.py`
- Modify: `services/correlation/app/_vendor/correlation_core.py`
- Modify: `services/correlation/app/services/active_case_candidates.py`
- Modify: `services/correlation/app/services/engine.py`
- Test: `services/correlation/tests/test_active_case_candidates.py`
- Test: `services/correlation/tests/test_scoring.py`
- Test: `services/correlation/tests/test_streaming_replay.py`

**Controlling path:**

Normal components use `app._vendor.correlation_core` through `services/correlation/app/services/scoring.py`. Rebuild and streaming both call this path. Changing only `active_case_candidates.py` is insufficient because the rebuild/component lane would retain the old pair behavior.

- [ ] **Step 1: Write failing pair and attachment tests**

```python
def test_host_plus_ambient_user_pair_is_vetoed():
    pair = score_pair(observation(host="srv1", user="administrator"), observation(host="srv1", user="administrator"))
    assert pair.veto == "asset_ambient_identity_only"


def test_unresolved_private_ip_only_pair_is_vetoed():
    pair = score_pair(observation(ip="192.168.12.46"), observation(ip="192.168.12.46"))
    assert pair.veto == "unresolved_private_ip_only"


def test_process_guid_plus_host_can_pass():
    pair = score_pair(observation(host="srv1", process_guid="a"), observation(host="srv1", process_guid="a"))
    assert pair.veto is None
    assert pair.total >= settings.theta
```

- [ ] **Step 2: Add family veto at the core pair boundary**

Extend the public `score_pair()` signature with `resolved_asset_tokens: AbstractSet[str] = frozenset()`. `score_pair` still delegates raw L1/L2/L3 arithmetic to `_core_score_pair`, then computes the family result from the same token weights and the explicit resolved-asset set. Before returning, it applies:

```python
from dataclasses import replace

if result.veto is None and family_result.positive_family_count < 2:
    reason = (
        "asset_ambient_identity_only"
        if EvidenceFamily.ASSET in family_result.positive_families
        and family_result.ambient_tokens
        else "insufficient_evidence_families"
    )
    result = replace(result, veto=reason, vetoed_by=family_result.ambient_tokens)
```

Unresolved private IP-only evidence receives the explicit `unresolved_private_ip_only` veto unless a resolved asset token is present in `resolved_asset_tokens`.

- [ ] **Step 3: Update active-case classification**

`active_case_candidates.py` replaces its `evidence_groups()` helper with `classify_evidence_families()`. `classify_attach()` requires:

- evidence-family weights for shared persisted tokens must come from the participating `Observation`/`Key` values; do not reassign host/domain/process kind weights inside `evidence_groups()`.
- caller-supplied technique/tactic names are normalized into positive technique-family tokens; process and process-name weights remain tied to the canonical core contract.
- score at or above threshold,
- at least two positive families,
- at least one PROCESS/NETWORK/TECHNIQUE family,
- no identity-only or asset-plus-ambient-identity attachment.

Weak and ambiguous cases remain candidates and return a blocked alert set to the engine, so the later rebuild/component lane cannot auto-attach them elsewhere.

- [ ] **Step 4: Re-run tests**

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\correlation'
poetry run pytest tests/test_scoring.py tests/test_active_case_candidates.py tests/test_streaming_replay.py -q
Pop-Location
```

Expected: PASS.

---

## Task 3: Replace the Misleading Fallback Theme and Bound New Titles

**Files:**
- Modify: `services/correlation/app/services/engine.py`
- Test: `services/correlation/tests/test_case_decision.py`
- Test: `services/correlation/tests/test_engine_db.py`
- Test: `services/api/tests/test_cases_from_correlation.py`

**Interfaces:**

```python
_THEME_TITLE: dict[str, str]


def derive_case_theme(
    observations: Sequence[Observation],
    attack_chain_hint: Mapping[str, str] | None,
) -> str:
    """Return a dominant role theme, attack-chain, or unclassified."""


def build_case_title(theme: str, ranked_entities: Sequence[str]) -> str:
    """Return a title containing no more than three ranked entities."""
```

- [ ] **Step 1: Write failing theme/title tests**

```python
def test_no_dominant_role_theme_is_unclassified():
    theme = derive_case_theme([observation(role="general:intrusion")], None)
    assert theme == "unclassified"


def test_single_role_theme_is_not_multistage():
    assert derive_case_theme([observation(role="discovery")], None) == "discovery"


def test_attack_chain_theme_requires_valid_hint():
    assert derive_case_theme([observation(role="discovery")], {"theme": "attack-chain"}) == "attack-chain"


def test_title_uses_at_most_three_ranked_entities():
    title = build_case_title(
        "discovery", ["host-a", "host-b", "host-c", "host-d", "administrator"]
    )
    assert title.count("host-") <= 3
    assert "administrator" not in title
```

Add an API-level assertion:

```python
def test_existing_case_extension_does_not_overwrite_title():
    assert "title = :description" not in existing_case_update_sql
    assert "title = :title" not in existing_case_update_sql
```

- [ ] **Step 2: Implement strict theme derivation**

Remove `general-intrusion` as the automatic multi-stage fallback.

- A dominant role family yields that role-derived theme.
- No dominant role family yields `unclassified` and the title `Correlated security activity`.
- `attack-chain` is used only when `detect_attack_chain_campaign()` produces a valid hint.
- The normal and rebuild component paths must call the same `detect_attack_chain_campaign()` function before `_build_payload()`.
- A single-rule `discovery` component remains `discovery`, never `multi-stage`.

- [ ] **Step 3: Implement bounded entity ranking on creation only**

Rank title entities with the same primary-entity support already calculated by `_campaign_identity`, then lexical ordering. Exclude ambient accounts through the account policy from Task 1.

Limit title entities to 3. Include at most one non-ambient user and only after host/domain/IP evidence is exhausted.

The title is set only when a new Case is created. The existing Case extension update in `cases.py` must not assign a title. Manual analyst titles therefore remain untouched without introducing a nonexistent `title_source` field.

- [ ] **Step 4: Re-run correlation and API tests**

Expected: PASS.

---

## Task 4: Unify Active-Case, Reassessment, and Rebuild Ownership Decisions

**Files:**
- Modify: `services/correlation/app/services/engine.py`
- Modify: `services/correlation/app/services/decision_log.py`
- Modify: `services/correlation/app/services/reassessment_queue.py`
- Test: `services/correlation/tests/test_rebuild_worker_contract.py`
- Test: `services/correlation/tests/test_engine_db.py`
- Test: `services/correlation/tests/test_streaming_replay.py`

**Existing lane contract:**

Migration `110` currently permits `lane IN ('new', 'active_case', 'reconsider', 'signal')`. Use those existing meanings and add only `rebuild` in the migration edit:

```python
class CorrelationLane(StrEnum):
    NEW = "new"
    ACTIVE_CASE = "active_case"
    RECONSIDER = "reconsider"
    REBUILD = "rebuild"
    SIGNAL = "signal"
```

`new_component` remains a `decision` value, not a lane. Rebuild component creation is recorded as `lane='rebuild', decision='new_component'`.

**Lane outcome contract:**

```python
@dataclass(frozen=True)
class LaneOutcome:
    attached_alert_ids: frozenset[str]
    blocked_alert_ids: frozenset[str]
    candidate_alert_ids: frozenset[str]
```

`blocked_alert_ids` are alerts with a WEAK or AMBIGUOUS active-case/reassessment result. Later lanes may explain the candidate, but may not attach or create a different Case for those alerts in the same cycle.

- [ ] **Step 1: Write failing ownership tests**

```python
def test_ambiguous_active_case_blocks_component_write():
    outcome = select_blocked_alerts(active_tiers={"alert-1": AttachTier.AMBIGUOUS})
    assert "alert-1" in outcome.blocked_alert_ids


def test_rebuild_component_excludes_blocked_alerts():
    canonical = exclude_blocked_alerts(
        ["alert-1", "alert-2"], frozenset({"alert-1"})
    )
    assert canonical == ["alert-2"]


def test_rebuild_component_decision_uses_existing_schema_contract():
    decision = record_rebuild_component_decision(...)
    assert decision.lane == CorrelationLane.REBUILD
    assert decision.decision == "new_component"
```

- [ ] **Step 2: Change active-case lane return value**

Replace the current set-only return from `_run_active_case_lane` with `LaneOutcome`.

- Strong attachments populate `attached_alert_ids`.
- Weak and ambiguous results with a Case winner/candidate set populate `blocked_alert_ids` and `candidate_alert_ids`.
- No-match results block nothing and continue to the component lane.

- [ ] **Step 3: Apply the blocked set in every later lane**

In normal and rebuild flows, compute:

```python
handled_alert_ids = outcome.attached_alert_ids | outcome.blocked_alert_ids
```

The connected-component planner filters canonical and deduplicated alert IDs through that set before it creates or reuses a Case.

Inside `_run_reassessment_lane`, the same rule applies: a weak/ambiguous active-case result cannot fall through to a different Case or a new component in that lane.

- [ ] **Step 4: Persist every lane decision**

Record one row for active-case, reconsideration, and rebuild component outcomes. The row includes the active candidate count, blocked/override reason, target Case, evidence families, and rebuild job ID when applicable.

- [ ] **Step 5: Re-run tests**

Expected: PASS, with no `correlation_decisions.lane='new_component'` values.

---

## Task 5: Add Complete Decision Provenance in Existing Pre-Release Migrations

**Files:**
- Modify: `services/api/migrations/110_correlation_streaming_reassessment.sql`
- Delete after consolidation: `services/api/migrations/111_correlation_worker_runtime_config.sql`
- Modify: `services/api/tests/test_correlation_migration_110.py`
- Delete: `services/api/tests/test_correlation_migration_111.py`
- Modify: `services/correlation/app/services/decision_log.py`
- Modify: `services/correlation/app/services/engine.py`
- Modify: `services/correlation/app/services/reassessment_queue.py`
- Test: `services/correlation/tests/test_engine_db.py`

`110` is the authoritative pre-release streaming/decsion schema because it creates `correlation_decisions`. Edit it directly. Move the `runtime_config` column from `111` into `110` after `correlation_worker_status` has been created by `102`, then remove `111` from the source tree and remove its file-specific test.

**Final `correlation_decisions` contract in `110`:**

Keep the existing fields and constraints, but rename the semantic JSON column in fresh databases from `evidence_groups` to `evidence_families`. Use:

```sql
evidence_families JSONB NOT NULL DEFAULT '[]'::jsonb,
evidence_family_count INTEGER NOT NULL DEFAULT 0,
candidate_count INTEGER NOT NULL DEFAULT 0,
candidate_cap INTEGER,
winner_margin INTEGER,
override_reason TEXT,
campaign_key TEXT,
case_theme TEXT,
rebuild_job_id UUID,
```

Do not put `baseline_version` or `policy_profile` in `correlation_decisions`.

Update the lane constraint to the exact lane contract:

```sql
CHECK (lane IN ('new','active_case','reconsider','rebuild','signal'))
```

Keep `new_component` in the decision-value constraint, not in the lane constraint.

Add `runtime_config JSONB NOT NULL DEFAULT '{}'::jsonb` to `correlation_worker_status` in `110` and retain its comment. Remove migration `111` rather than creating another forward migration for pre-production schema.

- [ ] **Step 1: Write migration and persistence contract tests**

```python
def test_migration_110_owns_streaming_and_runtime_contract():
    sql110 = MIGRATION_110.read_text(encoding="utf-8")
    assert "evidence_families JSONB" in sql110
    assert "candidate_count INTEGER" in sql110
    assert "'rebuild'" in sql110
    assert "runtime_config JSONB" in sql110
    assert "baseline_version" not in sql110
    assert "policy_profile" not in sql110
    assert not MIGRATION_111.exists()


async def test_rebuild_component_decision_is_persisted(db):
    await record_rebuild_decision(...)
    row = await db.fetchrow(...)
    assert row["lane"] == "rebuild"
    assert row["decision"] == "new_component"
    assert row["rebuild_job_id"] == job_id
    assert row["candidate_count"] >= 0
```

- [ ] **Step 2: Run the tests against the old files to verify failure**

Expected: FAIL because `110` lacks the fields/lane/runtime config and `111` still exists.

- [ ] **Step 3: Update `110`, decision logging, and tests**

Every automatic outcome records evidence family names, count, candidate count/cap, winner margin, override reason, campaign key and Case theme. Rebuild outcomes record `lane='rebuild'`; reassessment outcomes retain `lane='reconsider'`.

- [ ] **Step 4: Re-run tests**

Expected: PASS.

---

## Task 6: Harden Local and TKG Merge Scoring with Explicit Eligibility

**Files:**
- Create: `services/api/app/services/case_merge/evidence.py`
- Modify: `services/api/app/services/tkg_evaluation/bundle.py`
- Modify: `services/api/app/services/case_merge/candidates.py`
- Modify: `services/api/app/services/case_merge/assessment.py`
- Modify: `services/api/app/services/case_merge/rationale.py`
- Test: `services/api/tests/api/v1/test_tkg_bundle.py`
- Test: `services/api/tests/test_case_merge_metrics.py`
- Test: `services/api/tests/test_case_merge_assessment_outcomes.py`
- Test: `services/api/tests/test_case_merge_family_scoring.py`

**Score and eligibility contracts:**

Keep the existing weighting math for comparability, but separate eligibility from score:

```text
local raw score =
  30% * corroborated_entity_overlap
+ 25% * temporal_continuity
+ 15% * technique_continuity
+ 10% * rule_family
```

```text
TKG-assisted raw score = local raw score + 20% * graph_path
```

`graph_path=0.0` remains valid in local mode, so a fully corroborated local pair can still reach 80. A TKG-full pair can reach 100 only with a validated graph path.

After raw score calculation, apply an explicit gate:

```python
class MergeEligibility(StrEnum):
    ELIGIBLE = "eligible"
    WEAK_AMBIENT_IDENTITY = "weak_ambient_identity"
    UNRESOLVED_PRIVATE_IP = "unresolved_private_ip"
    INSUFFICIENT_FAMILIES = "insufficient_families"

@dataclass(frozen=True)
class MergeEvidenceResult:
    eligible: bool
    eligibility: MergeEligibility
    positive_families: tuple[EvidenceFamily, ...]
    corroborated_entity_overlap: float
    shared_entities: tuple[dict[str, Any], ...]
```

A pair is eligible only when it has at least two positive evidence families and at least one non-identity `ASSET`/`NETWORK`/`PROCESS`/`TECHNIQUE` family has weight 2 or greater. A weak process-name family can therefore corroborate a weighted host/asset family, but cannot by itself make an ambient-identity, ordinary-identity-only, or unresolved-private-IP pair eligible. For ineligible pairs, keep the score for diagnostics but cap the actionable result below the hold threshold (`<45`). The current 69 clamp is removed; TKG `anchors`/`full` status is reported directly instead of mutating a valid 80-point local result into 69.

`evidence_mode` contract:

- `local`: no TKG anchor or graph request.
- `anchors`: TKG resolved anchors, but no valid typed graph path.
- `full`: TKG resolved at least one anchor from each Case and returned at least one graph path satisfying the typed/shared evidence policy.

`full` is not inferred merely from a configured client.

Evidence policy:

- Ambient account values come from the API vendored scoring core and contribute 0 to merge entity overlap.
- Unresolved private IP contributes 0 and sets `UNRESOLVED_PRIVATE_IP` unless the same canonical alert also supplies an event host/asset mapping, or an explicit inventory resolution is present.
- Public IP contributes only as a NETWORK family after generic-value filtering.
- Host plus ambient account is not two families.
- `process_guid`, hash, and stable binary lineage are strong PROCESS evidence.
- Process basename alone is weak PROCESS and cannot make an otherwise identity/IP-only pair eligible.

Update `normalize_alert()` to map an explicit `process_guid` field and explicit `process_guid` entity type into a dedicated `process_guids` bucket, include that bucket in size-trimming, and add `_ENTITY_KIND["process_guids"] = "process_guid"` in merge candidates. The current normalizer preserves process names but not a dedicated GUID bucket, so this full path must be added before any process-lineage claim is made.

**Nearest-event temporal policy:**

Replace interval-overlap `temporal_continuity=1` with nearest alert/observation event distance. Compute from sampled, sorted event-time values with a two-pointer pass:

```python
if minimum_gap <= 30 minutes:
    temporal_continuity = 1.0
elif minimum_gap <= 6 hours:
    temporal_continuity = 0.5
else:
    temporal_continuity = 0.0
```

Record the exact `nearest_event_gap_seconds` in candidate diagnostics. Broad Case ranges that overlap only because they span months must not automatically receive full temporal continuity.

- [ ] **Step 1: Write failing live-pair policy tests**

```python
def test_tkg_bundle_preserves_process_guid():
    item = normalize_alert(
        {"llm_payload": '{"alert_fields":{"process_guid":"host|abc"}}'}
    )
    assert item["process_guids"] == ["host|abc"]


def test_administrator_pair_is_ineligible():
    left = card(users={"administrator"}, techniques={"T1110.003"}, rules={"Detect Password Spray Attack Behavior On User"})
    right = card(users={"administrator"}, techniques={"T1110.003"}, rules={"Detect Password Spray Attack Behavior On User"})
    score, conflicts = local_merge_score(left, right)
    assert score["eligibility"] == "weak_ambient_identity"
    assert score["actionable_total"] < 45


def test_private_ip_pair_is_ineligible():
    left = card(ips={"172.16.3.100"}, techniques={"T1046"}, rules={"Internal Horizontal Port Scan NMAP Top 20"})
    right = card(ips={"172.16.3.100"}, techniques={"T1046"}, rules={"Internal Horizontal Port Scan NMAP Top 20"})
    score, conflicts = local_merge_score(left, right)
    assert score["eligibility"] == "unresolved_private_ip"
    assert score["actionable_total"] < 45


def test_host_process_pair_remains_hold_candidate():
    left = card(
        hosts={"ns1"},
        processes={"compattelrunner.exe", "powershell.exe"},
        event_times={"2026-07-15T10:00:00Z"},
    )
    right = card(
        hosts={"ns1"},
        processes={"compattelrunner.exe", "powershell.exe"},
        event_times={"2026-07-15T10:10:00Z"},
    )
    score, conflicts = local_merge_score(left, right)
    assert score["eligible"] is True
    assert 45 <= score["actionable_total"] < 68


def test_broad_overlapping_case_ranges_do_not_get_full_temporal_score():
    left_times = ["2026-01-01T00:00:00Z", "2026-12-01T00:00:00Z"]
    right_times = ["2026-05-01T00:00:00Z", "2026-11-30T00:00:00Z"]
    assert nearest_event_temporal_score(left_times, right_times) == 0.0
```

- [ ] **Step 2: Implement merge evidence and eligibility**

Keep `shared_entities` in the API for analyst display, but score only corroborated families. Add `eligibility`, `actionable_total`, `nearest_event_gap_seconds`, and evidence family details to the candidate response.

- [ ] **Step 3: Fix TKG evidence mode and cap**

Remove `if evidence_mode != "full": total = min(total, 69.0)`. Full graph evidence adds 20 points. Anchors without graph remain local-equivalent.

- [ ] **Step 4: Re-run API tests**

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\api'
poetry run pytest tests/test_case_merge_metrics.py tests/test_case_merge_assessment_outcomes.py tests/test_case_merge_tkg_client.py tests/test_case_merge_endpoint_permissions.py tests/test_case_merge_family_scoring.py -q
Pop-Location
```

Expected: PASS.

---

## Task 7: Fix Merge/Split UI Reliability

**Files:**
- Modify: `apps/web/src/components/cases/MergeTab.tsx`
- Modify: `apps/web/src/lib/caseMerge.ts`
- Test: `apps/web/src/components/cases/MergeTab.test.tsx`

- [ ] **Step 1: Make operation controls and assessment control test contracts match the implementation**

The failing tests concern:

- operation controls directly below assessment and before rationale;
- TKG assessment control disabled/reliability-state behavior.

Use stable accessible labels and DOM ordering rather than matching incidental text.

- [ ] **Step 2: Show score components**

Render:

- entity overlap
- temporal continuity
- graph path
- technique continuity
- rule-family overlap
- conflict penalty
- evidence mode

- [ ] **Step 3: Add candidate limits**

Display no more than top 3 automatic merge candidates per review context. Keep the API response bounded even for 100 requested rows.

- [ ] **Step 4: Re-run Vitest**

```powershell
Push-Location 'd:\Programming\Agentic_SOC'
pnpm --dir apps/web exec vitest run src/components/cases/MergeTab.test.tsx
Pop-Location
```

Expected: 5 MergeTab tests pass.

---

## Task 8: Remove Cold-Start/Rebuild Baseline Implementation Before Commit

**Files:**
- Modify: `services/correlation/app/services/rebuild_phases.py`
- Modify: `services/api/app/services/correlation_rebuild.py`
- Modify: `services/api/app/api/v1/endpoints/correlation_rebuild.py`
- Modify: `services/api/migrations/112_tenant_correlation_rebuild.sql`
- Modify: `apps/web/src/lib/api.ts`
- Modify: `apps/web/src/components/cases/CasesView.tsx`
- Delete after consolidation: `services/api/migrations/113_tenant_correlation_rebuild_hardening.sql`
- Test: `services/correlation/tests/test_rebuild_worker_contract.py`
- Test: `services/correlation/tests/test_engine_db.py`
- Test: `services/api/tests/test_correlation_rebuild.py`
- Test: `services/api/tests/test_correlation_rebuild_migration.py`
- Test: `apps/web/src/components/cases/CasesView.correlation.test.tsx`

No forward `116` migration is created for this pre-production cleanup.

- [ ] **Step 1: Write failing no-cold-start tests**

```python
def test_rebuild_phase_order_has_no_baselining():
    assert "baselining" not in REBUILD_PHASES


def test_migration_112_has_no_cold_schema():
    sql = MIGRATION_112.read_text(encoding="utf-8")
    assert "policy_profile" not in sql
    assert "active_baseline_version" not in sql
    assert "correlation_tenant_baselines" not in sql
    assert "correlation_baseline_frequency" not in sql
    assert "correlation_ambient_defaults" not in sql


def test_rebuild_job_starts_building_after_seeding():
    assert next_phase_after_seeding() == "building"
```

- [ ] **Step 2: Remove cold/baseline code and API contract**

In `correlation_rebuild.py` and `correlation_rebuild` endpoint models:

- Remove baseline preview/state fields.
- Remove creation, deletion, and update of `correlation_tenant_baselines`.
- Remove `policy_profile` and `active_baseline_version` writes to `correlation_tenant_controls`.
- Remove `correlation_rebuild_jobs.baseline_version` from inserts, selects, previews, and responses.
- Keep worker pause, rebuild generation, reset job, and reset confirmation state.

In `_run_rebuild_lane` and `rebuild_phases.py`:

- Seeded items transition directly to `building`.
- Extraction and family scoring start on the first bounded cohort.
- Finalization does not change a cold/normal policy.

In `apps/web/src/lib/api.ts` and `CasesView.tsx`, remove `baseline_maturity`, `policy_profile`, and the `baselining` phase label from the rebuild DTO/UI contract. Generated `.next` output is not source and is never edited.

- [ ] **Step 3: Rewrite migration 112 directly**

`112_tenant_correlation_rebuild.sql` must create only retained rebuild state:

- `correlation_rebuild_jobs` without `baseline_version` and without `baselining` in the phase constraint.
- `correlation_rebuild_items`, phases, archives, and alert snapshots.
- Human constraints and constraint groups.
- `correlation_tenant_controls` with tenant pause/reset state only.
- RLS and permission rows.
- The `ix_rebuild_decisions` index only; `correlation_decisions.rebuild_job_id` is owned by `110`, so remove the whole baseline/profile/rebuild `ALTER TABLE correlation_decisions` block from `112`.

Do not create:

- `correlation_tenant_baselines`
- `correlation_baseline_frequency`
- `correlation_ambient_defaults`

Fold any retained RLS/hardening statements from `113` into `112`, then delete `113` and update its tests.

- [ ] **Step 4: Re-run correlation, API, and UI tests**

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\correlation'
poetry run pytest tests/test_rebuild_worker_contract.py tests/test_engine_db.py -q
Pop-Location
Push-Location 'd:\Programming\Agentic_SOC\services\api'
poetry run pytest tests/test_correlation_rebuild.py tests/test_correlation_rebuild_migration.py -q
Pop-Location
Push-Location 'd:\Programming\Agentic_SOC'
pnpm --dir apps/web exec vitest run src/components/cases/CasesView.correlation.test.tsx
Pop-Location
```

Expected: PASS on a fresh database; no baseline or cold policy symbols remain in source/migrations or active frontend DTOs.

---

## Task 9: Consolidate Migrations 096-115 Before First Production Commit

**Files:**
- Modify: `services/api/migrations/105_case_entity_projection.sql`
- Delete after fold: `services/api/migrations/106_case_entity_rebuild_queue_distinct.sql`
- Delete after fold: `services/api/migrations/107_case_observation_trigger_guards.sql`
- Modify: `services/api/migrations/110_correlation_streaming_reassessment.sql`
- Delete after fold: `services/api/migrations/111_correlation_worker_runtime_config.sql`
- Modify: `services/api/migrations/112_tenant_correlation_rebuild.sql`
- Delete after fold: `services/api/migrations/113_tenant_correlation_rebuild_hardening.sql`
- Modify: `services/api/tests/test_exact_dedupe.py`
- Modify: `services/api/tests/test_correlation_migration_110.py`
- Delete: `services/api/tests/test_correlation_migration_111.py`
- Modify: `services/api/tests/test_correlation_rebuild_migration.py`

- [ ] **Step 1: Record the pre-production migration rule**

The live local database already contains migration names 096-115, but no production environment has applied them. The existing local ledger is not a reason to preserve intermediate migration clutter in the final source branch.

Therefore:

- Rewrite the uncommitted migration chain for the final intended schema.
- Keep 096-105, 108-110, 112, 114, and 115 unless a direct dependency requires change.
- Remove 106, 107, 111, and 113 after folding their final state into 105, 110, and 112.
- Do not create 116 just to compensate for edits to uncommitted migrations.
- Do not manually alter `aisoc_schema_migrations` in the current local database.
- Validate the final source only against a fresh PostgreSQL database or a new dedicated test database.

- [ ] **Step 2: Consolidate trigger and runtime migrations**

- Final `refresh_case_observation_members_for_alert()` and `refresh_case_observation_members()` definitions from 106/107 are placed in 105 once.
- `runtime_config` from 111 is added directly in 110.
- Final rebuild tables/RLS from 113 are placed in 112 once.
- Remove the redundant migration files after their assertions are moved to the retaining migration tests.

- [ ] **Step 3: Keep generated migrations generated**

Do not edit `097_correlation_rule_catalog_seed.sql` or `099_mitre_catalog_seed.sql` by hand. Re-run their generators if source artifacts change.

- [ ] **Step 4: Rewrite and run migration contract tests**

`test_exact_dedupe.py` asserts the final trigger definitions in `105`, `test_correlation_migration_110.py` asserts streaming + runtime config, and `test_correlation_rebuild_migration.py` asserts final cold-free rebuild schema in `112`.

- [ ] **Step 5: Fresh-database migration replay**

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\api'
$env:AISOC_MIGRATIONS_STRICT='1'
poetry run pytest tests/test_correlation_migration_110.py tests/test_correlation_rebuild_migration.py tests/test_exact_dedupe.py tests/test_correlation_rebuild_indexes.py -q
Pop-Location
```

Also execute the migration runner against an empty dedicated PostgreSQL database. Assert:

- all remaining migration files apply once,
- no migration references removed filenames,
- no cold/baseline table exists,
- all RLS policies and triggers exist,
- running the same migration runner a second time is a no-op.

Expected: PASS.

---

## Task 10: Replace All-Pairs Merge Discovery with Indexed Candidate Selection

**Files:**
- Modify: `services/api/app/services/case_merge/candidates.py`
- Modify: `services/api/app/services/case_merge/assessment.py`
- Modify: `apps/web/src/components/cases/MergeTab.tsx`
- Modify: `apps/web/src/lib/caseMerge.ts`
- Test: `services/api/tests/test_case_merge_metrics.py`
- Test: `services/api/tests/test_case_merge_family_scoring.py`
- Test: `apps/web/src/components/cases/MergeTab.test.tsx`

- [ ] **Step 1: Remove the unbounded 200-Case combination pass**

`list_merge_candidates()` must not load an arbitrary first 200 active Cases and compare every combination. Use existing `case_entities` indexes to generate only pairs sharing typed values:

```sql
SELECT ce1.case_id AS left_case_id,
       ce2.case_id AS right_case_id,
       count(DISTINCT (ce1.entity_type, ce1.normalized_value)) AS shared_value_count
FROM case_entities ce1
JOIN case_entities ce2
  ON ce2.tenant_id = ce1.tenant_id
 AND ce2.entity_type = ce1.entity_type
 AND ce2.normalized_value = ce1.normalized_value
 AND ce2.case_id > ce1.case_id
WHERE ce1.tenant_id = :tenant_id
GROUP BY ce1.case_id, ce2.case_id
ORDER BY shared_value_count DESC
LIMIT :candidate_pair_cap;
```

Filter joined Cases to active/non-closed/non-merged and tenant scope. When `case_id` is supplied, require one joined Case ID to equal it. Keep ambient/private-IP entities available as diagnostic candidates, but the family eligibility gate controls whether they can become actionable. Use an explicit `MERGE_CANDIDATE_PAIR_CAP = 1000`; the SQL result and returned diagnostics use the same cap.

- [ ] **Step 2: Load only selected Case cards**

Change `load_case_cards()` to accept a `case_ids` collection (while retaining the single-case convenience where useful), use `id = ANY(:case_ids)` in its Case query, and pass only the selected Case IDs. Do not load all active Cases before candidate generation. In `assess_merge()`, pass exactly the two requested IDs instead of loading 500 active Cases.

Expose `candidate_pair_count`, `candidate_pair_cap`, `ineligible`, and `truncated` in `not_shown` so a tenant with many Cases cannot silently receive a partial queue without an operator signal.

- [ ] **Step 3: Display exact score and evidence provenance**

API/UI response must show:

- raw score and actionable score,
- eligibility/rejection reason,
- positive evidence families,
- nearest event gap,
- shared entity support per Case,
- graph/evidence mode,
- candidate truncation state.

The `/merge-suggestions` response stays bounded to the top 3 relevant suggestions for one Case. The global Merge / Split queue remains a larger but explicitly capped list with truncation metadata; pagination is outside this task, and “top 3” is not an automatic merge policy for the global queue.

- [ ] **Step 4: Re-run UI/API tests**

Expected: merge API and 5 MergeTab tests pass, with no all-pairs `combinations(cards.values(), 2)` remaining in production code.

---

## Task 11: Add Snapshot Replay Gate for Both Tenants

**Files:**
- Create: `services/correlation/tests/fixtures/correlation_quality_live_pairs.json`
- Create: `services/correlation/tests/replay/default_tenant_quality_replay.py`
- Create: `services/correlation/tests/replay/agenticnotable_merge_replay.py`
- Test: `services/correlation/tests/test_corpus_quality.py`

- [ ] **Step 1: Write test fixtures from live UUID snapshots**

Use synthetic or anonymized copies of the exact live pair fields. Do not embed live customer secrets or raw payload data in test fixtures.

Live pair fixtures:

```text
478f9e94-... -> 81097231-... : 80 -> expected hold/reject after ambient policy
9383a6da-... -> ecd24e0b-... : 80 -> hold/reject after private-IP policy
a927398c-... -> ff47d66e-... : 80 -> hold/reject after private-IP policy
e3fb09bc-... -> bf8bedb9-... : 80 -> hold/reject after private-IP policy
6e79b60b-... -> c4c247e2-... : 67.5 -> hold, not reject, due host/process corroboration
```

- [ ] **Step 2: Run replay tests**

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\correlation'
poetry run pytest tests/test_corpus_quality.py -q
Pop-Location
```

Expected:

- four 80 pairs do not auto-promote,
- host/process pair remains Hold,
- no ambient account increases evidence score,
- no private IP-only pair increases evidence score,
- merge/dismiss state remains unchanged.

---

## Task 12: Full Validation Gate

- [ ] **Step 1: Run correlation narrow suite**

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\correlation'
poetry run pytest tests/test_config_streaming.py tests/test_active_case_candidates.py tests/test_reassessment_queue.py tests/test_streaming_replay.py tests/test_rebuild_worker_contract.py tests/test_shared_scoring_core.py tests/test_extract_keys.py tests/test_case_entity_projection.py tests/test_corpus_quality.py -q
Pop-Location
```

- [ ] **Step 2: Run API merge/rebuild suite**

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\api'
poetry run pytest tests/test_case_merge_assessment_outcomes.py tests/test_case_merge_metrics.py tests/test_case_merge_family_scoring.py tests/test_case_merge_tkg_client.py tests/test_case_merge_endpoint_permissions.py tests/test_correlation_migration_110.py tests/test_correlation_rebuild.py tests/test_correlation_rebuild_migration.py tests/test_correlation_rebuild_indexes.py tests/test_exact_dedupe.py -q
Pop-Location
```

- [ ] **Step 3: Run Case correlation UI suites**

```powershell
Push-Location 'd:\Programming\Agentic_SOC'
pnpm --dir apps/web exec vitest run src/components/cases/MergeTab.test.tsx src/components/cases/CasesView.correlation.test.tsx
Pop-Location
```

- [ ] **Step 4: Run policy parity check**

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\api'
poetry run pytest tests/test_correlation_core_parity.py tests/test_correlation_identity_policy_parity.py -q
Pop-Location
```

Expected: correlation and API account policy values/normalization match without a production cross-service import.

- [ ] **Step 5: Run live read-only replay**

Using local API/auth and both tenant IDs:

- verify no merge/dismiss mutation,
- verify candidate order and truncation metadata,
- verify 80 and 67.5 candidate dispositions,
- verify TKG unavailable state and no graph links,
- verify no new `correlation_decisions` row is missing provenance fields.

- [ ] **Step 6: Recreate a dedicated database and replay the final migration chain**

Create a dedicated PostgreSQL test database. Do not alter `aisoc_schema_migrations` in the current local database and do not rerun edited files against its old ledger.

Apply the final remaining migration chain from scratch, including the edited/consolidated forms of 105, 110, and 112 and the absence of 106, 107, 111, and 113.

Assert:

- all remaining migration files apply once,
- removed intermediate filenames are absent from disk,
- the fresh ledger contains the remaining applied migration names,
- no cold/baseline table exists,
- all RLS policies and trigger functions exist,
- running the migration runner a second time is a no-op.

- [ ] **Step 7: Run code quality checks**

```powershell
Push-Location 'd:\Programming\Agentic_SOC'
git diff --check
Pop-Location
```

Expected:

- no whitespace/merge conflict,
- no cold-start reader/writer in source,
- no identity-only/private-IP-only candidate promoted,
- no live DB state changed by tests,
- no secret/API key in public files.

- [ ] **Step 8: Run the required TypeScript type-check as the final validation step**

```powershell
Push-Location 'd:\Programming\Agentic_SOC'
pnpm type-check
Pop-Location
```

Expected: PASS after all frontend changes.

---

## Rollout Gates

Do not enable the final merge/correlation policy unless all gates pass:

1. The final pre-production migration chain applies cleanly on an empty dedicated database.
2. A second migration pass is a no-op.
3. Removed intermediate migration filenames have no code/test references.
4. No baseline/cold table or column exists in the final schema.
5. Ambient-account parity tests pass.
6. Private-IP-only merge tests remain hold/reject and never auto-promote.
7. Host/process pair remains hold/candidate, never auto-merges.
8. Rebuild active/reconsideration conflict tests pass.
9. Rebuild decision ledger tests pass.
10. Theme/title tests pass.
11. MergeTab UI tests pass.
12. Live no-write replay for both tenants leaves Case, alert, merge, and dismiss state unchanged.

## Rollback Plan

- Before commit, rollback is `git` only: restore the previous migration files and code as one branch-level change.
- Keep a dump of the existing local development database, but do not edit `aisoc_schema_migrations` by hand.
- To test the rewritten migration chain after it has diverged from the current local ledger, create a new test database or recreate the local test database from the dump.
- If family scoring is unsafe after implementation, disable promotion while preserving candidate visibility and diagnostics; do not restore cold-start policy.
- Keep merge/split transactions and audit tables unchanged until family scoring is stable.

## Migration Strategy Summary

- 096-115 have not been applied to production, but their old names were applied to the current local development database.
- The final branch may therefore edit these uncommitted migrations directly.
- Final-state consolidation is mandatory: fold 106/107 into 105, fold 111 into 110, and fold 113 into 112; remove the intermediate files after test updates.
- Do not add a new 116 migration to compensate for schema that has not shipped.
- Do not manually change ledger rows. Fresh-database migration replay is the source of truth for the final chain.
- Existing current-local data remains available through its dump; the rewritten migration chain is validated on a separate fresh DB before use.
- `correlation_observations`, `correlation_decisions`, `correlation_reassessment_queue`, `case_merge_*`, and `case_entity_*` remain reusable and tenant-scoped.

## Priority Order

1. Ambient identity policy and service-parity tests.
2. Pair-level evidence-family gate in the shared correlation scoring path.
3. Rebuild/active/reassessment ownership arbitration.
4. Pre-production migration consolidation and cold-start removal.
5. Decision provenance and conflict logging.
6. Merge candidate indexing, nearest-event temporal scoring, and family-aware merge eligibility.
7. Correct title/theme creation.
8. TKG evidence-mode repair without an artificial 69 cap.
9. UI/reliability tests.
10. Fresh-database migration replay and live read-only tenant validation.

## Final Plan Gate

Implementation may begin only after a dedicated migration/test database proves:

- the final pre-production migration chain applies from empty to final schema,
- removed intermediate files 106/107/111/113 have no code/test references,
- no migration numbered 116 exists for this task,
- new policy removes cold-start without a stale reader/writer,
- evidence policy is identical across correlation and API service boundaries under a test-only parity check,
- the five live AgenticNotable pairs remain hold/candidate and do not merge automatically.

"""extract_keys() against the real 2026-11-08 corpus."""

from __future__ import annotations

from app.normalizer.extract_keys import (
    KINDS,
    NORMALIZER_VERSION,
    SYSTEM_PROCESSES,
    extract_keys,
)
from app.normalizer.spl_schema import (
    ENTITY_KINDS,
    THREAT_OBJECT_TYPE_KINDS,
    RuleSchema,
    field_kind,
    kind_from_threat_object_type,
)

LSASS_RULE = "ESCU - Windows Possible Credential Dumping - Rule"
THREE_CX_DNS = "ESCU - 3CX Supply Chain Attack Network Indicators - Rule"
THREE_CX_APP = "ESCU - Hunting 3CXDesktopApp Software - Rule"
SPRAY_SOURCE = "ESCU - Detect Password Spray Attack Behavior From Source - Rule"
SPRAY_ATTEMPTS = "ESCU - Detect Password Spray Attempts - Rule"


def test_nested_and_multi_value_payload_resolution_is_deterministic():
    payload = {
        "alert_fields": {
            "user": {"username": ["Alice", "alice", "Bob"]},
            "source.address": "10.0.1.15",
        }
    }

    from app.normalizer.extract_keys import resolve_payload_value

    assert resolve_payload_value(payload, "user.username") == ("alice", "bob")
    assert resolve_payload_value(payload, "source.address") == ("10.0.1.15",)


def test_canonical_kind_vocabulary_is_closed():
    assert KINDS == ENTITY_KINDS


def test_security_content_threat_object_types_are_complete():
    assert THREAT_OBJECT_TYPE_KINDS == {
        "bucket_name": "cloud_resource",
        "certificate_serial": "certificate",
        "command": "command",
        "dns_query": "domain",
        "domain": "domain",
        "email_address": "email_address",
        "email_subject": "email_subject",
        "file_hash": "hash",
        "file_name": "file",
        "file_path": "file",
        "http_user_agent": "user_agent",
        "ip_address": "ip",
        "parent_process": "process_name",
        "parent_process_name": "process_name",
        "process": "process_name",
        "process_hash": "hash",
        "process_name": "process_name",
        "registry_path": "registry",
        "registry_value_data": "registry_value",
        "registry_value_name": "registry_value",
        "registry_value_text": "registry_value",
        "service": "service",
        "signature": "signature",
        "system": "host",
        "tls_hash": "hash",
        "url": "url",
        "user": "user",
    }
    assert set(THREAT_OBJECT_TYPE_KINDS.values()) <= set(ENTITY_KINDS)
    assert all(
        kind_from_threat_object_type(threat_type) == kind
        for threat_type, kind in THREAT_OBJECT_TYPE_KINDS.items()
    )
    assert kind_from_threat_object_type("future_unmodeled_type") is None


def test_catalog_kinds_are_typed_by_name():
    assert field_kind("process_name", []) == "process_name"
    assert field_kind("registry_path", []) == "registry"
    assert field_kind("command_line", []) == "command"
    assert field_kind("file_name", []) == "file"
    assert field_kind("url", []) == "url"


def test_catalog_schema_identity_map_covers_every_existing_kind():
    field_kinds = {f"declared_{kind}": kind for kind in KINDS}
    schema = RuleSchema(
        rule_name="ESCU - Complete Entity Schema - Rule",
        output_fields=tuple(field_kinds),
        field_kinds=field_kinds,
        observation_shape="generic",
        observation_key_columns=(),
        key_columns_by_kind={kind: (f"declared_{kind}",) for kind in KINDS},
    )

    identity_map = schema.identity_fields()

    assert identity_map == {
        f"{kind}_fields": [f"declared_{kind}"] for kind in KINDS
    }


def test_host_local_entities_are_scoped_to_the_event_host():
    fields = {
        "dest": "host-a.example",
        "process_name": "powershell.exe",
        "file_name": r"C:\Temp\payload.dll",
        "registry_path": r"HKLM\Software\Example",
        "command": "powershell.exe -encodedcommand AAA=",
        "service": "WinRM",
        "registry_value_name": "RunMe",
    }
    identity_map = {
        "host_fields": ["dest"],
        "process_name_fields": ["process_name"],
        "file_fields": ["file_name"],
        "registry_fields": ["registry_path"],
        "command_fields": ["command"],
        "service_fields": ["service"],
        "registry_value_fields": ["registry_value_name"],
    }

    host_a = extract_keys({"alert_fields": fields}, identity_map=identity_map)
    host_b = extract_keys(
        {"alert_fields": {**fields, "dest": "host-b.example"}},
        identity_map=identity_map,
    )

    for kind in {
        "process_name",
        "file",
        "registry",
        "command",
        "service",
        "registry_value",
    }:
        token_a = next(key.token for key in host_a.keys if key.kind == kind)
        token_b = next(key.token for key in host_b.keys if key.kind == kind)
        assert token_a != token_b
        assert token_a.startswith(f"{kind}:host-a.example|")
        assert token_b.startswith(f"{kind}:host-b.example|")


def test_closed_catalog_map_extracts_every_supported_entity_kind():
    values = {
        "host": "win-dc-01.corp.example",
        "user": "analyst",
        "ip": "10.0.0.25",
        "domain": "beacon.example",
        "hash": "a" * 64,
        "process_guid": "00000000-0000-0000-0000-00000000dead",
        "process_name": r"C:\Windows\System32\powershell.exe",
        "url": "https://beacon.example/payload?cache=1",
        "file": r"C:\ProgramData\payload.dll",
        "registry": r"HKLM\Software\Contoso\Run",
        "command": r"powershell.exe -encodedcommand AAA=",
        "user_agent": "Mozilla/5.0 TestAgent",
        "signature": "ET TROJAN Test Signature 123",
        "email_address": "attacker@example.test",
        "email_subject": "Urgent transfer request",
        "service": "ScreenConnect Service",
        "registry_value": "RunMe",
        "cloud_resource": "arn:aws:s3:::sensitive-bucket",
        "certificate": "01AB02CD03EF",
    }
    fields = {f"declared_{kind}": value for kind, value in values.items()}
    identity_map = {
        f"{kind}_fields": [f"declared_{kind}"] for kind in KINDS
    }

    keys = extract_keys({"alert_fields": fields}, identity_map=identity_map)

    assert {key.kind for key in keys.keys} == set(KINDS)
    assert keys.process_names == ["powershell.exe"]
    assert keys.urls == ["https://beacon.example/payload"]
    assert keys.files == [r"c:\programdata\payload.dll"]
    assert keys.registry_keys == [r"hklm\software\contoso\run"]
    assert keys.commands == [r"powershell.exe -encodedcommand aaa="]
    assert set(keys.entity_artifacts) == {
        "user_agent",
        "signature",
        "email_address",
        "email_subject",
        "service",
        "registry_value",
        "cloud_resource",
        "certificate",
    }


def test_lsass_alert_yields_host_and_scoped_process_guids(by_rule):
    payload = by_rule[LSASS_RULE][0]
    keys = extract_keys(payload)

    assert "win-dc-8537412.attackrange.local" in keys.hosts
    assert "T1003.001" in keys.techniques
    assert keys.time_quality == "first_event"

    # Process GUIDs are host-scoped so the same synthetic GUID on two DCs cannot
    # bridge them (see Key.scope).
    guid_tokens = [k.token for k in keys.keys if k.kind == "process_guid"]
    assert guid_tokens
    assert all(token.startswith("process_guid:win-dc-8537412") for token in guid_tokens)


def test_row_first_time_and_detected_at_are_preserved():
    keys = extract_keys({
        "rule_name": "Test Rule",
        "event_time": "2026-12-12T08:00:00Z",
        "event_time_source": "row_first_time",
        "detected_at": "2026-12-12T08:05:00Z",
        "detected_at_source": "scheduled_search",
        "alert_fields": {"dest": "srv1.example.com"},
    })

    assert keys.time_quality == "first_event"
    assert keys.event_time == "2026-12-12T08:00:00Z"
    assert keys.detected_at == "2026-12-12T08:05:00Z"
    assert keys.detected_at_source == "scheduled_search"


def _domain_alert(domain: str, host: str = "ar-win-dc") -> dict:
    return {
        "rule_name": "ESCU - Kerberoasting spn request with RC4 encryption - Rule",
        "severity": "medium",
        "event_time_source": "first_event",
        "event_time": "2026-11-11T13:41:02+0330",
        "alert_fields": {"dest": host, "src_domain": domain, "user": "svc-backup"},
    }


def test_tenant_wide_domain_from_the_frequency_service_is_weak():
    """The ambient set the frequency service computes must actually be applied.

    ``_weight`` accepted ``common_values`` but only consulted the static
    ``COMMON_DOMAINS`` list for domains (and ignored it entirely for hosts and
    users), so a tenant-wide zone the service had already flagged still scored
    as a medium key.
    """

    keys = extract_keys(_domain_alert("attackrange.local"), common_values={"attackrange.local"})
    domain = next(k for k in keys.keys if k.kind == "domain" and k.value == "attackrange.local")

    assert domain.weight == 1


def test_unknown_domain_keeps_its_medium_weight():
    keys = extract_keys(_domain_alert("rare-vendor.example"))
    domain = next(k for k in keys.keys if k.kind == "domain" and k.value == "rare-vendor.example")

    assert domain.weight == 2


def test_tenant_wide_host_from_the_frequency_service_is_weak():
    keys = extract_keys(_domain_alert("rare-vendor.example"), common_values={"ar-win-dc"})
    host = next(k for k in keys.keys if k.kind == "host" and k.value == "ar-win-dc")

    assert host.weight == 1


def test_upn_and_bare_account_are_one_principal():
    """Kerberos rules say ``administrator@corp.local``; SAM rules say ``administrator``."""
    payload = {
        "rule_name": "ESCU - Kerberoasting spn request with RC4 encryption - Rule",
        "severity": "medium",
        "event_time_source": "first_event",
        "event_time": "2026-11-11T13:41:02+0330",
        "alert_fields": {
            "dest": "ar-win-dc.attackrange.local",
            "user": "Administrator@ATTACKRANGE.LOCAL",
        },
    }
    keys = extract_keys(payload)
    users = {(k.kind, k.value) for k in keys.keys if k.kind == "user"}

    assert ("user", "administrator@attackrange.local") in users
    # The twin is what lets a UPN-only alert meet a SAM/Security alert that only
    # carries the bare account name.
    assert ("user", "administrator") in users
    twin = next(k for k in keys.keys if k.kind == "user" and k.value == "administrator")
    assert twin.alias is True


def test_common_upn_alias_does_not_bypass_ambient_weight():
    payload = {
        "rule_name": "Custom UPN Rule",
        "alert_fields": {"dest": "srv1.attackrange.local", "user": "Administrator@ATTACKRANGE.LOCAL"},
        "event_time_source": "first_event",
        "event_time": "2026-11-11T13:41:02+0330",
    }

    keys = extract_keys(payload, common_values={"administrator"})
    bare = next(k for k in keys.keys if k.kind == "user" and k.value == "administrator")

    assert bare.weight == 1


def test_system_sid_never_becomes_a_user(by_rule):
    payload = by_rule[LSASS_RULE][0]
    keys = extract_keys(payload)

    assert "s-1-5-18" not in keys.users
    assert all(key.value != "s-1-5-18" for key in keys.keys)
    assert any(f["reason"] == "system_sid" for f in keys.filtered)


def test_system_process_is_not_a_key(by_rule):
    payload = by_rule[LSASS_RULE][0]
    keys = extract_keys(payload)

    assert "svchost.exe" in keys.process_names  # observed …
    assert "svchost.exe" not in keys.hosts  # … but never an entity
    assert "svchost.exe" not in keys.users


def test_cdn_answer_ip_is_zero_weight(by_rule):
    payload = by_rule[THREE_CX_DNS][0]
    keys = extract_keys(payload)

    # ``::ffff:104.18.15.54`` is Cloudflare — shared infrastructure, no signal.
    assert keys.ips == []
    assert any(f["reason"] == "zero_weight" for f in keys.filtered)
    # The commercial C2 domain is an ordinary unknown domain and remains medium evidence.
    assert ("domain", "www.3cx.com") in {(k.kind, k.value) for k in keys.keys}
    domain_key = next(k for k in keys.keys if k.value == "www.3cx.com")
    assert domain_key.weight == 2


def test_placeholder_source_is_filtered():
    # From the documented sample in docs/ahmadi/docs/NotableEvents_SPL_and_result.txt:
    # the spray rule reports the source literally as ``ATTACKER`` (attack-range
    # placeholder) while the entity is a real account.
    payload = {
        "alert_id": "207d7911-d0e6-4ec4-a71d-8933e9332a71",
        "event_time_source": "first_event",
        "event_time": "2026-10-21T20:05:38+0330",
        "alert_time": "2026-10-23T22:08:02+0330",
        "rule_name": SPRAY_SOURCE,
        "severity": "medium",
        "entity": "ADMINISTRATOR",
        "entity_type": "user",
        "annotations": {"mitre_attack": "T1110.003"},
        "alert_fields": {"src": "ATTACKER", "user": "ADMINISTRATOR", "failure": 96},
    }
    keys = extract_keys(payload)

    assert all("attacker" not in value.lower() for _, value in _pairs(keys))
    assert any(f["reason"] == "placeholder" for f in keys.filtered)
    assert "administrator" in keys.users


def test_ip_normalisation_uses_shape_not_field_name():
    payload = {
        "alert_id": "0671d3d7-98cb-47b1-bd82-9b542a4e7a30",
        "event_time_source": "alert_time_fallback",
        "event_time": "2026-10-23T22:07:56+0330",
        "alert_time": "2026-10-23T22:07:56+0330",
        "rule_name": SPRAY_ATTEMPTS,
        "severity": "medium",
        "entity": "KZSUBJQQ",
        "entity_type": "user",
        "annotations": {"mitre_attack": "T1110.003"},
        "alert_fields": {
            "src": "10.0.1.15",
            "counter": "::ffff:10.0.1.15__XmlWinEventLog__4768",
            "unique_accounts": 50,
        },
    }
    keys = extract_keys(payload)

    # ``src`` arrives as ``10.0.1.15``; ``counter`` carries a decorated
    # ``::ffff:10.0.1.15__…`` value that must not become a second IP.
    assert keys.ips == ["10.0.1.15"]
    ip_key = next(k for k in keys.keys if k.kind == "ip")
    assert ip_key.weight == 2  # RFC1918 → medium


def test_fqdn_host_also_emits_short_name(by_rule):
    payload = by_rule[THREE_CX_APP][0]
    keys = extract_keys(payload)

    assert "mswin-dc01.attackrange.local" in keys.hosts
    assert "mswin-dc01" in keys.hosts
    alias = next(k for k in keys.keys if k.value == "mswin-dc01")
    assert alias.alias is True


def test_process_command_line_does_not_pollute_process_names(by_rule):
    payload = by_rule[THREE_CX_APP][0]
    keys = extract_keys(payload)

    assert "3cxdesktopapp.exe" in keys.process_names
    assert all(" " not in name for name in keys.process_names)


def test_whole_corpus_produces_no_system_process_keys(corpus):
    system = {p.removesuffix(".exe") for p in SYSTEM_PROCESSES}
    for payload in corpus:
        keys = extract_keys(payload)
        for key in keys.keys:
            assert key.value not in system, f"{key.kind}={key.value} leaked as an entity"
            assert key.value not in {"attacker", "null", "unknown", "-"}


def test_empty_payload_is_safe():
    keys = extract_keys(None)
    assert keys.keys == []
    assert keys.time_quality == "alert_time_fallback"
    assert keys.normalizer_version == NORMALIZER_VERSION


def test_normalizer_version_is_stamped(corpus):
    keys = extract_keys(corpus[0], "9.9.9")
    assert keys.normalizer_version == "9.9.9"


def test_first_event_source_requires_parseable_event_time():
    payload = {
        "event_time_source": "first_event",
        "event_time": "not-a-time",
        "alert_time": "2026-11-30T10:00:00+00:00",
        "alert_fields": {},
    }

    keys = extract_keys(payload)

    assert keys.event_time is None
    assert keys.time_quality == "alert_time_fallback"


# ── Indexer host vs event host (doc §1, §3.2 rule 2) ────────────────────────


_SPLUNK_MARKERS = {
    "alert_time": "2026-11-08T21:16:30+0330",
    "date_context": {"wday": "Sunday", "hour": 19},
    "time_window": {"earliest": None, "latest": None},
    "alert_fields": {},
    "rule_name": "ESCU - Test Rule",
    "event_time": "2026-11-08T19:53:51+0330",
    "event_time_source": "first_event",
}


def test_splunk_indexer_host_is_never_an_entity():
    """``host`` on a notable is the index/search head — not the victim."""
    payload = {
        **_SPLUNK_MARKERS,
        "entity": "IDX-SH-01",
        "entity_type": "system",
        "alert_fields": {"host": "IDX-SH-01", "dest": "win-dc-01.corp.local"},
    }
    keys = extract_keys(payload)

    assert "idx-sh-01" not in keys.hosts
    assert "win-dc-01.corp.local" in keys.hosts
    assert keys.primary_host == "win-dc-01"
    reasons = {f["reason"] for f in keys.filtered}
    assert "splunk_indexer_host" in reasons


def test_non_splunk_payload_keeps_host_as_the_event_host():
    """A non-Splunk source may legitimately report the victim in ``host``."""
    payload = {
        "rule_name": "Custom EDR rule",
        "alert_fields": {"host": "web-01", "user": "alice"},
    }
    keys = extract_keys(payload)

    assert "web-01" in keys.hosts
    assert keys.primary_host == "web-01"


def test_entity_equal_to_indexer_host_is_dropped():
    """The connector's ``entity`` fallback can leak the indexer host."""
    payload = {
        **_SPLUNK_MARKERS,
        "entity": "splunk-idx-9",
        "entity_type": "host",
        "alert_fields": {"host": "splunk-idx-9"},
    }
    keys = extract_keys(payload)

    assert keys.hosts == []
    assert any(f["reason"] == "splunk_indexer_host" for f in keys.filtered)


def test_meta_indexer_host_is_dropped_even_without_alert_fields_host():
    """The connector records the indexer in ``_meta``; trust it."""
    payload = {
        **_SPLUNK_MARKERS,
        "entity": "Splunk-SH-2",
        "entity_type": "system",
        "alert_fields": {"dest": "win-dc-02.corp.local"},
        "_meta": {"indexer_host": "Splunk-SH-2"},
    }
    keys = extract_keys(payload)

    assert "splunk-sh-2" not in keys.hosts
    assert keys.primary_host == "win-dc-02"


def test_primary_host_prefers_event_field_over_generic_hosts():
    payload = {
        **_SPLUNK_MARKERS,
        "alert_fields": {"sourcetype": "WinEventLog", "workstation": "WS-77", "dest": "DC-01.corp.local"},
    }
    keys = extract_keys(payload)

    assert keys.primary_host == "dc-01"
    assert "ws-77" in keys.hosts


def test_src_is_shape_decided_not_name_decided():
    """``src`` is an IP in one analytic and a host in another."""
    ip_payload = {**_SPLUNK_MARKERS, "alert_fields": {"src": "10.0.1.15"}}
    host_payload = {**_SPLUNK_MARKERS, "alert_fields": {"src": "win-dc-8537412.attackrange.local"}}

    ip_keys = extract_keys(ip_payload)
    host_keys = extract_keys(host_payload)

    assert ip_keys.ips == ["10.0.1.15"]
    assert ip_keys.hosts == []
    assert "win-dc-8537412.attackrange.local" in host_keys.hosts
    assert host_keys.ips == []


def _pairs(keys):
    for key in keys.keys:
        yield key.kind, key.value

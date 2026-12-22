from app.normalizer.spl_schema import analyse_search, derive_schema


def test_wildcard_table_is_not_claimed_as_known():
    analysis = analyse_search("search index=main | table dest, *")
    assert analysis.known is False
    assert "table_all" in analysis.opaque


def test_join_subsearch_output_is_union_when_inner_is_known():
    analysis = analyse_search(
        "tstats count WHERE index=main by src_ip | join src_ip "
        "[ tstats count WHERE index=other by dest | fields dest src_ip ]"
    )
    assert analysis.known is True
    assert "dest" in analysis.fields


def test_nested_output_field_is_preserved():
    schema = derive_schema(
        "Custom Nested Rule",
        spl="search index=main | stats count by user.username cluster_name src_ip",
        alert_fields={"user.username": "alice", "cluster_name": "prod", "src_ip": "10.0.1.15"},
    )

    assert schema is not None
    assert "user.username" in schema.output_fields
    assert "cluster_name" in schema.output_fields
    assert "src_ip" in schema.output_fields


def test_multivalue_names_remain_deterministic():
    schema = derive_schema(
        "Custom Multi Rule",
        spl="search index=main | stats values(user) as users, values(src_ip) as source_ips by dest",
        alert_fields={"dest": "srv1", "users": ["alice", "bob"], "source_ips": ["10.0.1.1", "10.0.1.2"]},
    )

    assert schema is not None
    assert schema.output_fields_known is True

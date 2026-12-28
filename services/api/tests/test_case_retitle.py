from app.services.case_retitle import build_live_case_title, engine_generated_title


def test_live_title_uses_rule_and_host_not_username_dump():
    title = build_live_case_title(
        alert_titles=[
            "ESCU - Windows Multiple Users Remotely Failed To Authenticate From Host - Rule",
            "ESCU - Windows Multiple Users Remotely Failed To Authenticate From Host - Rule",
        ],
        hosts=["eccairs"],
        ips=["185.123.194.29"],
        users=["0 1 a acer admin admin1 adminadmin administrator"],
    )
    assert title is not None
    assert "Failed To Authenticate" in title
    assert "eccairs" in title
    assert "adminadmin" not in title


def test_engine_generated_title_detects_old_campaign_names():
    assert engine_generated_title(
        "Correlated security activity involving 185.123.194.29, eccairs"
    )
    assert not engine_generated_title("Failed remote authentication on eccairs")

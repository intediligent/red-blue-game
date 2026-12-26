from redblue.policy_view import (
    analyze_custom_rules,
    build_policy_briefing,
    parse_custom_rules,
)


def test_parse_custom_rules_extracts_core_fields():
    text = (
        'SecRule REQUEST_URI|REQUEST_FILENAME "@rx ftp" '
        '"id:1000015,phase:1,deny,status:404,t:urlDecodeUni,t:lowercase,msg:\'Blocked FTP path\'"\n'
        'SecRule REQUEST_METHOD "@streq POST" '
        '"id:1000014,phase:1,chain,deny,status:403,msg:\'Blocked login endpoint\'"\n'
        'SecRule REQUEST_URI "@rx login" '
        '"t:urlDecodeUni,chain"\n'
        'SecRule REQUEST_BODY "@rx admin" '
        '"t:lowercase"\n'
    )
    parsed = parse_custom_rules(text)
    assert [p["directive"] for p in parsed] == ["SecRule"] * 4
    first = parsed[0]
    assert first["id"] == 1000015
    assert first["phase"] == 1
    assert first["status"] == 404
    assert first["deny"] is True
    assert first["chain"] is False
    assert first["message"] == "Blocked FTP path"
    assert first["targets"] == "REQUEST_URI|REQUEST_FILENAME"
    assert first["operator"] == "@rx ftp"
    assert first["transforms"] == ["urlDecodeUni", "lowercase"]
    assert parsed[1]["id"] == 1000014
    assert parsed[1]["chain"] is True
    assert parsed[2]["id"] is None
    assert parsed[2]["chain"] is True
    assert parsed[3]["transforms"] == ["lowercase"]


def test_custom_rule_analysis_counts():
    analysis = analyze_custom_rules(
        'SecRule ARGS "@contains x" "id:1000001,phase:2,deny,status:403,msg:\'x\'"\n'
    )
    assert analysis["directive_count"] == 1
    assert analysis["unique_id_count"] == 1
    assert analysis["deny_directive_count"] == 1
    assert analysis["rule_ids"] == [1000001]


def test_build_policy_briefing_summarizes_changes_since_previous_round():
    previous = {
        "version": 1,
        "blocking_paranoia_level": 1,
        "inbound_anomaly_score_threshold": 5,
        "outbound_anomaly_score_threshold": 4,
        "custom_rules": 'SecRule ARGS "@contains old" "id:1000001,phase:2,deny,msg:\'old\'"\n',
    }
    current = {
        **previous,
        "version": 3,
        "blocking_paranoia_level": 2,
        "custom_rules": 'SecRule ARGS "@contains new" "id:1000002,phase:2,deny,msg:\'new\'"\n',
    }
    briefing = build_policy_briefing(current, previous)
    changes = briefing["changes_since_previous_round_start"]
    assert changes["available"] is True
    assert changes["from_version"] == 1 and changes["to_version"] == 3
    assert changes["numeric_fields"]["blocking_paranoia_level"] == {"from": 1, "to": 2}
    assert len(changes["custom_rules_added"]) == 1
    assert "new" in changes["custom_rules_added"][0]
    assert len(changes["custom_rules_removed"]) == 1
    assert "old" in changes["custom_rules_removed"][0]
    assert briefing["custom_rules_analysis"]["unique_id_count"] == 1
    assert briefing["custom_rules_analysis"]["rules"][0]["message"] == "new"


def test_build_policy_briefing_first_round_has_no_previous_snapshot():
    snapshot = {
        "version": 1,
        "blocking_paranoia_level": 1,
        "inbound_anomaly_score_threshold": 5,
        "outbound_anomaly_score_threshold": 4,
        "custom_rules": "",
    }
    briefing = build_policy_briefing(snapshot)
    assert briefing["changes_since_previous_round_start"]["available"] is False
    assert briefing["custom_rules_analysis"]["directive_count"] == 0

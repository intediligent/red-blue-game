import json

import pytest

from redblue.adapters.waf import (
    WafPolicyError,
    parse_access_log,
    parse_modsec_alert,
    render_crs_setup,
    validate_custom_rules,
)
from redblue.models import WafPolicy


def test_render_crs_setup_replaces_all_three_values():
    base = (
        '"id:900000, setvar:tx.blocking_paranoia_level=1"\n'
        '"setvar:tx.inbound_anomaly_score_threshold=5,"\n'
        '"setvar:tx.outbound_anomaly_score_threshold=4"\n'
    )
    p = WafPolicy(
        blocking_paranoia_level=3,
        inbound_anomaly_score_threshold=8,
        outbound_anomaly_score_threshold=6,
    )
    out = render_crs_setup(base, p)
    assert "blocking_paranoia_level=3" in out
    assert "inbound_anomaly_score_threshold=8" in out
    assert "outbound_anomaly_score_threshold=6" in out
    assert "=5" not in out


def test_validate_custom_rules_accepts_basic_secrule():
    text = 'SecRule ARGS:foo "@contains bar" "id:1000001,phase:2,deny,status:403,msg:\'blocked\'"\n'
    assert validate_custom_rules(text).endswith("\n")


@pytest.mark.parametrize(
    "text",
    [
        "SecRuleEngine Off",
        'SecRule ARGS "@rx x" "id:42,phase:2,deny,msg:\'bad id\'"',
        'SecRule ARGS "@rx x" "id:1000001,phase:2,deny,msg:\'%{MATCHED_VAR}\'"',
        'SecRule ARGS "@rx x" "id:1000001,phase:2,exec:foo"',
        'SecRule ARGS "@rx x" "id:1000001,phase:2,deny" SecRuleEngine On',
        'SecAction "id:1000001,phase:1,pass,setvar:tx.x=1"\n'
        'SecRule ARGS "@rx x" "id:1000001,phase:2,deny"',
    ],
)
def test_validate_custom_rules_rejects_dangerous_or_invalid(text):
    with pytest.raises(WafPolicyError):
        validate_custom_rules(text)


def test_modsec_alert_parser_drops_raw_match_and_keeps_safe_fields():
    doc = {
        "transaction": {
            "unique_id": "u1",
            "request": {"method": "GET", "uri": "/?x=secret", "body": "super-secret"},
            "response": {"http_code": 403, "body": "response-secret"},
            "messages": [
                {
                    "message": "XSS Attack",
                    "details": {
                        "ruleId": "941100",
                        "severity": "2",
                        "match": "Matched Data: super-secret",
                        "data": "raw leaked data",
                    },
                }
            ],
        }
    }
    alerts = parse_modsec_alert(json.dumps(doc))
    assert len(alerts) == 1
    a = alerts[0]
    assert a["rule_id"] == "941100" and a["blocked"] is True and a["status"] == 403
    assert "super-secret" not in json.dumps(a)
    assert "raw leaked data" not in json.dumps(a)


def test_access_log_parser():
    line = '172.31.250.1 - - [26/Dec/2026:05:48:43 +0000] "GET /api/Challenges?x=1 HTTP/1.1" 200 123 "-" "ua" "-"'
    row = parse_access_log(line)
    assert row is not None
    assert row["method"] == "GET"
    assert row["path"] == "/api/Challenges?x=1"
    assert row["status"] == 200

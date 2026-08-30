from agent.advanced import (
    apply_human_checkpoint,
    sanitize_analysis,
    select_advanced_flows,
    verify_analysis,
)

def test_advanced_selection_prioritizes_security_relevant_flow():
    evidence = [
        {
            "flow_id": "large-benign",
            "protocol": "6",
            "duration": 10.0,
            "total_packets": 100,
            "total_bytes": 50000,
            "endpoint_a": {"port": 12345},
            "endpoint_b": {"port": 443},
            "a_to_b": {
                "packet_count": 50,
                "byte_count": 20000,
                "syn_count": 0,
                "syn_ack_count": 0,
                "ack_count": 50,
                "fin_count": 0,
                "rst_count": 0,
            },
            "b_to_a": {
                "packet_count": 50,
                "byte_count": 30000,
                "syn_count": 0,
                "syn_ack_count": 0,
                "ack_count": 50,
                "fin_count": 0,
                "rst_count": 0,
            },
        },
        {
            "flow_id": "small-syn-no-response",
            "protocol": "6",
            "duration": 3.0,
            "total_packets": 1,
            "total_bytes": 74,
            "endpoint_a": {"port": 40000},
            "endpoint_b": {"port": 22},
            "a_to_b": {
                "packet_count": 1,
                "byte_count": 74,
                "syn_count": 1,
                "syn_ack_count": 0,
                "ack_count": 0,
                "fin_count": 0,
                "rst_count": 0,
            },
            "b_to_a": {
                "packet_count": 0,
                "byte_count": 0,
                "syn_count": 0,
                "syn_ack_count": 0,
                "ack_count": 0,
                "fin_count": 0,
                "rst_count": 0,
            },
        },
    ]

    selected = select_advanced_flows(evidence, limit=1)

    assert selected[0]["flow_id"] == "small-syn-no-response"

def test_verify_analysis_flags_unsupported_application_protocol_claim():
    evidence = [
        {
            "flow_id": "flow-1",
            "protocol": "17",
            "endpoint_a": {"port": 443},
            "endpoint_b": {"port": 50000},
            "a_to_b": {},
            "b_to_a": {},
        }
    ]
    analysis = {
        "analysis": [
            {
                "flow_id": "flow-1",
                "interpretation": "This is DNS over HTTPS traffic.",
            }
        ]
    }

    verification = verify_analysis(analysis, evidence)

    assert not verification["passed"]
    assert verification["unsupported_claims"][0]["type"] == (
        "unsupported_application_protocol"
    )

def test_sanitize_analysis_removes_overconfident_terms():
    analysis = {
        "summary": "HTTPS traffic from a malicious attacker",
    }

    sanitized = sanitize_analysis(analysis)

    assert "HTTPS" not in sanitized["summary"]
    assert "malicious" not in sanitized["summary"]
    assert "attacker" not in sanitized["summary"]

def test_human_checkpoint_documents_escalation_rule():
    analysis = {"summary": "flow requires investigation"}

    checked = apply_human_checkpoint(analysis)

    assert checked["human_checkpoint"]["required_before_malicious_label"]

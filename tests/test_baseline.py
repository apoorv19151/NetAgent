from agent.analyzer import select_baseline_flows

def test_baseline_selection_is_deterministic():
    evidence = [
        {"flow_id": "flow-3", "total_bytes": 100},
        {"flow_id": "flow-1", "total_bytes": 300},
        {"flow_id": "flow-2", "total_bytes": 200},
        {"flow_id": "flow-4", "total_bytes": 300},
    ]

    selected = select_baseline_flows(evidence, limit=3)

    assert [flow["flow_id"] for flow in selected] == [
        "flow-1",
        "flow-4",
        "flow-2",
    ]

def test_baseline_selection_respects_limit():
    evidence = [
        {"flow_id": f"flow-{i}", "total_bytes": i}
        for i in range(20)
    ]

    selected = select_baseline_flows(evidence, limit=10)

    assert len(selected) == 10

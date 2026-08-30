from evaluation.evaluate import evaluate_cases, selection_recall

def test_selection_recall_scores_expected_flow_ids():
    selected = [
        {"flow_id": "flow-1"},
        {"flow_id": "flow-2"},
    ]

    assert selection_recall(selected, ["flow-1", "flow-3"]) == 0.5

def test_evaluation_shows_advanced_selection_gain():
    result = evaluate_cases("evaluation/cases/security_flow_cases.json")
    summary = result["summary"]

    assert summary["advanced_average"] > summary["baseline_average"]
    assert summary["unsupported_claim_guard_rate"] == 1.0

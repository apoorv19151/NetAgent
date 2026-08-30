from evaluation.compare_runs import summarize

def test_summarize_reads_trajectory_steps(tmp_path):
    trajectory = tmp_path / "run.jsonl"
    trajectory.write_text(
        "\n".join(
            [
                '{"step": "input", "mode": "baseline", "pcap": "x.pcap"}',
                '{"step": "parse", "total_packets": 10}',
                '{"step": "aggregate", "total_flows": 2}',
                (
                    '{"step": "selection", "strategy": "top_total_bytes", '
                    '"limit": 1, "selected_flow_ids": ["flow-1"]}'
                ),
                '{"step": "llm_input", "flows_analyzed": 1}',
                '{"step": "complete", "runtime_seconds": 0.5}',
            ]
        ),
        encoding="utf-8",
    )

    summary = summarize(trajectory)

    assert summary["mode"] == "baseline"
    assert summary["pcap"] == "x.pcap"
    assert summary["total_packets"] == 10
    assert summary["total_flows"] == 2
    assert summary["selected_flow_ids"] == ["flow-1"]

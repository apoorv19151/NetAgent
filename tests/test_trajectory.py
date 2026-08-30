import json

from agent.trajectory import write_trajectory

def test_write_trajectory(tmp_path):
    output = tmp_path / "trajectory.jsonl"

    records = [
        {"step": "input", "pcap": "example.pcap"},
        {"step": "complete", "runtime_seconds": 1.23},
    ]

    write_trajectory(str(output), records)

    lines = output.read_text(encoding="utf-8").splitlines()

    assert len(lines) == 2
    assert json.loads(lines[0]) == records[0]
    assert json.loads(lines[1]) == records[1]

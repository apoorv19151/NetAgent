from agent.analyzer import (
    MODEL_RATIONALE,
    SYSTEM_PROMPT,
    build_messages,
    build_user_prompt,
)


def test_build_user_prompt_embeds_flow_evidence():
    prompt = build_user_prompt(
        [
            {
                "flow_id": "flow-1",
                "total_bytes": 100,
            }
        ]
    )

    assert "Analyze these network flow evidence objects" in prompt
    assert '"flow_id": "flow-1"' in prompt
    assert '"total_bytes": 100' in prompt


def test_build_messages_preserves_system_prompt():
    messages = build_messages([])

    assert messages[0]["role"] == "system"
    assert messages[0]["content"] == SYSTEM_PROMPT
    assert messages[1]["role"] == "user"


def test_model_rationale_names_default_model():
    assert "openai/gpt-oss-120b" in MODEL_RATIONALE

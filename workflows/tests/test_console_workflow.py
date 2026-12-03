from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

import pytest

from workflows import console_workflow

ACTION_STEPS = ["agent_result", "post_result"]


class FakeContext:
    run_id = "run-123"
    task_id = "task-456"

    def __init__(
        self,
        result_text: str = "Daily summary",
        output_lines=None,
        slack_response_channel=None,
    ) -> None:
        self.result_text = result_text
        self.output_lines = output_lines or []
        self.slack_response_channel = slack_response_channel
        self.agent_calls = []
        self.step_calls = []
        self.step_results = {}
        self.slack_calls = []

    async def agent_turn(self, prompt, **kwargs):
        self.agent_calls.append((prompt, kwargs))
        return {
            "result_text": self.result_text,
            "output_lines": self.output_lines,
            "execution_id": "exec-123",
        }

    async def step(self, name, fn):
        self.step_calls.append(name)
        if name not in self.step_results:
            self.step_results[name] = await fn()
        return self.step_results[name]

    async def post_to_slack(self, channel, text, **kwargs):
        self.slack_calls.append((channel, text, kwargs))
        return {
            "channel": self.slack_response_channel or channel,
            "ts": f"123.{len(self.slack_calls)}",
        }


def scheduled_task_blocks(body: str, footer: str):
    blocks = []
    if body:
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": body},
            }
        )
    blocks.append(
        {
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": footer}],
        }
    )
    return blocks


def slack_args(index: int, **kwargs):
    return {
        "mrkdwn": True,
        "client_msg_id": f"task-456:slack:{3 + (3 * index)}",
        **kwargs,
    }


def test_handler_runs_one_scoped_agent_turn_and_delivers_its_text():
    context = FakeContext()
    footer = "Sent by <@U0123456789>'s scheduled task"

    result = asyncio.run(
        console_workflow.handler(
            {
                "prompt": "Summarize open incidents",
                "principal": "console-user-author",
                "channel": "C0123456789",
                "slack_user_id": "U0123456789",
                "scheduled_task_id": "tsk_123",
                "scheduled_task_name": "Incident summary",
            },
            context,
        )
    )

    assert len(context.agent_calls) == 1
    prompt, kwargs = context.agent_calls[0]
    assert prompt == (
        f"{console_workflow.SCHEDULED_TASK_EXECUTION_INSTRUCTIONS}\n\n"
        "Task to execute:\nSummarize open incidents\n\n"
        f"{console_workflow.SLACK_MRKDWN_INSTRUCTIONS}\n\n"
        f"{console_workflow.SLACK_CARD_INSTRUCTIONS}"
    )
    assert "lists instead of Markdown tables" not in prompt
    assert kwargs["principal"] == "console-user-author"
    assert kwargs["message_id"] == "absurd-workflow:task-456:1:user"
    assert kwargs["idempotency_key"] == (
        "absurd-workflow-agent-turn:absurd-workflow:task-456:1:user"
    )
    assert "thread_key" not in kwargs
    assert kwargs["metadata"] == {
        "scheduled_task_id": "tsk_123",
        "scheduled_task_name": "Incident summary",
    }
    assert context.step_calls == ACTION_STEPS
    assert context.slack_calls == [
        (
            "C0123456789",
            f"Daily summary\n\n{footer}",
            slack_args(
                0,
                blocks=scheduled_task_blocks("Daily summary", footer),
            ),
        )
    ]
    assert result["delivery"]["ts"] == "123.1"


def test_handler_treats_recurring_language_as_an_instruction_to_execute_now():
    context = FakeContext()
    task = (
        "Each Monday, review my Google Calendar for the upcoming "
        "Monday-through-Sunday week and my recent Slack conversations."
    )

    asyncio.run(
        console_workflow.handler(
            {
                "prompt": task,
                "principal": "console-user-author",
                "channel": "C0123456789",
                "slack_user_id": "U0123456789",
                "scheduled_task_id": "tsk_123",
            },
            context,
        )
    )

    prompt, _kwargs = context.agent_calls[0]
    assert prompt.startswith(
        "This is a run of an existing scheduled task. Execute the task now.\n"
        "NEVER create or update a scheduled task"
    )
    assert f"Task to execute:\n{task}\n\n" in prompt


def test_handler_threads_and_truncates_long_channel_results():
    response_text = "x" * (console_workflow.SLACK_MESSAGE_MAX_LENGTH + 25)
    context = FakeContext(result_text=response_text)

    result = asyncio.run(
        console_workflow.handler(
            {
                "prompt": "Summarize open incidents",
                "principal": "console-user-author",
                "channel": "C0123456789",
                "slack_user_id": "U0123456789",
                "scheduled_task_id": "tsk_123",
            },
            context,
        )
    )

    expected_chunks = (
        console_workflow.SLACK_MESSAGE_MAX_LENGTH
        + console_workflow.SLACK_MESSAGE_CHUNK_MAX_LENGTH
        - 1
    ) // console_workflow.SLACK_MESSAGE_CHUNK_MAX_LENGTH
    assert context.step_calls == ACTION_STEPS + [
        f"post_result_reply_{index}" for index in range(1, expected_chunks)
    ]
    assert len(context.slack_calls) == expected_chunks
    footer = "Sent by <@U0123456789>'s scheduled task"
    body_limit = console_workflow.SLACK_MESSAGE_MAX_LENGTH - len(footer) - 2
    assert "".join(call[1] for call in context.slack_calls) == (
        f"{response_text[:body_limit]}\n\n{footer}"
    )
    assert all(
        len(call[1]) <= console_workflow.SLACK_MESSAGE_CHUNK_MAX_LENGTH
        for call in context.slack_calls
    )
    assert context.slack_calls[0][2] == slack_args(0)
    assert all(
        call[2] == slack_args(index, thread_ts="123.1")
        for index, call in enumerate(context.slack_calls[1:-1], start=1)
    )
    final_body = context.slack_calls[-1][1].removesuffix(f"\n\n{footer}")
    assert context.slack_calls[-1][2] == slack_args(
        expected_chunks - 1,
        thread_ts="123.1",
        blocks=scheduled_task_blocks(final_body, footer),
    )
    assert result["delivery"]["ts"] == "123.1"


def test_handler_posts_long_dm_results_as_replies_to_the_first_message():
    response_text = "a" * (console_workflow.SLACK_MESSAGE_CHUNK_MAX_LENGTH * 2 + 25)
    context = FakeContext(
        result_text=response_text,
        slack_response_channel="D0123456789",
    )
    params = {
        "prompt": "Summarize open incidents",
        "principal": "console-user-author",
        "channel": "U0123456789",
        "slack_user_id": "U0123456789",
        "scheduled_task_id": "tsk_123",
    }

    result = asyncio.run(console_workflow.handler(params, context))

    assert context.step_calls == ACTION_STEPS + [
        "post_result_reply_1",
        "post_result_reply_2",
    ]
    assert "".join(call[1] for call in context.slack_calls) == (
        f"{response_text}\n\nSent by <@U0123456789>'s scheduled task"
    )
    assert all(
        len(call[1]) <= console_workflow.SLACK_MESSAGE_CHUNK_MAX_LENGTH
        for call in context.slack_calls
    )
    assert context.slack_calls[0] == (
        "U0123456789",
        "a" * console_workflow.SLACK_MESSAGE_CHUNK_MAX_LENGTH,
        slack_args(0),
    )
    assert all(
        call[0] == "D0123456789"
        and call[2] == slack_args(index, thread_ts="123.1")
        for index, call in enumerate(context.slack_calls[1:-1], start=1)
    )
    footer = "Sent by <@U0123456789>'s scheduled task"
    final_body = context.slack_calls[-1][1].removesuffix(f"\n\n{footer}")
    assert context.slack_calls[-1] == (
        "D0123456789",
        f"{final_body}\n\n{footer}",
        slack_args(
            2,
            thread_ts="123.1",
            blocks=scheduled_task_blocks(final_body, footer),
        ),
    )
    assert len(result["delivery"]["replies"]) == 2

    asyncio.run(console_workflow.handler(params, context))

    assert context.step_calls == (
        ACTION_STEPS + ["post_result_reply_1", "post_result_reply_2"]
    ) * 2
    assert len(context.slack_calls) == 3


def test_handler_delivers_canonical_result_text_instead_of_output_lines():
    body = (
        "Cold scoops kiss the cone\n"
        "Summer sunlight melts to cream\n"
        "Sweet stars on my tongue"
    )
    footer = "Sent by <@U0123456789>'s scheduled task"
    context = FakeContext(
        result_text=body,
        output_lines=["Commentary...", "Downloading packages...", "Traceback..."],
    )

    asyncio.run(
        console_workflow.handler(
            {
                "prompt": "Write a haiku about ice cream",
                "principal": "console-user-author",
                "channel": "C0123456789",
                "slack_user_id": "U0123456789",
                "scheduled_task_id": "tsk_123",
            },
            context,
        )
    )

    assert context.slack_calls == [
        (
            "C0123456789",
            f"{body}\n\n{footer}",
            slack_args(0, blocks=scheduled_task_blocks(body, footer)),
        )
    ]


def test_handler_does_not_repeat_checkpointed_slack_posts():
    context = FakeContext()
    footer = "Sent by <@U0123456789>'s scheduled task"
    params = {
        "prompt": "Summarize open incidents",
        "principal": "console-user-author",
        "channel": "C0123456789",
        "slack_user_id": "U0123456789",
        "scheduled_task_id": "tsk_123",
    }

    asyncio.run(console_workflow.handler(params, context))
    asyncio.run(console_workflow.handler(params, context))

    assert context.step_calls == ACTION_STEPS * 2
    assert context.slack_calls == [
        (
            "C0123456789",
            f"Daily summary\n\n{footer}",
            slack_args(0, blocks=scheduled_task_blocks("Daily summary", footer)),
        )
    ]


def test_handler_uses_a_generic_footer_for_an_in_flight_run_without_an_author():
    context = FakeContext()
    footer = "Sent by a scheduled task"

    asyncio.run(
        console_workflow.handler(
            {
                "prompt": "Summarize open incidents",
                "principal": "console-user-author",
                "channel": "C0123456789",
                "scheduled_task_id": "tsk_123",
            },
            context,
        )
    )

    assert context.slack_calls == [
        (
            "C0123456789",
            f"Daily summary\n\n{footer}",
            slack_args(0, blocks=scheduled_task_blocks("Daily summary", footer)),
        )
    ]


@pytest.mark.parametrize(
    "result_text",
    [
        "NO_UPDATE",
        "`NO_UPDATE`",
        "Latest message is 00:02 UTC; nothing in [03:00, 03:15).  NO_UPDATE",
        "No message in the 01:45-02:00 UTC window.\n\n*NO_UPDATE*",
    ],
)
def test_handler_skips_slack_delivery_when_the_agent_has_nothing_to_report(
    result_text: str,
):
    context = FakeContext(result_text=result_text)

    result = asyncio.run(
        console_workflow.handler(
            {
                "prompt": "Report new fills; stay silent if there are none",
                "principal": "principal-123",
                "channel": "D0123456789",
                "scheduled_task_id": "scheduled-task-123",
                "slack_user_id": "U0123456789",
            },
            context,
        )
    )

    assert context.step_calls == ["agent_result"]
    assert context.slack_calls == []
    assert result["delivery"] is None


def test_handler_delivers_replies_that_only_mention_the_skip_token_mid_text():
    context = FakeContext(result_text="NO_UPDATE last window, but 2 new fills now.")

    result = asyncio.run(
        console_workflow.handler(
            {
                "prompt": "Report new fills; stay silent if there are none",
                "principal": "principal-123",
                "channel": "D0123456789",
                "scheduled_task_id": "scheduled-task-123",
                "slack_user_id": "U0123456789",
            },
            context,
        )
    )

    assert result["delivery"] is not None
    assert len(context.slack_calls) == 1


def test_handler_rejects_missing_required_input_before_starting_an_agent():
    context = FakeContext()

    try:
        asyncio.run(console_workflow.handler({}, context))
    except ValueError as error:
        assert str(error) == "console_workflow requires prompt"
    else:
        raise AssertionError("expected invalid input to fail")

    assert context.agent_calls == []
    assert context.step_calls == []
    assert context.slack_calls == []


REPORT_CARD = {
    "root": "card",
    "elements": {
        "card": {
            "type": "Card",
            "props": {"title": "Agency workflows"},
            "children": ["kpis", "table"],
        },
        "kpis": {"type": "Fields", "props": {}, "children": ["messages"]},
        "messages": {
            "type": "Field",
            "props": {"label": "Messages", "value": 1279},
            "children": [],
        },
        "table": {
            "type": "Table",
            "props": {
                "headers": ["Agency", "Total"],
                "rows": [["ECD", "283 / 67"], ["Andzen", 253]],
                "caption": "By agency",
            },
            "children": [],
        },
    },
}
REPORT_CARD_BLOCKS = [
    {
        "type": "header",
        "text": {"type": "plain_text", "text": "Agency workflows", "emoji": True},
    },
    {"type": "section", "fields": [{"type": "mrkdwn", "text": "*Messages*\n1279"}]},
    {
        "type": "data_table",
        "caption": "By agency",
        "rows": [
            [{"type": "raw_text", "text": "Agency"}, {"type": "raw_text", "text": "Total"}],
            [{"type": "raw_text", "text": "ECD"}, {"type": "raw_text", "text": "283 / 67"}],
            [{"type": "raw_text", "text": "Andzen"}, {"type": "raw_text", "text": "253"}],
        ],
    },
]
FOOTER = "Sent by <@U0123456789>'s scheduled task"
HANDLER_INPUT = {
    "prompt": "Report agency workflows",
    "principal": "console-user-author",
    "channel": "C0123456789",
    "slack_user_id": "U0123456789",
    "scheduled_task_id": "tsk_123",
}


def card_fence(spec) -> str:
    return f"```json-render\n{json.dumps(spec)}\n```"


def section(text: str):
    return {"type": "section", "text": {"type": "mrkdwn", "text": text}}


def footer_block():
    return {"type": "context", "elements": [{"type": "mrkdwn", "text": FOOTER}]}


def test_handler_posts_a_json_render_card_in_the_report_message():
    context = FakeContext(
        result_text=f"*Summary*: 1,279 messages.\n\n{card_fence(REPORT_CARD)}\n\nSee thread."
    )

    result = asyncio.run(console_workflow.handler(HANDLER_INPUT, context))

    body = "*Summary*: 1,279 messages.\n\nSee thread."
    assert context.slack_calls == [
        (
            "C0123456789",
            f"{body}\n\n{FOOTER}",
            slack_args(0, blocks=[section(body), *REPORT_CARD_BLOCKS, footer_block()]),
        )
    ]
    assert result["card"] == {"rendered": True}


def test_handler_posts_a_card_only_reply_with_the_footer_as_text():
    context = FakeContext(result_text=card_fence(REPORT_CARD))

    asyncio.run(console_workflow.handler(HANDLER_INPUT, context))

    assert context.slack_calls == [
        (
            "C0123456789",
            FOOTER,
            slack_args(0, blocks=[*REPORT_CARD_BLOCKS, footer_block()]),
        )
    ]


def test_handler_puts_the_card_in_the_last_message_of_a_long_reply():
    long_text = "word " * 1_000
    context = FakeContext(result_text=f"{long_text}\n\n{card_fence(REPORT_CARD)}")

    asyncio.run(console_workflow.handler(HANDLER_INPUT, context))

    assert len(context.slack_calls) == 2
    assert "blocks" not in context.slack_calls[0][2]
    last_blocks = context.slack_calls[-1][2]["blocks"]
    assert last_blocks[-4:] == [*REPORT_CARD_BLOCKS, footer_block()]
    assert context.slack_calls[-1][2]["thread_ts"] == "123.1"
    assert all("json-render" not in call[1] for call in context.slack_calls)


def test_handler_drops_an_invalid_card_from_the_text():
    spec = {"root": "card", "elements": {"card": {"type": "Card", "props": {}, "children": ["x"]}}}
    context = FakeContext(result_text=f"Report\n\n{card_fence(spec)}\n\nMore")

    result = asyncio.run(console_workflow.handler(HANDLER_INPUT, context))

    assert context.slack_calls[0][1] == f"Report\n\nMore\n\n{FOOTER}"
    assert context.slack_calls[0][2]["blocks"] == [section("Report\n\nMore"), footer_block()]
    assert result["card"] == {"rendered": False, "issues": ['missing element "x"']}


def test_handler_posts_a_note_when_a_card_only_reply_cannot_render():
    spec = {"root": "card", "elements": {"card": {"type": "Card", "props": {}, "children": []}}}
    context = FakeContext(result_text=card_fence(spec))

    asyncio.run(console_workflow.handler(HANDLER_INPUT, context))

    note = console_workflow.SLACK_CARD_FAILED_NOTE
    assert context.slack_calls[0][1] == f"{note}\n\n{FOOTER}"
    assert "json-render" not in json.dumps(context.slack_calls)


def test_handler_drops_every_card_when_a_reply_has_several():
    context = FakeContext(
        result_text=f"Intro\n\n{card_fence(REPORT_CARD)}\n\nMiddle\n\n{card_fence(REPORT_CARD)}"
    )

    result = asyncio.run(console_workflow.handler(HANDLER_INPUT, context))

    assert context.slack_calls[0][1] == f"Intro\n\nMiddle\n\n{FOOTER}"
    assert result["card"] == {"rendered": False, "issues": ["2 json-render blocks in one reply"]}


def test_handler_posts_the_card_as_text_when_slack_rejects_its_blocks():
    class RejectingContext(FakeContext):
        async def post_to_slack(self, channel, text, **kwargs):
            if any(block["type"] == "data_table" for block in kwargs.get("blocks", [])):
                self.slack_calls.append((channel, text, kwargs))
                raise RuntimeError("Slack chat.postMessage failed: invalid_blocks")
            return await super().post_to_slack(channel, text, **kwargs)

    context = RejectingContext(result_text=f"Report\n\n{card_fence(REPORT_CARD)}")

    result = asyncio.run(console_workflow.handler(HANDLER_INPUT, context))

    assert len(context.slack_calls) == 2
    fallback = context.slack_calls[1]
    assert fallback[1] == f"Report\n\n{FOOTER}"
    assert fallback[2]["client_msg_id"] == context.slack_calls[0][2]["client_msg_id"]
    fallback_text = fallback[2]["blocks"][0]["text"]["text"]
    assert fallback_text.startswith("Report\n\n*Agency workflows*\n\n*Messages*: 1279")
    assert "Agency | Total" in fallback_text
    assert "ECD    | 283 / 67" in fallback_text
    assert fallback[2]["blocks"][-1] == footer_block()
    assert result["card"] == {
        "rendered": False,
        "issues": ["Slack chat.postMessage failed: invalid_blocks"],
    }


def test_handler_does_not_retry_other_slack_failures_as_text():
    class FailingContext(FakeContext):
        async def post_to_slack(self, channel, text, **kwargs):
            raise RuntimeError("Slack chat.postMessage failed: channel_not_found")

    context = FailingContext(result_text=f"Report\n\n{card_fence(REPORT_CARD)}")

    with pytest.raises(RuntimeError, match="channel_not_found"):
        asyncio.run(console_workflow.handler(HANDLER_INPUT, context))


@pytest.mark.parametrize(
    ("spec", "issue"),
    [
        (
            {"root": "t", "elements": {"t": {"type": "Text", "props": {"content": "x"}}}},
            "t: the root element must be a Card",
        ),
        (
            {
                "root": "c",
                "elements": {
                    "c": {"type": "Card", "props": {}, "children": ["a", "b"]},
                    "a": {"type": "Table", "props": {"headers": ["x"], "rows": []}},
                    "b": {"type": "Table", "props": {"headers": ["x"], "rows": []}},
                },
            },
            "at most 1 Table per message",
        ),
        (
            {
                "root": "c",
                "elements": {
                    "c": {"type": "Card", "props": {}, "children": ["a"]},
                    "a": {"type": "Table", "props": {"headers": ["x", "y"], "rows": [["1"]]}},
                },
            },
            "a: row 0 has 1 cells, expected 2",
        ),
        (
            {
                "root": "c",
                "elements": {
                    "c": {"type": "Card", "props": {}, "children": ["a"]},
                    "a": {"type": "Button", "props": {"label": "x"}},
                },
            },
            'a: unknown component "Button"',
        ),
        (
            {"root": "c", "elements": {"c": {"type": "Card", "props": {}, "children": []}}},
            "the Card needs a title, an image or at least one child",
        ),
    ],
)
def test_slack_card_rejects_specs_slackbotv2_rejects(spec, issue):
    with pytest.raises(console_workflow.SlackCardError) as error:
        console_workflow._slack_card_blocks(json.dumps(spec))
    assert issue in error.value.issues


def test_slack_card_renders_charts_sections_and_links_like_slackbotv2():
    spec = {
        "root": "c",
        "elements": {
            "c": {"type": "Card", "props": {}, "children": ["s", "d", "bar", "pie", "a"]},
            "s": {"type": "Section", "props": {}, "children": ["bold", "nested", "empty"]},
            "bold": {"type": "Text", "props": {"content": "**Top** workflows", "style": "bold"}},
            "nested": {"type": "Card", "props": {"title": "Nested", "subtitle": "sub"}},
            "empty": {"type": "Section", "props": {}, "children": []},
            "d": {"type": "Divider", "props": {}},
            "bar": {
                "type": "Chart",
                "props": {
                    "title": "Messages per day",
                    "chart": {
                        "type": "bar",
                        "categories": ["Mon", "Tue"],
                        "series": [{"name": "Msgs", "values": [10, 12.5]}],
                        "yLabel": "count",
                    },
                },
            },
            "pie": {
                "type": "Chart",
                "props": {
                    "title": "Share",
                    "chart": {"type": "pie", "segments": [{"label": "A", "value": 3}]},
                },
            },
            "a": {"type": "Actions", "props": {}, "children": ["link"]},
            "link": {
                "type": "LinkButton",
                "props": {"label": "Dashboard", "url": "https://example.com/d"},
            },
        },
    }

    # Expected output was captured from slackbotv2's buildGenerativeUiCard and
    # @chat-adapter/slack's cardToBlockKit for the same spec.
    assert console_workflow._slack_card_blocks(json.dumps(spec)) == [
        section("**Top* workflows*"),
        section("*Nested*"),
        {"type": "context", "elements": [{"type": "mrkdwn", "text": "sub"}]},
        {"type": "divider"},
        {
            "type": "data_visualization",
            "title": "Messages per day",
            "chart": {
                "type": "bar",
                "series": [
                    {
                        "name": "Msgs",
                        "data": [{"label": "Mon", "value": 10}, {"label": "Tue", "value": 12.5}],
                    }
                ],
                "axis_config": {"categories": ["Mon", "Tue"], "y_label": "count"},
            },
        },
        {
            "type": "data_visualization",
            "title": "Share",
            "chart": {"type": "pie", "segments": [{"label": "A", "value": 3}]},
        },
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Dashboard", "emoji": True},
                    "action_id": "link-https://example.com/d",
                    "url": "https://example.com/d",
                }
            ],
        },
    ]


def test_card_instructions_list_the_components_slackbotv2_documents():
    doc = (
        Path(__file__).resolve().parents[2] / "services" / "slackbotv2" / "GENERATIVE_UI.md"
    )
    if not doc.exists():
        pytest.skip("slackbotv2 is not in this checkout")
    component_line = re.compile(r"^- (\w+): \{", re.M)
    documented = set(component_line.findall(doc.read_text()))
    instructed = set(component_line.findall(console_workflow.SLACK_CARD_INSTRUCTIONS))
    assert instructed == console_workflow.SLACK_CARD_COMPONENTS
    assert documented == instructed

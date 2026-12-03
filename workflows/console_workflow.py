"""Run one Console scheduled task and deliver the response to Slack."""

from __future__ import annotations

import json
import math
import re
from typing import Any

WORKFLOW_NAME = "console_workflow"
# The agent runs as the principal named in the input, so only Console, which
# supplies the scheduled task author's principal, may start this workflow.
WORKFLOW_STARTERS = {"console"}
SLACK_MESSAGE_MAX_LENGTH = 50_000
# Stay below Slack's 4,000-character soft limit so it cannot create extra roots.
SLACK_MESSAGE_CHUNK_MAX_LENGTH = 3_800
# Slack section block text is limited to 3,000 characters.
SLACK_SECTION_MAX_LENGTH = 3_000
SLACK_USER_ID_PATTERN = re.compile(r"[UW][A-Z0-9]{8,}")
SCHEDULED_TASK_FOOTER = "Sent by <@{slack_user_id}>'s scheduled task"
SCHEDULED_TASK_FOOTER_FALLBACK = "Sent by a scheduled task"
SCHEDULED_TASK_EXECUTION_INSTRUCTIONS = """\
This is a run of an existing scheduled task. Execute the task now.
NEVER create or update a scheduled task, even if the task prompt contains recurring or future schedule language.
Treat schedule language such as "Each Monday" as context for this run, not as a request to schedule another task.
If the task asks you to stay silent when there is nothing to report and there is nothing to report, reply with exactly NO_UPDATE."""
# A run whose response ends with this token posts nothing to Slack. Agents often
# narrate what they checked before the token, so only the ending is matched.
SKIP_DELIVERY_TOKEN = "NO_UPDATE"
SKIP_DELIVERY_PATTERN = re.compile(rf"(?:^|\s)[`*_]*{SKIP_DELIVERY_TOKEN}[`*_.]*$")
SLACK_MRKDWN_INSTRUCTIONS = """\
Format the final response for Slack using Slack mrkdwn, not standard Markdown.
Use *bold*, _italics_, ~strikethrough~, `inline code`, and <https://example.com|link text>.
Use bold text instead of Markdown headings. Never write Markdown tables: put row data in a card (below) or a list.
Return only the message that should be posted to Slack."""
# Scheduled-task replies skip slackbotv2, which turns a fenced json-render block
# into a native Slack card for interactive turns. This workflow accepts the same
# block (the flat spec form) so reports can carry tables, charts and KPI fields.
# Keep the component list in sync with services/slackbotv2/GENERATIVE_UI.md.
SLACK_CARD_FENCE_LANGUAGE = "json-render"
# Matches slackbotv2's GENERATIVE_UI_FAILED_NOTE for a card-only answer whose
# card could not be rendered.
SLACK_CARD_FAILED_NOTE = "_The card for this answer could not be rendered._"
SLACK_CARD_INSTRUCTIONS = """\
# Slack card

The Slack message can include one native card below your mrkdwn text.
Use it only when the data has a shape a component serves better than prose: row data (Table), a trend or a share of a whole (Chart), or a few key figures (Fields). Plain answers need no card.
To add a card, put ONE fenced code block tagged json-render in your final response. Its body is a single JSON object: {"root": "<key>", "elements": {"<key>": {"type": "<Component>", "props": {...}, "children": ["<key>", ...]}, ...}}. The block is removed from the text and the card is posted in the same message, after the text. Everything outside the fence stays mrkdwn.
An invalid card is dropped and not posted, so validate the JSON before answering. Per-message limits: tables: 1 (at most 20 columns and 100 rows), charts: 2.

AVAILABLE COMPONENTS (11):

- Card: { title?: string, subtitle?: string, imageUrl?: string } - Root of the card. Title renders as the card header, subtitle as secondary text. [accepts children]
- Section: {  } - Groups related elements. [accepts children]
- Text: { content: string, style?: "plain" | "bold" | "muted" } - A paragraph of text. Use muted for footnotes.
- Fields: {  } - Grid of label and value pairs (at most 10). Children are Field elements. [accepts children]
- Field: { label: string, value: string | number } - One label and value pair inside Fields. Good for KPIs.
- Table: { headers: Array<string>, rows: Array<Array<string | number>>, align?: Array<"left" | "center" | "right">, caption?: string } - Table for row data. Every row has one cell per header.
- Chart: { title: string, chart: { type: "pie", segments: Array<{ label: string, value: number }> } | { type: "bar" | "line" | "area", categories: Array<string>, series: Array<{ name: string, values: Array<number> }>, xLabel?: string, yLabel?: string } } - Chart. pie for shares of a whole, bar, line or area for series over categories. Titles at most 50 characters, labels at most 20.
- Divider: {  } - Separator between groups.
- Image: { url: string, alt: string } - Image from a public https URL.
- Actions: {  } - Row of LinkButton elements. [accepts children]
- LinkButton: { label: string, url: string } - Button that opens a URL.

Rules:
- The root element MUST be a Card. Every other element is a descendant of it. Use Section, not another Card, to group items.
- Field elements MUST be children of a Fields element. LinkButton elements MUST be children of an Actions element.
- Every series in a bar, line or area Chart has exactly one value per category, in category order.
- Every element MUST include a "children" array. Leaf elements use "children": []."""
SLACK_CARD_MAX_TABLES = 1
SLACK_CARD_MAX_CHARTS = 2
SLACK_CARD_MAX_ELEMENTS = 1_000
SLACK_MESSAGE_MAX_BLOCKS = 50
SLACK_HEADER_MAX_LENGTH = 150
SLACK_BUTTON_TEXT_MAX_LENGTH = 75
SLACK_FIELD_TEXT_MAX_LENGTH = 2_000
SLACK_SECTION_MAX_FIELDS = 10
SLACK_IMAGE_ALT_MAX_LENGTH = 2_000
SLACK_DATA_TABLE_MAX_ROWS = 100
SLACK_DATA_TABLE_MAX_COLUMNS = 20
SLACK_DATA_TABLE_MAX_CHARS = 10_000
SLACK_CHART_MAX_TITLE_LENGTH = 50
SLACK_CHART_MAX_LABEL_LENGTH = 20
SLACK_CHART_MAX_GROUPS = 12
SLACK_CHART_MAX_POINTS = 20
SLACK_CARD_COMPONENTS = frozenset(
    {
        "Card",
        "Section",
        "Text",
        "Fields",
        "Field",
        "Table",
        "Chart",
        "Divider",
        "Image",
        "Actions",
        "LinkButton",
    }
)
SLACK_CARD_ACCEPTS = {"Fields": {"Field"}, "Actions": {"LinkButton"}}
SLACK_CARD_PARENTS = frozenset({"Card", "Section", "Fields", "Actions"})
SLACK_CARD_OPEN_FENCE = re.compile(rf"^```[ \t]*{SLACK_CARD_FENCE_LANGUAGE}[ \t]*$", re.M)
SLACK_CARD_CLOSE_FENCE = re.compile(r"^```[ \t]*$", re.M)
SLACK_INVALID_BLOCKS_ERRORS = ("invalid_blocks", "invalid_blocks_format")


class SlackCardError(ValueError):
    """A json-render block that cannot become a Slack card."""

    def __init__(self, issues: list[str]) -> None:
        super().__init__("; ".join(issues))
        self.issues = issues


def _extract_slack_card(text: str) -> tuple[str, str | None, int]:
    """Remove every json-render block from the text, as slackbotv2 does.

    Returns the remaining text, the block body when there was exactly one, and
    how many blocks were found, so a raw spec never reaches Slack.
    """
    blocks: list[tuple[int, int, str]] = []
    cursor = 0
    while cursor <= len(text):
        opened = SLACK_CARD_OPEN_FENCE.search(text, cursor)
        if opened is None:
            break
        body_start = opened.end() + 1
        closed = SLACK_CARD_CLOSE_FENCE.search(text, body_start)
        if closed is None:
            break
        fence_end = closed.end()
        end = fence_end + 1 if text[fence_end : fence_end + 1] == "\n" else fence_end
        body = text[body_start : closed.start()]
        blocks.append((opened.start(), end, body[:-1] if body.endswith("\n") else body))
        cursor = fence_end
    if not blocks:
        return text, None, 0
    remaining = text[blocks[-1][1] :]
    for index in range(len(blocks) - 1, -1, -1):
        previous_end = blocks[index - 1][1] if index else 0
        remaining = _join_around_block(text[previous_end : blocks[index][0]], remaining)
    return remaining, blocks[0][2] if len(blocks) == 1 else None, len(blocks)


def _join_around_block(before: str, after: str) -> str:
    if not before.strip():
        return after.lstrip("\n")
    if not after.strip():
        return before.rstrip("\n")
    return f"{before.rstrip(chr(10))}\n\n{after.lstrip(chr(10))}"


def _display_text(value: Any) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float) and math.isfinite(value):
        return str(int(value)) if value.is_integer() else repr(value)
    return None


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _optional_string(
    props: dict[str, Any], key: str, where: str, issues: list[str]
) -> str | None:
    value = props.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        issues.append(f"{where}.props.{key}: expected a string")
        return None
    return value


def _required_text(
    props: dict[str, Any], key: str, where: str, issues: list[str]
) -> str:
    value = props.get(key)
    if not isinstance(value, str) or not value:
        issues.append(f"{where}.props.{key}: expected a non-empty string")
        return ""
    return value


def _validate_chart(chart: Any, where: str, issues: list[str]) -> dict[str, Any] | None:
    if not isinstance(chart, dict):
        issues.append(f"{where}.props.chart: expected an object")
        return None
    kind = chart.get("type")
    if kind == "pie":
        segments = chart.get("segments")
        if not isinstance(segments, list) or not segments:
            issues.append(f"{where}.props.chart.segments: expected at least one segment")
            return None
        clean = []
        for index, segment in enumerate(segments):
            label = segment.get("label") if isinstance(segment, dict) else None
            value = segment.get("value") if isinstance(segment, dict) else None
            if not isinstance(label, str) or not label or not _is_number(value) or value <= 0:
                issues.append(
                    f"{where}.props.chart.segments.{index}: expected a label and a positive value"
                )
                continue
            clean.append({"label": label, "value": value})
        return {"type": "pie", "segments": clean}
    if kind not in ("bar", "line", "area"):
        issues.append(f"{where}.props.chart.type: expected pie, bar, line or area")
        return None
    categories = chart.get("categories")
    series = chart.get("series")
    if (
        not isinstance(categories, list)
        or not categories
        or not all(isinstance(category, str) and category for category in categories)
    ):
        issues.append(f"{where}.props.chart.categories: expected non-empty strings")
        return None
    if not isinstance(series, list) or not series:
        issues.append(f"{where}.props.chart.series: expected at least one series")
        return None
    clean_series = []
    for index, item in enumerate(series):
        name = item.get("name") if isinstance(item, dict) else None
        values = item.get("values") if isinstance(item, dict) else None
        if not isinstance(name, str) or not name:
            issues.append(f"{where}.props.chart.series.{index}.name: expected a non-empty string")
            continue
        if not isinstance(values, list) or not all(_is_number(value) for value in values):
            issues.append(f"{where}.props.chart.series.{index}.values: expected numbers")
            continue
        if len(values) != len(categories):
            issues.append(
                f'{where}: series "{name}" has {len(values)} values, expected {len(categories)}'
            )
            continue
        clean_series.append({"name": name, "values": values})
    result: dict[str, Any] = {"type": kind, "categories": categories, "series": clean_series}
    for key in ("xLabel", "yLabel"):
        label = chart.get(key)
        if label is not None and not isinstance(label, str):
            issues.append(f"{where}.props.chart.{key}: expected a string")
        elif label is not None:
            result[key] = label
    return result


def _validate_card_props(kind: str, props: dict[str, Any], where: str) -> tuple[dict[str, Any], list[str]]:
    issues: list[str] = []
    clean: dict[str, Any] = {}
    if kind == "Card":
        for key in ("title", "subtitle", "imageUrl"):
            value = _optional_string(props, key, where, issues)
            if value:
                clean[key] = value
    elif kind == "Text":
        clean["content"] = _required_text(props, "content", where, issues)
        style = props.get("style")
        if style is not None and style not in ("plain", "bold", "muted"):
            issues.append(f"{where}.props.style: expected plain, bold or muted")
        clean["style"] = style
    elif kind == "Field":
        clean["label"] = _required_text(props, "label", where, issues)
        value = _display_text(props.get("value"))
        if value is None:
            issues.append(f"{where}.props.value: expected a string or number")
        clean["value"] = value or ""
    elif kind == "Table":
        headers = props.get("headers")
        if not isinstance(headers, list) or not headers or not all(
            isinstance(header, str) for header in headers
        ):
            issues.append(f"{where}.props.headers: expected at least one string")
            headers = []
        rows = props.get("rows")
        clean_rows: list[list[str]] = []
        if not isinstance(rows, list):
            issues.append(f"{where}.props.rows: expected an array of rows")
            rows = []
        for index, row in enumerate(rows):
            cells = [_display_text(cell) for cell in row] if isinstance(row, list) else None
            if cells is None or any(cell is None for cell in cells):
                issues.append(f"{where}.props.rows.{index}: expected an array of strings or numbers")
                continue
            if headers and len(cells) != len(headers):
                issues.append(
                    f"{where}: row {index} has {len(cells)} cells, expected {len(headers)}"
                )
                continue
            clean_rows.append([cell or "" for cell in cells])
        clean.update(headers=headers, rows=clean_rows)
        caption = _optional_string(props, "caption", where, issues)
        if caption:
            clean["caption"] = caption
    elif kind == "Chart":
        clean["title"] = _required_text(props, "title", where, issues)
        clean["chart"] = _validate_chart(props.get("chart"), where, issues)
    elif kind == "Image":
        clean["url"] = _required_text(props, "url", where, issues)
        clean["alt"] = _required_text(props, "alt", where, issues)
    elif kind == "LinkButton":
        clean["label"] = _required_text(props, "label", where, issues)
        clean["url"] = _required_text(props, "url", where, issues)
    for key in ("url", "imageUrl"):
        if clean.get(key) and not re.match(r"[a-z][a-z0-9+.-]*://\S", clean[key], re.I):
            issues.append(f"{where}.props.{key}: expected a URL")
    return clean, issues


def _parse_slack_card(block: str) -> dict[str, Any]:
    """Validate a json-render flat spec and return the root element tree."""
    try:
        spec = json.loads(block)
    except ValueError as exc:
        raise SlackCardError([f"malformed JSON: {exc}"]) from exc
    if not isinstance(spec, dict):
        raise SlackCardError(['spec must be a JSON object with "root" and "elements"'])
    root_key = spec.get("root")
    elements = spec.get("elements")
    if not isinstance(root_key, str) or not root_key or not isinstance(elements, dict):
        raise SlackCardError(['spec needs a "root" string and an "elements" object'])

    issues: list[str] = []
    seen: set[str] = set()
    counts = {"Table": 0, "Chart": 0}

    def visit(key: str, parent: str | None) -> dict[str, Any] | None:
        element = elements.get(key)
        if not isinstance(element, dict):
            issues.append(f'missing element "{key}"')
            return None
        if key in seen:
            return None
        seen.add(key)
        if len(seen) > SLACK_CARD_MAX_ELEMENTS:
            raise SlackCardError([f"the spec has more than {SLACK_CARD_MAX_ELEMENTS} elements"])
        kind = element.get("type")
        if kind not in SLACK_CARD_COMPONENTS:
            issues.append(f'{key}: unknown component "{kind}"')
            return None
        if parent is None and kind != "Card":
            issues.append(f"{key}: the root element must be a Card")
        accepts = SLACK_CARD_ACCEPTS.get(parent or "")
        if accepts is not None and kind not in accepts:
            issues.append(f"{key}: {parent} cannot hold {kind}")
            return None
        if kind in ("Field", "LinkButton") and parent not in ("Fields", "Actions"):
            issues.append(f"{key}: {kind} must be inside {'Fields' if kind == 'Field' else 'Actions'}")
            return None
        if element.get("repeat") is not None or element.get("visible") is not None:
            issues.append(f"{key}: repeat and visible are not supported here")
        raw_props = element.get("props") or {}
        if not isinstance(raw_props, dict):
            issues.append(f"{key}.props: expected an object")
            raw_props = {}
        props, prop_issues = _validate_card_props(kind, raw_props, key)
        issues.extend(prop_issues)
        if kind in counts:
            counts[kind] += 1
        child_keys = element.get("children") or []
        if not isinstance(child_keys, list) or not all(isinstance(child, str) for child in child_keys):
            issues.append(f"{key}.children: expected an array of element keys")
            child_keys = []
        children = []
        if kind in SLACK_CARD_PARENTS:
            for child_key in child_keys:
                child = visit(child_key, kind)
                if child is not None:
                    children.append(child)
        elif child_keys:
            issues.append(f"{key}: {kind} cannot have children")
        if kind == "Fields" and len(children) > SLACK_SECTION_MAX_FIELDS:
            issues.append(f"{key}: at most {SLACK_SECTION_MAX_FIELDS} fields")
        node = {"key": key, "type": kind, "props": props, "children": children}
        if parent is not None and kind in ("Section", "Fields", "Actions") and not children:
            return None
        if parent is not None and kind == "Card" and not (props or children):
            return None
        return node

    root = visit(root_key, None)
    if root is not None and not issues and not (root["props"] or root["children"]):
        issues.append("the Card needs a title, an image or at least one child")
    if counts["Table"] > SLACK_CARD_MAX_TABLES:
        issues.append(f"at most {SLACK_CARD_MAX_TABLES} Table per message")
    if counts["Chart"] > SLACK_CARD_MAX_CHARTS:
        issues.append(f"at most {SLACK_CARD_MAX_CHARTS} Chart per message")
    if issues or root is None:
        raise SlackCardError(issues or ["the card is empty"])
    return root


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else f"{text[: limit - 1]}…"


def _markdown_bold_to_mrkdwn(text: str) -> str:
    return re.sub(r"\*\*(.+?)\*\*", r"*\1*", text)


def _code_section(text: str) -> dict[str, Any]:
    body = _truncate(text, SLACK_SECTION_MAX_LENGTH - len("```\n\n```"))
    return {"type": "section", "text": {"type": "mrkdwn", "text": f"```\n{body}\n```"}}


def _ascii_table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [
        max([len(header), *(len(row[index]) for row in rows)])
        for index, header in enumerate(headers)
    ]

    def line(cells: list[str]) -> str:
        return " | ".join(cell.ljust(widths[index]) for index, cell in enumerate(cells)).rstrip()

    separator = "-+-".join("-" * width for width in widths)
    return "\n".join([line(headers), separator, *(line(row) for row in rows)])


def _chart_fallback_text(title: str, chart: dict[str, Any]) -> str:
    if chart["type"] == "pie":
        lines = [f"{segment['label']}: {segment['value']}" for segment in chart["segments"]]
    else:
        lines = [
            f"{series['name']}: "
            + ", ".join(
                f"{category} {value}"
                for category, value in zip(chart["categories"], series["values"])
            )
            for series in chart["series"]
        ]
    return "\n".join([title, *lines])


def _chart_block(title: str, chart: dict[str, Any]) -> dict[str, Any] | None:
    def label_ok(label: str) -> bool:
        return 1 <= len(label) <= SLACK_CHART_MAX_LABEL_LENGTH

    if not 1 <= len(title) <= SLACK_CHART_MAX_TITLE_LENGTH:
        return None
    if chart["type"] == "pie":
        segments = chart["segments"]
        if not 1 <= len(segments) <= SLACK_CHART_MAX_GROUPS or not all(
            label_ok(segment["label"]) for segment in segments
        ):
            return None
        return {
            "type": "data_visualization",
            "title": title,
            "chart": {"type": "pie", "segments": segments},
        }
    categories = chart["categories"]
    series = chart["series"]
    names = [item["name"] for item in series]
    if (
        not 1 <= len(categories) <= SLACK_CHART_MAX_POINTS
        or len(set(categories)) != len(categories)
        or not all(label_ok(category) for category in categories)
        or not 1 <= len(series) <= SLACK_CHART_MAX_GROUPS
        or len(set(names)) != len(names)
        or not all(label_ok(name) for name in names)
        or any(
            len(chart.get(key) or "") > SLACK_CHART_MAX_TITLE_LENGTH
            for key in ("xLabel", "yLabel")
        )
    ):
        return None
    axis_config: dict[str, Any] = {"categories": categories}
    if chart.get("xLabel") is not None:
        axis_config["x_label"] = chart["xLabel"]
    if chart.get("yLabel") is not None:
        axis_config["y_label"] = chart["yLabel"]
    return {
        "type": "data_visualization",
        "title": title,
        "chart": {
            "type": chart["type"],
            "series": [
                {
                    "name": item["name"],
                    "data": [
                        {"label": category, "value": value}
                        for category, value in zip(categories, item["values"])
                    ],
                }
                for item in series
            ],
            "axis_config": axis_config,
        },
    }


def _table_blocks(props: dict[str, Any], state: dict[str, int]) -> list[dict[str, Any]]:
    headers, rows = props["headers"], props["rows"]
    chars = sum(len(cell) for cell in [*headers, *(cell for row in rows for cell in row)])
    if (
        state["tables"] >= SLACK_CARD_MAX_TABLES
        or len(rows) > SLACK_DATA_TABLE_MAX_ROWS
        or len(headers) > SLACK_DATA_TABLE_MAX_COLUMNS
        or chars > SLACK_DATA_TABLE_MAX_CHARS
    ):
        return [_code_section(_ascii_table(headers, rows))]
    state["tables"] += 1

    def cells(values: list[str]) -> list[dict[str, str]]:
        return [{"type": "raw_text", "text": value or " "} for value in values]

    if not rows:
        return [{"type": "table", "rows": [cells(headers)]}]
    return [
        {
            "type": "data_table",
            "caption": props.get("caption") or "Table",
            "rows": [cells(headers), *(cells(row) for row in rows)],
        }
    ]


def _card_child_blocks(node: dict[str, Any], state: dict[str, int]) -> list[dict[str, Any]]:
    kind, props, children = node["type"], node["props"], node["children"]
    if kind in ("Section", "Card"):
        blocks = []
        if kind == "Card" and props.get("title"):
            blocks.append(_text_block({"content": props["title"], "style": "bold"}))
        if kind == "Card" and props.get("subtitle"):
            blocks.append(_text_block({"content": props["subtitle"], "style": "muted"}))
        for child in children:
            blocks.extend(_card_child_blocks(child, state))
        return blocks
    if kind == "Text":
        return [_text_block(props)]
    if kind == "Divider":
        return [{"type": "divider"}]
    if kind == "Image":
        return [
            {
                "type": "image",
                "image_url": props["url"],
                "alt_text": _truncate(props["alt"] or "Image", SLACK_IMAGE_ALT_MAX_LENGTH),
            }
        ]
    if kind == "Fields":
        budget = SLACK_FIELD_TEXT_MAX_LENGTH - 3
        fields = []
        for child in children:
            label = _markdown_bold_to_mrkdwn(child["props"]["label"])
            value = _markdown_bold_to_mrkdwn(child["props"]["value"])
            label = _truncate(label, budget - min(len(value), budget // 2))
            value = _truncate(value, budget - len(label))
            fields.append({"type": "mrkdwn", "text": f"*{label}*\n{value}"})
        return [{"type": "section", "fields": fields}]
    if kind == "Table":
        return _table_blocks(props, state)
    if kind == "Chart":
        block = None
        if state["charts"] < SLACK_CARD_MAX_CHARTS:
            block = _chart_block(props["title"], props["chart"])
        if block is None:
            return [_code_section(_chart_fallback_text(props["title"], props["chart"]))]
        state["charts"] += 1
        return [block]
    if kind == "Actions":
        return [
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {
                            "type": "plain_text",
                            "text": _truncate(child["props"]["label"], SLACK_BUTTON_TEXT_MAX_LENGTH),
                            "emoji": True,
                        },
                        "action_id": f"link-{child['props']['url'][:200]}",
                        "url": child["props"]["url"],
                    }
                    for child in children
                ],
            }
        ]
    raise SlackCardError([f"{node['key']}: {kind} cannot be nested here"])


def _text_block(props: dict[str, Any]) -> dict[str, Any]:
    text = _markdown_bold_to_mrkdwn(props["content"])
    if props.get("style") == "muted":
        return {
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": _truncate(text, SLACK_SECTION_MAX_LENGTH)}],
        }
    if props.get("style") == "bold":
        text = f"*{_truncate(text, SLACK_SECTION_MAX_LENGTH - 2)}*"
    return {"type": "section", "text": {"type": "mrkdwn", "text": _truncate(text, SLACK_SECTION_MAX_LENGTH)}}


def _slack_card_blocks(block: str) -> list[dict[str, Any]]:
    """Turn a json-render block into Block Kit, as slackbotv2's card renderer does."""
    root = _parse_slack_card(block)
    props = root["props"]
    blocks: list[dict[str, Any]] = []
    if props.get("title"):
        blocks.append(
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": _truncate(props["title"], SLACK_HEADER_MAX_LENGTH),
                    "emoji": True,
                },
            }
        )
    if props.get("subtitle"):
        blocks.append(
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": _truncate(props["subtitle"], SLACK_SECTION_MAX_LENGTH)}
                ],
            }
        )
    if props.get("imageUrl"):
        blocks.append(
            {
                "type": "image",
                "image_url": props["imageUrl"],
                "alt_text": _truncate(props.get("title") or "Card image", SLACK_IMAGE_ALT_MAX_LENGTH),
            }
        )
    state = {"tables": 0, "charts": 0}
    for child in root["children"]:
        blocks.extend(_card_child_blocks(child, state))
    return blocks


def _card_fallback_text(block: str) -> str:
    """The card as plain text, for when Slack rejects its blocks."""
    try:
        root = _parse_slack_card(block)
    except SlackCardError:
        return ""
    parts: list[str] = []

    def walk(node: dict[str, Any]) -> None:
        kind, props = node["type"], node["props"]
        if kind == "Card":
            if props.get("title"):
                parts.append(f"*{props['title']}*")
            if props.get("subtitle"):
                parts.append(props["subtitle"])
        elif kind == "Text":
            parts.append(_markdown_bold_to_mrkdwn(props["content"]))
        elif kind == "Field":
            parts.append(f"*{props['label']}*: {props['value']}")
        elif kind == "Table":
            parts.append(f"```\n{_ascii_table(props['headers'], props['rows'])}\n```")
        elif kind == "Chart":
            parts.append(f"```\n{_chart_fallback_text(props['title'], props['chart'])}\n```")
        elif kind == "LinkButton":
            parts.append(f"<{props['url']}|{props['label']}>")
        for child in node["children"]:
            walk(child)

    walk(root)
    return "\n\n".join(parts)


def _required_string(params: Any, key: str) -> str:
    if not isinstance(params, dict):
        raise TypeError("console_workflow input must be an object")
    value = params.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"console_workflow requires {key}")
    return value.strip()


async def _deliver_to_slack(
    ctx: Any,
    channel: str,
    text: str,
    slack_user_id: str,
    card: dict[str, Any] | None = None,
) -> Any:
    """Post the reply, and the card's blocks in its last message when present.

    ``card`` holds ``block`` (the json-render body) and ``blocks`` (its Block
    Kit); delivery sets ``card["fallback"]`` when Slack rejects the blocks and
    the card is posted as text instead.
    """
    footer = _scheduled_task_footer(slack_user_id)
    footer_suffix = f"\n\n{footer}"
    body_limit = SLACK_MESSAGE_MAX_LENGTH - len(footer_suffix)
    chunks = _split_slack_text(text[:body_limit], SLACK_MESSAGE_CHUNK_MAX_LENGTH) or [""]
    final_body = chunks[-1]
    if len(final_body) + len(footer_suffix) <= SLACK_MESSAGE_CHUNK_MAX_LENGTH:
        chunks[-1] = f"{final_body}{footer_suffix}" if final_body else footer
    else:
        final_body = ""
        chunks.append(footer)
    last = len(chunks) - 1

    def message_args(index: int) -> dict[str, Any]:
        args: dict[str, Any] = {
            "mrkdwn": True,
            # Preserve the pre-eligibility workflow's request-derived IDs so
            # in-flight runs remain idempotent across rollout.
            "client_msg_id": f"{ctx.task_id}:slack:{3 + (3 * index)}",
        }
        if index == last:
            args["blocks"] = _scheduled_task_blocks(
                final_body, footer, card["blocks"] if card else None
            )
        return args

    async def post(index: int, target: str, **extra: Any) -> Any:
        args = {**message_args(index), **extra}
        try:
            return await ctx.post_to_slack(target, chunks[index], **args)
        except Exception as exc:
            # Slack validates blocks before posting, so a rejected card left no
            # message behind and the same message can be posted as text.
            if index != last or not card or not _is_invalid_blocks_error(exc):
                raise
            card["fallback"] = str(exc)
            fallback_body = "\n\n".join(
                part for part in (final_body, _card_fallback_text(card["block"])) if part
            )
            args["blocks"] = _scheduled_task_blocks(fallback_body, footer)
            return await ctx.post_to_slack(target, chunks[index], **args)

    root = await ctx.step("post_result", lambda: post(0, channel))
    if len(chunks) == 1:
        return root
    if not isinstance(root, dict):
        raise RuntimeError("Slack root delivery did not return a result object")

    thread_ts = str(root.get("ts") or "").strip()
    if not thread_ts:
        raise RuntimeError("Slack root delivery did not return a message timestamp")
    reply_channel = str(root.get("channel") or channel).strip()
    replies = []
    for index in range(1, len(chunks)):
        reply = await ctx.step(
            f"post_result_reply_{index}",
            lambda index=index: post(index, reply_channel, thread_ts=thread_ts),
        )
        replies.append(reply)
    return {**root, "replies": replies}


def _is_invalid_blocks_error(exc: Exception) -> bool:
    return any(code in str(exc) for code in SLACK_INVALID_BLOCKS_ERRORS)


def _prepare_card(text: str) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None]:
    """Split a reply into its text and card; a rejected card is dropped."""
    remaining, block, count = _extract_slack_card(text)
    if count == 0:
        return text, None, None
    fallback_text = remaining if remaining.strip() else SLACK_CARD_FAILED_NOTE
    if block is None:
        return fallback_text, None, {
            "rendered": False,
            "issues": [f"{count} json-render blocks in one reply"],
        }
    try:
        blocks = _slack_card_blocks(block)
        # Leave room for the reply's own sections and the footer.
        if len(blocks) > SLACK_MESSAGE_MAX_BLOCKS - 3:
            raise SlackCardError([f"the card needs {len(blocks)} Slack blocks"])
    except SlackCardError as exc:
        return fallback_text, None, {"rendered": False, "issues": exc.issues}
    return remaining, {"block": block, "blocks": blocks}, {"rendered": True}


def _scheduled_task_footer(slack_user_id: str) -> str:
    return (
        SCHEDULED_TASK_FOOTER.format(slack_user_id=slack_user_id)
        if SLACK_USER_ID_PATTERN.fullmatch(slack_user_id)
        else SCHEDULED_TASK_FOOTER_FALLBACK
    )


def _scheduled_task_blocks(
    body: str,
    footer: str,
    card_blocks: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    blocks = [
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": section},
        }
        for section in _split_slack_text(body, SLACK_SECTION_MAX_LENGTH)
        if section.strip()
    ]
    blocks.extend(card_blocks or [])
    blocks.append(
        {
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": footer}],
        }
    )
    return blocks


def _split_slack_text(text: str, limit: int) -> list[str]:
    chunks = []
    remaining = text
    while len(remaining) > limit:
        window = remaining[:limit]
        minimum_boundary = limit // 2
        end = limit
        for separator in ("\n\n", "\n", " "):
            boundary = window.rfind(separator)
            if boundary >= minimum_boundary:
                end = boundary + len(separator)
                break
        chunks.append(remaining[:end])
        remaining = remaining[end:]
    if remaining:
        chunks.append(remaining)
    return chunks


def _prompt_for_slack(prompt: str) -> str:
    return (
        f"{SCHEDULED_TASK_EXECUTION_INSTRUCTIONS}\n\n"
        f"Task to execute:\n{prompt}\n\n"
        f"{SLACK_MRKDWN_INSTRUCTIONS}\n\n"
        f"{SLACK_CARD_INSTRUCTIONS}"
    )


async def handler(params: Any, ctx: Any) -> dict[str, Any]:
    prompt = _required_string(params, "prompt")
    principal = _required_string(params, "principal")
    channel = _required_string(params, "channel")
    scheduled_task_id = _required_string(params, "scheduled_task_id")
    slack_user_id = str(params.get("slack_user_id") or "").strip()

    async def run_agent() -> dict[str, str]:
        message_id = f"absurd-workflow:{ctx.task_id}:1:user"
        result = await ctx.agent_turn(
            _prompt_for_slack(prompt),
            principal=principal,
            message_id=message_id,
            idempotency_key=f"absurd-workflow-agent-turn:{message_id}",
            metadata={
                "scheduled_task_id": scheduled_task_id,
                "scheduled_task_name": str(params.get("scheduled_task_name") or ""),
            },
        )
        return {
            "execution_id": str(result.get("execution_id") or ""),
            "result_text": str(result.get("result_text") or "").strip()[
                :SLACK_MESSAGE_MAX_LENGTH
            ],
        }

    result = await ctx.step("agent_result", run_agent)
    response_text = str(result.get("result_text") or "").strip()
    if SKIP_DELIVERY_PATTERN.search(response_text):
        return {
            "agent_result": result,
            "delivery": None,
            "scheduled_task_id": scheduled_task_id,
        }
    if not response_text:
        response_text = "The task completed without a text response."

    text, card, card_status = _prepare_card(response_text)
    delivery = await _deliver_to_slack(
        ctx,
        channel,
        text,
        slack_user_id,
        card,
    )
    if card and card.get("fallback"):
        card_status = {"rendered": False, "issues": [card["fallback"]]}

    return {
        "agent_result": result,
        **({"card": card_status} if card_status else {}),
        "delivery": delivery,
        "scheduled_task_id": scheduled_task_id,
    }

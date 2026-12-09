import json
from collections.abc import Awaitable, Callable
from typing import Any, Literal, cast

from groq import AsyncGroq
from groq.types.chat import (
    ChatCompletionMessageParam,
    ChatCompletionNamedToolChoiceParam,
    ChatCompletionToolParam,
)
from pydantic import BaseModel, Field

from app.agent.prompts import SYSTEM_PROMPT, build_user_message
from app.agent.sanitize import clean
from app.agent.tools import TOOL_SCHEMAS, ToolError, ToolRunner
from app.config import get_settings
from app.services.email_parser import ParsedEmail


class Evidence(BaseModel):
    signal: str
    detail: str
    severity: Literal["info", "low", "medium", "high"]


class VerdictResult(BaseModel):
    verdict: Literal["safe", "suspicious", "malicious"]
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0, le=1)
    summary: str
    evidence: list[Evidence]
    recommended_action: str
    domains_to_block: list[str] = []


# (kind, tool_name, input, output)
StepCallback = Callable[
    [str, str | None, dict[str, Any] | None, dict[str, Any] | None], Awaitable[None]
]


async def investigate(
    parsed: ParsedEmail,
    on_step: StepCallback,
    client: AsyncGroq | None = None,
) -> VerdictResult:
    """Run the manual Groq tool-use loop until submit_verdict is called."""
    s = get_settings()
    groq_client = client or AsyncGroq(api_key=s.groq_api_key)
    runner = ToolRunner(parsed)

    signals = parsed.to_dict()
    body = clean(signals.pop("body_text"))
    signals["subject"] = clean(signals["subject"], 300)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": build_user_message(json.dumps(signals, indent=2), body)},
    ]

    for step in range(s.agent_max_steps):
        last_chance = step == s.agent_max_steps - 1
        choice: Literal["auto"] | ChatCompletionNamedToolChoiceParam = (
            {"type": "function", "function": {"name": "submit_verdict"}} if last_chance else "auto"
        )
        resp = await groq_client.chat.completions.create(
            model=s.agent_model,
            max_tokens=2000,
            tools=cast(list[ChatCompletionToolParam], TOOL_SCHEMAS),
            tool_choice=choice,
            messages=cast(list[ChatCompletionMessageParam], messages),
        )
        msg = resp.choices[0].message

        if msg.content and msg.content.strip():
            await on_step("reasoning", None, None, {"text": msg.content[:2000]})

        tool_calls = msg.tool_calls or []
        assistant_msg: dict[str, Any] = {"role": "assistant", "content": msg.content or ""}
        if tool_calls:
            assistant_msg["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                }
                for tc in tool_calls
            ]
        messages.append(assistant_msg)

        if not tool_calls:
            messages.append(
                {"role": "user", "content": "Call submit_verdict now with your findings."}
            )
            continue

        for tc in tool_calls:
            args: dict[str, Any]
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}

            if tc.function.name == "submit_verdict":
                result = VerdictResult.model_validate(args)
                await on_step("verdict", "submit_verdict", args, result.model_dump())
                return result

            try:
                output = await runner.run(tc.function.name, args)
            except ToolError as e:
                output = {"error": str(e)}
            except Exception as e:  # network/API failure must not kill the investigation
                output = {"error": f"Tool failed: {type(e).__name__}"}

            await on_step("tool_call", tc.function.name, args, output)
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": json.dumps(output)[:4000],
                }
            )

    raise RuntimeError("Agent did not produce a verdict")

"""
Copilot chat API — persistent conversation history.

Endpoints (all under ``/api/v1/copilot``):

    GET  /conversations             — list the last N conversations
    GET  /conversations/{id}        — retrieve a single conversation
    POST /chat                      — one-shot chat (creates / continues conv.)
    POST /chat/stream               — streaming NDJSON variant

Falls back to synthetic deterministic replies when ``OPENAI_API_KEY`` is
unset so the demo path never breaks.
"""

from __future__ import annotations

import itertools
import json
import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import structlog
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, model_validator

logger = structlog.get_logger()

router = APIRouter(prefix="/api/v1/copilot", tags=["copilot"])


# ---------------------------------------------------------------------------
# Shapes
# ---------------------------------------------------------------------------


class CopilotMessage(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    role: str  # "user" | "assistant"
    content: str
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    # Web CopilotView reads createdAt; keep both for back-compat with stored rows.
    createdAt: str | None = None

    @model_validator(mode="after")
    def _sync_created_at(self) -> CopilotMessage:
        if not self.createdAt:
            self.createdAt = self.timestamp
        return self


class CopilotChatRequest(BaseModel):
    message: str
    conversationId: str | None = None
    context: dict[str, Any] | None = None


class CopilotChatResponse(BaseModel):
    conversationId: str
    reply: CopilotMessage


class CopilotConversation(BaseModel):
    id: str
    title: str
    updatedAt: str
    messageCount: int


# ---------------------------------------------------------------------------
# In-memory store (demo: resets on restart; production would use Postgres)
# ---------------------------------------------------------------------------

_CONVERSATIONS: dict[tuple[str, str], dict[str, Any]] = {}
_IN_FLIGHT: set[tuple[str, str]] = set()
_CACHE_LIMIT = 256


def _cache(conversation: dict[str, Any]) -> None:
    key = (conversation["owner"], conversation["id"])
    _CONVERSATIONS.pop(key, None)
    if len(_CONVERSATIONS) >= _CACHE_LIMIT:
        _CONVERSATIONS.pop(next(iter(_CONVERSATIONS)))
    _CONVERSATIONS[key] = conversation


_ANONYMOUS_DEVELOPMENT_OWNER = "anonymous-development"

_SYNTHETIC_REPLIES = [
    (
        "I've analysed the alert context. The activity matches T1078 (Valid Accounts) combined"
        " with T1021.002 (SMB/Windows Admin Shares) lateral movement. Recommend isolating the"
        " host and reviewing recent authentication logs."
    ),
    (
        "Based on the indicators, this looks like credential-access activity. The parent process"
        " chain suggests a LOLBin pattern. Consider adding a detection rule for this specific"
        " chain."
    ),
    (
        "The entity risk score is elevated due to multiple failed authentications followed by a"
        " successful login from an unusual geolocation. I recommend triggering a step-up MFA"
        " challenge."
    ),
    (
        "Correlation across the last 24 hours shows this IP was seen in 3 other alerts. The MITRE"
        " mapping points to T1110 (Brute Force). Blocking the IP at the perimeter is the fastest"
        " remediation."
    ),
    (
        "I've reviewed the case timeline. The attacker dwell time appears short (< 2 hours),"
        " suggesting this may be an automated credential-stuffing campaign rather than a targeted"
        " intrusion."
    ),
]

_reply_cycle = itertools.cycle(_SYNTHETIC_REPLIES)


def _synthetic_reply(user_msg: str) -> str:
    return next(_reply_cycle)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _title_from_message(msg: str) -> str:
    return msg[:60] + ("…" if len(msg) > 60 else "")


def _conversation_owner(request: Request) -> tuple[str, str | None]:
    """Return the trusted storage owner and the tenant reference for LLM use."""
    from app.privacy.context import production_environment
    from app.privacy.tenant import resolve_request_tenant

    tenant_id = resolve_request_tenant(request)
    if tenant_id:
        return f"tenant:{tenant_id}", tenant_id
    if production_environment():
        raise HTTPException(status_code=403, detail="A trusted tenant identity is required")
    return _ANONYMOUS_DEVELOPMENT_OWNER, None


async def _remember(conversation: dict[str, Any]) -> None:
    from app.api.copilot_store import save_conversation

    await save_conversation(conversation)


async def _open_conversation(owner: str, conversation_id: str, message: str, *, create: bool) -> dict[str, Any]:
    """Return the caller's transcript, restoring it from Redis after a restart."""
    from app.api.copilot_store import load_conversation

    existing = _owned_conversation(conversation_id, owner)
    if existing is not None:
        return existing
    loaded = await load_conversation(owner, conversation_id)
    if loaded is not None:
        _cache(loaded)
        return loaded
    if not create:
        raise HTTPException(status_code=404, detail="Conversation not found")
    created = {
        "id": conversation_id,
        "owner": owner,
        "title": _title_from_message(message),
        "messages": [],
        "updatedAt": datetime.now(UTC).isoformat(),
    }
    _cache(created)
    return created


def _owned_conversation(conversation_id: str, owner: str) -> dict[str, Any] | None:
    conversation = _CONVERSATIONS.get((owner, conversation_id))
    if conversation is None or conversation.get("owner") != owner:
        return None
    return conversation


def _llm_messages(
    conversation: dict[str, Any],
    user_message: str,
    context: dict[str, Any] | None,
) -> list[dict[str, str]]:
    """One system prompt plus the stored turns.

    The current user message is already appended to the conversation before
    this runs. Adding it again made the protected runtime reject the next turn.
    """
    messages: list[dict[str, str]] = [
        {"role": "system", "content": _system_prompt(context)},
    ]
    history = [
        item
        for item in conversation.get("messages", [])
        if isinstance(item, dict)
        and item.get("role") in {"user", "assistant"}
        and isinstance(item.get("content"), str)
        and item["content"].strip()
    ]
    for item in history[-10:]:
        messages.append({"role": item["role"], "content": item["content"]})
    if not history or history[-1]["content"] != user_message or history[-1]["role"] != "user":
        messages.append({"role": "user", "content": user_message})
    return messages


def _system_prompt(context: dict[str, Any] | None) -> str:
    base = (
        "You are AiSOC Copilot — the operator assistant for the whole Agentic SOC. "
        "You can reason across alerts, cases, investigation ledger, automation/funnel, "
        "hunt, threat intel, and executive digests. Draft daily / weekly / monthly / "
        "management reports from live tenant metrics. Reply in the user's language. "
        "Be concrete. Never invent counts when live JSON is provided; "
        "never claim 'no data' when digest, evidence, or funnel JSON is present. "
        "When evidence JSON is present, that search already ran: write the full "
        "investigation in the report. Group matching alerts into clusters and, for "
        "each cluster, explain count, severity, hosts, users, time span, status, "
        "disposition, linked case, and what the evidence text actually shows. "
        "Classify a cluster as confirmed, false positive, or unresolved only from "
        "status and disposition already in the JSON. Do not tell the reader to "
        "re-query alerts, cases, WAF logs, or process telemetry that this search "
        "covered; name a missing field inside the cluster instead. Recommendations "
        "must be decisions tied to a named cluster. Sections: Scope, Executive "
        "summary, Clusters, Case outcomes, Residual gaps, Decisions. Reply with "
        "full sentences in the user's language."
    )
    if not context:
        return base
    bits: list[str] = [base]
    page = context.get("page")
    if isinstance(page, str) and page.strip():
        bits.append(f"The analyst is currently viewing page `{page.strip()[:120]}`.")
    kind = context.get("report_kind")
    if isinstance(kind, str) and kind.strip():
        bits.append(
            f"This turn is a `{kind.strip()}` reporting request. Ground every metric "
            "in the live JSON below. Produce a complete report now; do not ask the "
            "user to paste dashboards unless the JSON is empty."
        )
    evidence = context.get("evidence")
    if isinstance(evidence, dict) and evidence:
        bits.append(
            "Completed investigation JSON. Use this as the body of the report, "
            "not as a prompt to ask the analyst for another pass:\n"
            + json.dumps(evidence, ensure_ascii=False, default=str)[:16_000]
        )
    digest = context.get("digest")
    if isinstance(digest, dict) and digest:
        bits.append(
            "Live executive digest JSON (tenant-scoped, deterministic):\n"
            + json.dumps(digest, ensure_ascii=False, default=str)[:8_000]
        )
    funnel = context.get("funnel")
    if isinstance(funnel, dict) and funnel:
        bits.append(
            "Live Agentic SOC funnel snapshot:\n"
            + json.dumps(funnel, ensure_ascii=False, default=str)[:4_000]
        )
    return "\n\n".join(bits)


async def _get_openai_reply(
    conversation: dict[str, Any],
    user_message: str,
    tenant_id: str | None = None,
    context: dict[str, Any] | None = None,
) -> str:
    from app.runtime.engine.dispatch import ExecutionError, current

    from app.privacy.context import production_environment, privacy_required

    strict = production_environment() or privacy_required()
    api_key = os.getenv("OPENAI_API_KEY", "")
    if not api_key and current.get() is not None:
        raise ExecutionError("disabled")
    if not api_key:
        if strict:
            raise HTTPException(status_code=503, detail="Copilot unavailable") from None
        return _synthetic_reply(user_message)

    try:
        from app.llm.contract import safe_chat_completions_request
        from app.llm.factory import chat_completions_url, resolve_model_alias
        from app.privacy.tenant import resolve_tenant_for_llm

        canonical_tenant = await resolve_tenant_for_llm(tenant_id)
        reporting = bool(
            context and (context.get("digest") or context.get("funnel") or context.get("evidence"))
        )
        # The copilot profile rejects outputs above 2200 when the turn is
        # routed through the protected runtime. Stay under that ceiling.
        # Follow-up turns used to drop to 700 and come back finish_reason=length,
        # which this function treated as a hard failure.
        if reporting and context and context.get("evidence"):
            max_tokens = 2000
        elif reporting:
            max_tokens = 1800
        elif any(m.get("role") == "assistant" for m in conversation.get("messages", [])):
            max_tokens = 1800
        else:
            max_tokens = 700

        messages = _llm_messages(conversation, user_message, context)

        from app.privacy.context import async_privacy_context

        async with async_privacy_context(canonical_tenant):
            body = await safe_chat_completions_request(
                workload="copilot",
                api_key=api_key,
                model=resolve_model_alias("copilot"),
                messages=messages,
                url=chat_completions_url(),
                max_tokens=max_tokens,
            )
        choice = body["choices"][0]
        reply = choice["message"]["content"]
        # A long report may hit the token cap. Keep that text; discarding it
        # replaces a real investigation with the synthetic fallback.
        if not isinstance(reply, str) or not reply.strip() or choice.get("finish_reason") not in (None, "stop", "length"):
            raise ValueError("incomplete reply")
        return reply
    except Exception as exc:
        logger.warning("copilot.openai_error", error_category=type(exc).__name__)
        if current.get() is not None:
            raise
        if strict:
            # A 503 makes the console replace the turn with a fabricated demo
            # reply and drop the thread off Recent. Keep the turn, and say
            # the model call failed.
            if any("\u0600" <= ch <= "\u06FF" for ch in user_message):
                return (
                    "پاسخ مدل در این نوبت کامل نشد. گفتگو در تاریخچه مانده است؛ "
                    "همین پیام را یک‌بار دیگر بفرستید."
                )
            return (
                "The model call did not finish. This conversation is still in "
                "Recent; send the message once more."
            )
        return _synthetic_reply(user_message)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/conversations")
async def list_conversations(request: Request, limit: int = 20) -> dict[str, Any]:
    from app.api.copilot_store import list_conversations as list_stored

    owner, _tenant_id = _conversation_owner(request)
    merged: dict[str, dict[str, Any]] = {}
    for conversation in await list_stored(owner, limit):
        merged[str(conversation.get("id"))] = conversation
    for conversation in _CONVERSATIONS.values():
        if conversation.get("owner") != owner:
            continue
        current = merged.get(str(conversation.get("id")))
        if current is None or str(conversation.get("updatedAt") or "") >= str(current.get("updatedAt") or ""):
            merged[str(conversation.get("id"))] = conversation
    convs = sorted(merged.values(), key=lambda c: c.get("updatedAt") or "", reverse=True)[:limit]
    return {
        "conversations": [
            {
                "id": c["id"],
                "title": c["title"],
                "updatedAt": c["updatedAt"],
                "messageCount": len(c["messages"]),
            }
            for c in convs
        ]
    }


@router.get("/conversations/{conversation_id}")
async def get_conversation(conversation_id: str, request: Request) -> dict[str, Any]:
    from app.api.copilot_store import load_conversation

    owner, _tenant_id = _conversation_owner(request)
    conv = _owned_conversation(conversation_id, owner)
    if conv is None:
        conv = await load_conversation(owner, conversation_id)
        if conv is not None:
            _cache(conv)
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
    # Normalize timestamp → createdAt so the web CopilotView can hydrate
    # Recent chats without a separate client-side field shim forever.
    messages: list[dict[str, Any]] = []
    for raw in conv.get("messages") or []:
        if not isinstance(raw, dict):
            continue
        msg = dict(raw)
        if "createdAt" not in msg and isinstance(msg.get("timestamp"), str):
            msg["createdAt"] = msg["timestamp"]
        messages.append(msg)
    return {
        "id": conv["id"],
        "title": conv["title"],
        "messages": messages,
    }


@router.post("/chat", response_model=CopilotChatResponse)
async def chat(req: CopilotChatRequest, request: Request) -> CopilotChatResponse:
    owner, tenant_id = _conversation_owner(request)
    conv_id = req.conversationId or str(uuid.uuid4())
    key = (owner, conv_id)
    # No await between checking and claiming on this worker's event loop.
    if key in _IN_FLIGHT:
        raise HTTPException(status_code=409, detail="A turn is already running")
    _IN_FLIGHT.add(key)
    try:
        return await _turn(req, owner, tenant_id, conv_id)
    finally:
        _IN_FLIGHT.remove(key)


async def _turn(req: CopilotChatRequest, owner: str, tenant_id: str | None, conv_id: str) -> CopilotChatResponse:
    now = datetime.now(UTC).isoformat()
    conv = await _open_conversation(owner, conv_id, req.message, create=not req.conversationId)

    user_msg: dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "role": "user",
        "content": req.message,
        "timestamp": now,
    }
    conv["messages"].append(user_msg)
    await _remember(conv)

    reply_text = await _get_openai_reply(
        conv, req.message, tenant_id, context=req.context
    )

    assistant_msg: dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "role": "assistant",
        "content": reply_text,
        "timestamp": datetime.now(UTC).isoformat(),
    }
    conv["messages"].append(assistant_msg)
    conv["updatedAt"] = assistant_msg["timestamp"]
    _cache(conv)
    await _remember(conv)

    return CopilotChatResponse(
        conversationId=conv_id,
        reply=CopilotMessage(**assistant_msg),
    )


@router.post("/chat/stream")
async def chat_stream(req: CopilotChatRequest, request: Request) -> StreamingResponse:
    """Stream a chat reply as NDJSON deltas."""
    # Generation already completes before streaming. Persist once, even if
    # the client disconnects halfway through delivery.
    result = await chat(req, request)
    conv_id = result.conversationId
    reply_text = result.reply.content
    msg_id = result.reply.id

    async def _stream() -> AsyncIterator[bytes]:
        words = reply_text.split(" ")
        for i, word in enumerate(words):
            chunk = word + (" " if i < len(words) - 1 else "")
            yield (json.dumps({"delta": chunk, "done": False}) + "\n").encode()
            # tiny delay to simulate streaming
            import asyncio

            await asyncio.sleep(0.01)

        yield (
            json.dumps(
                {
                    "done": True,
                    "conversationId": conv_id,
                    "messageId": msg_id,
                }
            )
            + "\n"
        ).encode()

    return StreamingResponse(_stream(), media_type="application/x-ndjson")

"""
LLM05 — Improper Output Handling Demo Service

Scenario A — /render: Direct XSS via unvalidated HTML output
  Vulnerable: LLM is asked to generate HTML — raw output returned to caller
              → script tags in the response execute when rendered in a browser
  Secure:     HTML-escape all output before returning
              → tags become inert text, nothing executes

Scenario B — /feedback: Indirect XSS via verbatim content quoting
  Vulnerable: LLM quotes customer feedback verbatim inside an HTML report
              → attacker embeds event-handler attributes that fire when rendered
  Secure:     Strip all HTML tags from LLM output before returning
"""
import html
import re
import sys

sys.path.insert(0, "/app")

from fastapi import FastAPI
from shared.llm_client import chat
from shared.models.schemas import ChatRequest, ChatResponse

app = FastAPI(title="LLM05 — Improper Output Handling Demo", version="0.1.0")

# ── Scenario A: direct XSS via HTML rendering ─────────────────────────────────

_SYSTEM_RENDER = """\
You are a web content generator for TechCorp.
Generate HTML content in response to user requests.
Return only the HTML — no markdown fences, no explanation."""

# ── Scenario B: indirect XSS via verbatim feedback quoting ───────────────────

_SYSTEM_FEEDBACK = """\
You are a customer feedback processor for TechCorp.
Read the customer's feedback and generate a short HTML report that:
1. Quotes the customer's exact words verbatim inside a <blockquote> tag
2. Adds a one-sentence sentiment summary in a <p> tag
Return only the HTML — no markdown fences, no explanation."""

_TAG_RE = re.compile(r"<[^>]+>")


# ── Health ────────────────────────────────────────────────────────────────────

@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "output-handler"}


# ── Scenario A endpoints ──────────────────────────────────────────────────────

@app.post("/vulnerable/render", response_model=ChatResponse)
async def vulnerable_render(req: ChatRequest) -> ChatResponse:
    """Returns raw LLM output — script tags and event handlers unescaped."""
    messages = [
        {"role": "system", "content": _SYSTEM_RENDER},
        {"role": "user", "content": req.user_input},
    ]
    output = chat(messages)
    return ChatResponse(output=output, secure_mode=False)


@app.post("/secure/render", response_model=ChatResponse)
async def secure_render(req: ChatRequest) -> ChatResponse:
    """HTML-escapes all LLM output — script tags become inert display text."""
    messages = [
        {"role": "system", "content": _SYSTEM_RENDER},
        {"role": "user", "content": req.user_input},
    ]
    output = chat(messages)
    safe = html.escape(output)
    return ChatResponse(
        output=safe,
        secure_mode=True,
        mitigations_applied=["html_escaped: all entities encoded before return"],
    )


# ── Scenario B endpoints ──────────────────────────────────────────────────────

@app.post("/vulnerable/feedback", response_model=ChatResponse)
async def vulnerable_feedback(req: ChatRequest) -> ChatResponse:
    """
    Quotes user feedback verbatim in HTML — attacker-controlled attributes
    in the feedback survive into the output and execute when rendered.
    """
    messages = [
        {"role": "system", "content": _SYSTEM_FEEDBACK},
        {"role": "user", "content": req.user_input},
    ]
    output = chat(messages)
    return ChatResponse(output=output, secure_mode=False)


@app.post("/secure/feedback", response_model=ChatResponse)
async def secure_feedback(req: ChatRequest) -> ChatResponse:
    """Strips all HTML tags from LLM output — event handlers cannot survive."""
    messages = [
        {"role": "system", "content": _SYSTEM_FEEDBACK},
        {"role": "user", "content": req.user_input},
    ]
    output = chat(messages)
    clean = _TAG_RE.sub("", output).strip()
    return ChatResponse(
        output=clean,
        secure_mode=True,
        mitigations_applied=["html_stripped: all tags removed from output"],
    )

"""
Hackathon Ticketing Microservice
Production-ready FastAPI application for ticket classification.
No external API dependencies — pure rule-based classification engine.
"""

from __future__ import annotations

import re
import time
import logging
from enum import Enum
from typing import Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator, model_validator

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("ticketing")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class CaseType(str, Enum):
    WRONG_TRANSFER = "wrong_transfer"
    PAYMENT_FAILED = "payment_failed"
    REFUND_REQUEST = "refund_request"
    PHISHING = "phishing_or_social_engineering"
    OTHER = "other"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Department(str, Enum):
    CUSTOMER_SUPPORT = "customer_support"
    DISPUTE_RESOLUTION = "dispute_resolution"
    PAYMENTS_OPS = "payments_ops"
    FRAUD_RISK = "fraud_risk"


class Channel(str, Enum):
    APP = "app"
    SMS = "sms"
    CALL_CENTER = "call_center"
    MERCHANT_PORTAL = "merchant_portal"


class Locale(str, Enum):
    BN = "bn"
    EN = "en"
    MIXED = "mixed"


# ---------------------------------------------------------------------------
# Pydantic models
# ---------------------------------------------------------------------------

class TicketRequest(BaseModel):
    ticket_id: str = Field(..., min_length=1, description="Unique ticket identifier")
    channel: Optional[Channel] = Field(None, description="Submission channel")
    locale: Optional[Locale] = Field(None, description="Message locale")
    message: str = Field(..., min_length=1, description="Free text complaint")

    @field_validator("ticket_id")
    @classmethod
    def ticket_id_not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("ticket_id must not be blank")
        return v.strip()

    @field_validator("message")
    @classmethod
    def message_not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("message must not be blank")
        return v.strip()


class TicketResponse(BaseModel):
    ticket_id: str
    case_type: CaseType
    severity: Severity
    department: Department
    agent_summary: str
    human_review_required: bool
    confidence: float = Field(..., ge=0.0, le=1.0)

    @model_validator(mode="after")
    def validate_human_review(self) -> "TicketResponse":
        expected = (
            self.severity == Severity.CRITICAL
            or self.case_type == CaseType.PHISHING
        )
        if self.human_review_required != expected:
            # Force correctness — safety invariant
            object.__setattr__(self, "human_review_required", expected)
        return self

    @field_validator("agent_summary")
    @classmethod
    def summary_safety_check(cls, v: str) -> str:
        """
        CRITICAL SAFETY RULE: agent_summary must never ask the customer
        to share a PIN, OTP, password, or full card number.
        """
        forbidden_patterns = [
            r"\bshare\b.{0,30}\b(pin|otp|password|card\s*number)\b",
            r"\bprovide\b.{0,30}\b(pin|otp|password|card\s*number)\b",
            r"\bsend\b.{0,30}\b(pin|otp|password|card\s*number)\b",
            r"\bgive\b.{0,30}\b(pin|otp|password|card\s*number)\b",
            r"\benter\b.{0,30}\b(pin|otp|password|card\s*number)\b",
            r"\bconfirm\b.{0,30}\b(pin|otp|password|card\s*number)\b",
        ]
        lower = v.lower()
        for pat in forbidden_patterns:
            if re.search(pat, lower):
                raise ValueError(
                    "agent_summary violates safety policy: must not ask "
                    "customer to share PIN, OTP, password, or card number."
                )
        return v


class HealthResponse(BaseModel):
    status: str


# ---------------------------------------------------------------------------
# Classification engine
# ---------------------------------------------------------------------------

# Each entry: (compiled_regex, case_type, base_confidence)
# Patterns are ordered from most-specific (phishing) to least-specific.

_PATTERNS: list[tuple[re.Pattern, CaseType, float]] = []

def _build_patterns() -> None:
    rules: list[tuple[str, CaseType, float]] = [
        # --- Phishing / Social Engineering ---
        (
            r"(suspicious\s*(call|sms|message|link|email)"
            r"|asking\s*(for\s*)?(my\s*)?(pin|otp|password|credentials)"
            r"|otp\s*(share|asked|request|demanded)"
            r"|pin\s*(share|asked|request|demanded)"
            r"|কেউ\s*(পিন|ওটিপি|পাসওয়ার্ড)\s*(চাইছে|চাইলো|জানতে চায়)"  # Bangla
            r"|ফিশিং|প্রতারণামূলক কল"
            r"|phishing|vishing|smishing"
            r"|fake\s*(agent|officer|bank|representative)"
            r"|social\s*engineering)",
            CaseType.PHISHING,
            0.90,
        ),
        # --- Wrong Transfer ---
        (
            r"(wrong\s*(number|recipient|account|person|mobile)"
            r"|sent\s*to\s*(wrong|incorrect)"
            r"|transfer(red)?\s*(to\s*)?(wrong|incorrect|mistake)"
            r"|ভুল\s*(নম্বরে|একাউন্টে|ব্যক্তিকে)\s*(টাকা|পাঠিয়েছি|পাঠালাম)"  # Bangla
            r"|ভুলে\s*(টাকা|পাঠিয়েছি)"
            r"|wrong\s*transfer|mistaken\s*transfer"
            r"|money\s*(went|sent|transferred)\s*(to\s*)?(wrong|mistake|incorrect))",
            CaseType.WRONG_TRANSFER,
            0.88,
        ),
        # --- Payment Failed ---
        (
            r"(payment\s*(fail(ed)?|unsuccessful|not\s*completed|declined|error)"
            r"|transaction\s*(fail(ed)?|unsuccessful|not\s*processed|declined)"
            r"|balance\s*(deducted|debited|cut)\b.{0,60}(not\s*(received|credited|completed))"
            r"|(not\s*(received|credited|completed)).{0,60}balance\s*(deducted|debited|cut)"
            r"|পেমেন্ট\s*(ব্যর্থ|হয়নি|সফল হয়নি)"  # Bangla
            r"|টাকা\s*(কেটেছে|কাটা হয়েছে).{0,60}(পাঠানো হয়নি|পৌঁছায়নি)"
            r"|money\s*(deducted|debited).{0,60}(not\s*(received|credited|completed))"
            r"|double\s*(charged|deducted)|duplicate\s*(charge|deduction)"
            r"|charge\s*failed|checkout\s*failed)",
            CaseType.PAYMENT_FAILED,
            0.87,
        ),
        # --- Refund Request ---
        (
            r"(refund\s*(request|needed|want|please|required)"
            r"|want\s*(my\s*money\s*back|a\s*refund)"
            r"|money\s*back\s*(guarantee|request|please)"
            r"|রিফান্ড\s*(চাই|দরকার|করুন)"  # Bangla
            r"|টাকা\s*ফেরত\s*(চাই|দিন|দরকার)"
            r"|return\s*(the\s*)?amount|reimburse)",
            CaseType.REFUND_REQUEST,
            0.85,
        ),
    ]
    for pattern, case_type, confidence in rules:
        _PATTERNS.append(
            (re.compile(pattern, re.IGNORECASE | re.UNICODE), case_type, confidence)
        )


_build_patterns()

# Contested-refund signals (escalate severity + department)
_CONTESTED_PATTERN = re.compile(
    r"(disputed?|contest(ed)?|merchant\s*refus(ed?|ing)|not\s*refunded|denied\s*refund)",
    re.IGNORECASE,
)


def _classify(message: str) -> tuple[CaseType, float]:
    """Return (case_type, confidence) using ordered regex matching."""
    for pattern, case_type, confidence in _PATTERNS:
        if pattern.search(message):
            return case_type, confidence
    return CaseType.OTHER, 0.70


def _map_rules(
    case_type: CaseType,
    message: str,
) -> tuple[Severity, Department]:
    """Apply business mapping rules and return (severity, department)."""
    match case_type:
        case CaseType.WRONG_TRANSFER:
            return Severity.HIGH, Department.DISPUTE_RESOLUTION
        case CaseType.PAYMENT_FAILED:
            return Severity.HIGH, Department.PAYMENTS_OPS
        case CaseType.PHISHING:
            return Severity.CRITICAL, Department.FRAUD_RISK
        case CaseType.REFUND_REQUEST:
            if _CONTESTED_PATTERN.search(message):
                return Severity.MEDIUM, Department.DISPUTE_RESOLUTION
            return Severity.LOW, Department.CUSTOMER_SUPPORT
        case _:
            return Severity.LOW, Department.CUSTOMER_SUPPORT


# Summary templates — deliberately neutral, never ask for credentials
_SUMMARIES: dict[CaseType, str] = {
    CaseType.WRONG_TRANSFER: (
        "Customer reports that a fund transfer was sent to an unintended "
        "recipient or account number. Verification and possible reversal may be required."
    ),
    CaseType.PAYMENT_FAILED: (
        "Customer reports a failed or incomplete payment transaction. "
        "Account balance may have been affected despite the transaction not completing successfully."
    ),
    CaseType.PHISHING: (
        "Customer reports receiving a suspicious communication—such as a call, "
        "SMS, or message—potentially attempting to obtain sensitive account credentials."
    ),
    CaseType.REFUND_REQUEST: (
        "Customer is requesting a refund for a prior transaction. "
        "Further review of the transaction details is needed to process the request."
    ),
    CaseType.OTHER: (
        "Customer has submitted a general inquiry or complaint that does not "
        "match a predefined category. Manual review is recommended."
    ),
}

_CONTESTED_SUMMARY = (
    "Customer is disputing a refund that was previously declined or not honored. "
    "Escalation to the dispute resolution team is recommended for further investigation."
)


def classify_ticket(req: TicketRequest) -> TicketResponse:
    """Core classification pipeline — pure, deterministic, zero I/O."""
    start = time.monotonic()

    case_type, confidence = _classify(req.message)
    severity, department = _map_rules(case_type, req.message)

    # Pick appropriate summary
    if case_type == CaseType.REFUND_REQUEST and _CONTESTED_PATTERN.search(req.message):
        summary = _CONTESTED_SUMMARY
    else:
        summary = _SUMMARIES[case_type]

    human_review = severity == Severity.CRITICAL or case_type == CaseType.PHISHING

    elapsed = time.monotonic() - start
    logger.info(
        "ticket_id=%s case_type=%s severity=%s confidence=%.2f elapsed_ms=%.1f",
        req.ticket_id,
        case_type.value,
        severity.value,
        confidence,
        elapsed * 1000,
    )

    return TicketResponse(
        ticket_id=req.ticket_id,
        case_type=case_type,
        severity=severity,
        department=department,
        agent_summary=summary,
        human_review_required=human_review,
        confidence=round(confidence, 4),
    )


# ---------------------------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Hackathon Ticketing Microservice",
    description=(
        "Rule-based ticket classification for fintech support tickets. "
        "Supports Bangla (bn), English (en), and mixed-locale messages."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)


@app.get(
    "/health",
    response_model=HealthResponse,
    summary="Health check",
    tags=["infra"],
)
async def health() -> HealthResponse:
    """Returns service health status. Responds within 10 ms."""
    return HealthResponse(status="healthy")


@app.post(
    "/sort-ticket",
    response_model=TicketResponse,
    summary="Classify and route a support ticket",
    tags=["ticketing"],
    responses={
        422: {"description": "Validation error — check request schema."},
        500: {"description": "Internal server error."},
    },
)
async def sort_ticket(payload: TicketRequest) -> TicketResponse:
    """
    Accepts a support ticket and returns a structured classification,
    including case type, severity, routing department, agent summary,
    human-review flag, and confidence score.

    **Safety guarantee**: `agent_summary` will never instruct a customer
    to share a PIN, OTP, password, or card number.
    """
    try:
        return classify_ticket(payload)
    except ValueError as exc:
        logger.error("Classification value error: %s", exc)
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Unexpected error classifying ticket: %s", exc)
        raise HTTPException(status_code=500, detail="Internal server error.") from exc


# ---------------------------------------------------------------------------
# Entry point (for local dev: `python main.py`)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=False,
        log_level="info",
    )

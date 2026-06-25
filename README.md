# Hackathon Ticketing Microservice

A production-ready FastAPI ticket classification service. No GPU, no external APIs — pure rule-based engine with deterministic, sub-millisecond responses.

## Quick Start

```bash
pip install -r requirements.txt
python main.py          # dev
```

Or with uvicorn directly:
```bash
uvicorn main:app --host 0.0.0.0 --port 8000
```

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Liveness check → `{"status":"healthy"}` |
| POST | `/sort-ticket` | Classify a support ticket |
| GET | `/docs` | Swagger UI |
| GET | `/redoc` | ReDoc UI |

## Example Request

```bash
curl -X POST http://localhost:8000/sort-ticket \
  -H "Content-Type: application/json" \
  -d '{
    "ticket_id": "TKT-001",
    "channel": "app",
    "locale": "en",
    "message": "I received a suspicious call asking for my OTP and PIN."
  }'
```

## Example Response

```json
{
  "ticket_id": "TKT-001",
  "case_type": "phishing_or_social_engineering",
  "severity": "critical",
  "department": "fraud_risk",
  "agent_summary": "Customer reports receiving a suspicious communication—such as a call, SMS, or message—potentially attempting to obtain sensitive account credentials.",
  "human_review_required": true,
  "confidence": 0.9
}
```

## Deploy on Render / Railway

1. Push this folder to a GitHub repo.
2. Connect the repo on Render (Web Service) or Railway.
3. Set start command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
4. No environment variables required (no external API calls).

## Classification Rules

| Case Type | Severity | Department |
|-----------|----------|------------|
| `wrong_transfer` | high | dispute_resolution |
| `payment_failed` | high | payments_ops |
| `phishing_or_social_engineering` | critical | fraud_risk |
| `refund_request` | low (medium if contested) | customer_support (dispute_resolution if contested) |
| `other` | low | customer_support |

`human_review_required` is `true` when severity is `critical` **or** case_type is `phishing_or_social_engineering`.

## Safety Guarantee

`agent_summary` will **never** ask the customer to share a PIN, OTP, password, or card number. This is enforced at the Pydantic model validation layer and cannot be bypassed.

import html
import os
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from slowapi import Limiter  # type: ignore

# from slowapi.util import get_remote_address
from app.dependencies import get_db, get_trusted_client_ip, limiter

from app.utils.signatures import SECURITY_SIGNATURES
from app.dependencies import get_db
from app.models.vault import Inquiry
from app.schemas.inquiry import (
    ContactRequest,
)

router = APIRouter()

CORS_BASE_HEADERS = {
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-CSRF-Token, X-Requested-With, X-API-Key, Authorization, Accept",
    "Access-Control-Allow-Credentials": "true",
    "Vary": "Origin",
}

DEFAULT_ALLOWED_ORIGINS = {
    "http://127.0.0.1:8080",
    "http://localhost:8080",
}


def get_allowed_origins() -> set[str]:
    raw_origins = os.getenv("ALLOWED_ORIGINS", "")
    parsed = {
        origin.strip().rstrip("/").lower()
        for origin in raw_origins.split(",")
        if origin.strip()
    }
    return parsed or DEFAULT_ALLOWED_ORIGINS


def build_cors_headers(request: Request) -> dict[str, str]:
    headers = dict(CORS_BASE_HEADERS)
    origin = request.headers.get("Origin")
    if origin:
        parsed = urlparse(origin.strip())
        normalized = (
            f"{parsed.scheme}://{parsed.netloc}".rstrip("/").lower()
            if parsed.scheme and parsed.netloc
            else origin.strip().rstrip("/").lower()
        )
        if normalized in get_allowed_origins():
            headers["Access-Control-Allow-Origin"] = origin.strip().rstrip("/")
    return headers


@router.options("/contact", operation_id="vault_contact_options")
async def options_contact(request: Request):
    return Response(
        status_code=204,
        headers={
            **build_cors_headers(request),
            "Access-Control-Max-Age": "86400",
        },
    )


@router.post("/contact", operation_id="vault_contact_post")
@limiter.limit("5/minute")
async def post_contact(request: Request, db: Session = Depends(get_db)):
    cors_headers = build_cors_headers(request)
    try:
        raw_data = await request.json()
        inquiry_data = ContactRequest(**raw_data)
    except Exception:
        return JSONResponse(
            status_code=422,
            content={"detail": "INVALID_PAYLOAD_STRUCTURE"},
            headers=cors_headers,
        )

    try:
        if not inquiry_data.name.strip() or not inquiry_data.message.strip():
            return JSONResponse(
                status_code=400,
                content={"detail": "MALFORMED_INPUT_VECTORS"},
                headers=cors_headers,
            )

        safe_name = html.escape(inquiry_data.name.strip())
        safe_message = html.escape(inquiry_data.message.strip())
        safe_email = html.escape(inquiry_data.email.strip().lower())

        new_inquiry = Inquiry(name=safe_name, email=safe_email, message=safe_message)

        db.add(new_inquiry)
        db.commit()

        return JSONResponse(
            status_code=200,
            content={"status": "SUCCESS", "message": "PAYLOAD_VAULTED_SECURELY"},
            headers=cors_headers,
        )

    except Exception as e:
        db.rollback()
        print(f"[SECURITY SYSTEM CRIT]: Data vault ingestion fail. Details: {str(e)}")
        return JSONResponse(
            status_code=500,
            content={"detail": "VAULT_STORAGE_ERROR"},
            headers=cors_headers,
        )

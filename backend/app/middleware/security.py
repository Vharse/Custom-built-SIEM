import os
from urllib.parse import urlparse
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from app.utils.signatures import SECURITY_SIGNATURES


def _get_allowed_connect_origins() -> list[str]:
    raw_origins = os.getenv("ALLOWED_ORIGINS", "")
    origins: list[str] = []
    seen: set[str] = set()

    for entry in raw_origins.split(","):
        cleaned = entry.strip().rstrip("/")
        if not cleaned:
            continue
        parsed = urlparse(cleaned)
        normalized = (
            f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
            if parsed.scheme and parsed.netloc
            else cleaned
        )
        key = normalized.lower()
        if key not in seen:
            seen.add(key)
            origins.append(normalized)

    return origins


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.method == "OPTIONS":
            return await call_next(request)

        response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"
        
        if request.url.path.endswith(".pdf") or "/resources/" in request.url.path:
            if "X-Frame-Options" in response.headers:
                del response.headers["X-Frame-Options"]
        else:
            response.headers["X-Frame-Options"] = "SAMEORIGIN"

        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(), payment=()"
        response.headers["X-XSS-Protection"] = "0"

        env_connect_origins = " ".join(_get_allowed_connect_origins())
        connect_src_parts = [
            "'self'",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
            "https://unpkg.com",
            "http://127.0.0.1:7010",
            "http://localhost:7010",
            "https://www.vharse.com",
            "https://vharse-portfolio.netlify.app",
            "https://vharse.com",
        ]
        if env_connect_origins:
            connect_src_parts.append(env_connect_origins)

        csp_policy = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.tailwindcss.com https://unpkg.com https://kit.fontawesome.com https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; "
            f"connect-src {' '.join(connect_src_parts)}; "
            "font-src 'self' https://fonts.gstatic.com https://ka-f.fontawesome.com https://cdnjs.cloudflare.com; "
            "img-src 'self' data: https:; "
            "object-src 'none'; "
            "frame-ancestors 'self';"
        )

        response.headers["Content-Security-Policy"] = csp_policy.strip()

        return response

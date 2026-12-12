"""Structured domain exceptions and FastAPI error handlers for LeakTrace."""

from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


class LeakTraceError(Exception):
    """Base domain error with HTTP status code and structured error code."""

    status_code: int = 500
    error_code: str = "INTERNAL_ERROR"

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class ValidationError(LeakTraceError):
    """Input or format validation failure."""

    status_code = 400
    error_code = "VALIDATION_ERROR"


class NotFoundError(LeakTraceError):
    """Requested resource does not exist."""

    status_code = 404
    error_code = "NOT_FOUND"


class AuthorizationError(LeakTraceError):
    """Recipient is revoked, unauthorized, or missing capsule access."""

    status_code = 403
    error_code = "AUTHORIZATION_ERROR"


class CryptoError(LeakTraceError):
    """Cryptographic operation, integrity, or signature verification failure."""

    status_code = 400
    error_code = "CRYPTO_ERROR"


class ReplayError(LeakTraceError):
    """Attempted session or receipt replay or invalid session state transition."""

    status_code = 409
    error_code = "REPLAY_OR_STATE_CONFLICT"


class QuorumError(LeakTraceError):
    """Ledger quorum requirement was not met or node verification failed."""

    status_code = 503
    error_code = "QUORUM_UNAVAILABLE"


class LedgerTamperError(LeakTraceError):
    """Detected tampering or inconsistency in ledger records or proofs."""

    status_code = 409
    error_code = "LEDGER_TAMPER_DETECTED"


class WatermarkError(LeakTraceError):
    """Watermark embedding or extraction failure."""

    status_code = 422
    error_code = "WATERMARK_ERROR"


class EvidenceError(LeakTraceError):
    """Evidence bundle malformed or verification rejected."""

    status_code = 400
    error_code = "EVIDENCE_ERROR"


def register_exception_handlers(app: FastAPI) -> None:
    """Attach structured JSON exception handlers to the FastAPI application."""

    @app.exception_handler(LeakTraceError)
    async def handle_leaktrace_error(_: Request, exc: LeakTraceError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": exc.error_code,
                    "message": exc.message,
                    "details": exc.details,
                }
            },
        )

    @app.exception_handler(RequestValidationError)
    async def handle_request_validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "REQUEST_VALIDATION_ERROR",
                    "message": "Request validation failed.",
                    "details": {"errors": exc.errors()},
                }
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_SERVER_ERROR",
                    "message": "An unexpected internal error occurred.",
                    "details": {"type": type(exc).__name__},
                }
            },
        )

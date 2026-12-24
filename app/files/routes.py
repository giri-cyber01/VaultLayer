"""Authenticated encrypted file-upload route for VaultLayer."""

from flask import (
    Blueprint,
    current_app,
    make_response,
    render_template,
    request,
    session,
)

from app.auth.routes import login_required
from app.crypto.file_encryption import MAX_PLAINTEXT_BYTES
from app.extensions import limiter
from app.files.upload import (
    FileQuotaExceededError,
    FileSizeLimitError,
    FileUploadError,
    FileValidationError,
    StorageUnavailableError,
    upload_encrypted_file,
)


files_bp = Blueprint("files", __name__)


def _apply_no_store(response):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


def _upload_limit() -> str:
    return current_app.config["UPLOAD_RATE_LIMIT"]


def _render_dashboard(
    *,
    status_code: int = 200,
    upload_error: str | None = None,
    upload_success: dict | None = None,
):
    return _apply_no_store(
        make_response(
            render_template(
                "dashboard.html",
                username=session.get("username", ""),
                email=session.get("email", ""),
                account_status=session.get("account_status", ""),
                upload_error=upload_error,
                upload_success=upload_success,
            ),
            status_code,
        )
    )


@files_bp.post("/files/upload")
@login_required
@limiter.limit(_upload_limit)
def upload_file():
    uploaded_file = request.files.get("file")
    if uploaded_file is None or not uploaded_file.filename:
        return _render_dashboard(
            status_code=400,
            upload_error="Please choose a file with a valid filename to upload.",
        )

    # Read at most MAX_PLAINTEXT_BYTES + 1 bytes so oversized streams never exhaust RAM.
    # Browser-provided MIME type (uploaded_file.mimetype) is intentionally ignored.
    plaintext = uploaded_file.stream.read(MAX_PLAINTEXT_BYTES + 1)
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        return _render_dashboard(
            status_code=413,
            upload_error="File exceeds the maximum allowed size of 5 MiB.",
        )

    try:
        result = upload_encrypted_file(
            owner_id=session["user_id"],
            filename=uploaded_file.filename,
            plaintext=plaintext,
            global_quota_bytes=current_app.config["GLOBAL_QUOTA_BYTES"],
        )
    except FileSizeLimitError:
        return _render_dashboard(
            status_code=413,
            upload_error="File exceeds the maximum allowed size of 5 MiB.",
        )
    except FileQuotaExceededError as exc:
        return _render_dashboard(status_code=400, upload_error=str(exc))
    except FileValidationError as exc:
        return _render_dashboard(status_code=400, upload_error=str(exc))
    except StorageUnavailableError as exc:
        return _render_dashboard(status_code=503, upload_error=str(exc))
    except FileUploadError:
        return _render_dashboard(
            status_code=500,
            upload_error="Unable to upload your encrypted file right now. Please try again later.",
        )
    finally:
        del plaintext

    return _render_dashboard(
        status_code=201,
        upload_success={
            "file_id": str(result.file.id),
            "original_size_bytes": result.file.original_size_bytes,
            "encrypted_size_bytes": result.file.encrypted_size_bytes,
        },
    )

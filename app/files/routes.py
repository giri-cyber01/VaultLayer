"""Authenticated encrypted file upload and download routes for VaultLayer."""

import io

from flask import (
    Blueprint,
    current_app,
    make_response,
    render_template,
    request,
    send_file,
    session,
)

from app.auth.routes import login_required
from app.crypto.file_encryption import MAX_PLAINTEXT_BYTES
from app.extensions import limiter
from app.files.download import (
    GENERIC_AUTH_ERROR_MESSAGE,
    GENERIC_INTEGRITY_ERROR_MESSAGE,
    GENERIC_NOT_FOUND_MESSAGE,
    DownloadAuthenticationError,
    DownloadIntegrityError,
    DownloadObjectMissingError,
    DownloadStorageUnavailableError,
    FileDownloadError,
    FileNotFoundOrDeniedError,
    download_encrypted_file,
    get_dashboard_file_items,
)
from app.files.sharing import (
    GENERIC_SHARE_AUTH_MESSAGE,
    GENERIC_SHARE_CONFLICT_MESSAGE,
    GENERIC_SHARE_NOT_FOUND_MESSAGE,
    ShareAuthenticationError,
    ShareConflictError,
    ShareError,
    ShareNotFoundOrDeniedError,
    ShareValidationError,
    share_encrypted_file,
)
from app.files.upload import (
    FileQuotaExceededError,
    FileSizeLimitError,
    FileUploadError,
    FileValidationError,
    StorageUnavailableError,
    upload_encrypted_file,
)
from app.models.file_repository import OPAQUE_MIME_TYPE, FileRepositoryError


files_bp = Blueprint("files", __name__)


def _apply_no_store(response):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


def _upload_limit() -> str:
    return current_app.config["UPLOAD_RATE_LIMIT"]


def _download_limit() -> str:
    return current_app.config["DOWNLOAD_RATE_LIMIT"]


def _share_limit() -> str:
    return current_app.config["SHARE_RATE_LIMIT"]


def _render_share_error(status_code: int, title: str, message: str):
    return _apply_no_store(
        make_response(
            render_template(
                "error.html",
                status_code=status_code,
                title=title,
                message=message,
            ),
            status_code,
        )
    )


def _load_accessible_files():
    try:
        return get_dashboard_file_items(session["user_id"]), None
    except (FileRepositoryError, ValueError):
        return [], "Unable to load your accessible files right now."


def _render_dashboard(
    *,
    status_code: int = 200,
    upload_error: str | None = None,
    upload_success: dict | None = None,
    download_error: str | None = None,
    share_error: str | None = None,
    share_success: dict | None = None,
):
    accessible_files, files_error = _load_accessible_files()
    return _apply_no_store(
        make_response(
            render_template(
                "dashboard.html",
                username=session.get("username", ""),
                email=session.get("email", ""),
                account_status=session.get("account_status", ""),
                upload_error=upload_error,
                upload_success=upload_success,
                download_error=download_error,
                share_error=share_error,
                share_success=share_success,
                accessible_files=accessible_files,
                files_error=files_error,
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


@files_bp.post("/files/<file_id>/download")
@login_required
@limiter.limit(_download_limit)
def download_file(file_id: str):
    """Verify authorization + password, decrypt in memory, and return attachment.

    POST-only so passwords never appear in URLs, query strings, or access logs.
    Any user-supplied object keys, owner IDs, or filenames are ignored.
    """
    password = request.form.get("password", "")
    result = None

    try:
        if not password:
            return _render_dashboard(
                status_code=400,
                download_error="Please enter your password to decrypt and download this file.",
            )

        result = download_encrypted_file(
            file_id=file_id,
            user_id=session["user_id"],
            email=session.get("email", ""),
            password=password,
        )

        # Serve strictly as an opaque attachment so browsers never sniff or render content.
        response = send_file(
            io.BytesIO(result.plaintext),
            mimetype=OPAQUE_MIME_TYPE,
            as_attachment=True,
            download_name=result.filename,
            max_age=0,
            conditional=False,
            etag=False,
        )
        response = _apply_no_store(response)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        response.headers["X-Download-Options"] = "noopen"
        return response
    except FileNotFoundOrDeniedError:
        return _render_dashboard(
            status_code=404,
            download_error=GENERIC_NOT_FOUND_MESSAGE,
        )
    except DownloadAuthenticationError:
        return _render_dashboard(
            status_code=401,
            download_error=GENERIC_AUTH_ERROR_MESSAGE,
        )
    except DownloadStorageUnavailableError as exc:
        return _render_dashboard(
            status_code=503,
            download_error=str(exc),
        )
    except DownloadObjectMissingError:
        return _render_dashboard(
            status_code=502,
            download_error="The encrypted file could not be retrieved from storage.",
        )
    except DownloadIntegrityError:
        return _render_dashboard(
            status_code=502,
            download_error=GENERIC_INTEGRITY_ERROR_MESSAGE,
        )
    except FileDownloadError:
        return _render_dashboard(
            status_code=500,
            download_error="Unable to download your file right now. Please try again later.",
        )
    finally:
        del password, result


@files_bp.post("/files/<file_id>/share")
@login_required
@limiter.limit(_share_limit)
def share_file(file_id: str):
    """Share an owner's encrypted file with another active VaultLayer user.

    POST-only so owner passwords never appear in URLs or query strings.
    Owner identity (``owner_id`` and ``owner_email``) comes exclusively from
    the authenticated Flask session; any spoofed form fields are ignored.
    """
    recipient_email = request.form.get("recipient_email", "")
    owner_password = request.form.get("owner_password", "")
    result = None

    try:
        if not recipient_email.strip() or not owner_password:
            return _render_dashboard(
                status_code=400,
                share_error="Please enter both the recipient's email address and your password.",
            )

        result = share_encrypted_file(
            file_id=file_id,
            owner_id=session["user_id"],
            owner_email=session.get("email", ""),
            owner_password=owner_password,
            recipient_email=recipient_email,
        )
        return _render_dashboard(
            status_code=201,
            share_success={
                "file_id": str(result.file_id),
                "permission": result.permission,
                "key_version": result.key_version,
            },
        )
    except ShareNotFoundOrDeniedError:
        return _render_dashboard(
            status_code=404,
            share_error=GENERIC_SHARE_NOT_FOUND_MESSAGE,
        )
    except ShareAuthenticationError:
        return _render_dashboard(
            status_code=401,
            share_error=GENERIC_SHARE_AUTH_MESSAGE,
        )
    except ShareValidationError as exc:
        return _render_dashboard(
            status_code=400,
            share_error=str(exc),
        )
    except ShareConflictError:
        return _render_dashboard(
            status_code=409,
            share_error=GENERIC_SHARE_CONFLICT_MESSAGE,
        )
    except ShareError:
        return _render_dashboard(
            status_code=500,
            share_error="Unable to share this file right now. Please try again later.",
        )
    except Exception:
        return _render_dashboard(
            status_code=500,
            share_error="Unable to share this file right now. Please try again later.",
        )
    finally:
        del owner_password, result

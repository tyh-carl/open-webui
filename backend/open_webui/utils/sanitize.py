import logging
import re
import uuid

log = logging.getLogger(__name__)

# ANSI escape code pattern - matches all common ANSI sequences
# This includes color codes, cursor movement, and other terminal control sequences
ANSI_ESCAPE_PATTERN = re.compile(r'\x1b\[[0-9;]*[A-Za-z]|\x1b\([AB]|\x1b[PX^_].*?\x1b\\|\x1b\].*?(?:\x07|\x1b\\)')


def strip_ansi_codes(text: str) -> str:
    """
    Strip ANSI escape codes from text.

    ANSI escape codes can be introduced by LLMs that include terminal
    color codes in their output. These codes cause syntax errors when
    the code is sent to Jupyter for execution.

    Common ANSI codes include:
    - Color codes: \x1b[31m (red), \x1b[32m (green), etc.
    - Reset codes: \x1b[0m, \x1b[39m
    - Cursor movement: \x1b[1A, \x1b[2J, etc.
    """
    return ANSI_ESCAPE_PATTERN.sub('', text)


def strip_markdown_code_fences(code: str) -> str:
    """
    Strip markdown code fences if present.

    This is a defensive, non-breaking change — if the code doesn't
    contain fences, it passes through unchanged.

    Handles patterns like:
    - ```python
    - ```py
    - ```
    """
    code = code.strip()
    # Remove opening fence (```python, ```py, ``` etc.)
    code = re.sub(r'^```\w*\n?', '', code)
    # Remove closing fence
    code = re.sub(r'\n?```\s*$', '', code)
    return code.strip()


def sanitize_code(code: str) -> str:
    """
    Sanitize code for execution by applying all necessary cleanup steps.

    This is the recommended function to use before sending code to
    interpreters like Jupyter or Pyodide.

    Steps applied:
    1. Strip ANSI escape codes (from LLM output)
    2. Strip markdown code fences (if model included them)
    """
    code = strip_ansi_codes(code)
    code = strip_markdown_code_fences(code)
    return code


_LOG_CONTROL_CHARS_RE = re.compile(r'[\x00-\x1f\x7f]')


def sanitize_for_log(value: object) -> str:
    """Sanitize untrusted values before writing them to logs to prevent log injection (CR/LF and control chars)."""
    text = str(value).replace('\r', ' ').replace('\n', ' ')
    return _LOG_CONTROL_CHARS_RE.sub('_', text)


ALLOWED_CHAT_ROLES = frozenset({'user', 'assistant', 'system', 'tool', 'developer'})


def validate_chat_messages(messages: object) -> None:
    """Validate that chat messages only use standard LLM roles (prevents invalid roles like 'admin')."""
    if not isinstance(messages, list):
        return
    for msg in messages:
        if isinstance(msg, dict) and 'role' in msg:
            role = msg.get('role')
            if not isinstance(role, str) or role not in ALLOWED_CHAT_ROLES:
                raise ValueError('Invalid message role')


def sanitize_upstream_error(
    status_code: int,
    raw_error: object = None,
    context: str = 'upstream',
) -> tuple[str, str]:
    """Log redacted technical diagnostics server-side and return a brief user-facing message with a correlation ID."""
    ref = uuid.uuid4().hex[:12]
    safe_raw = sanitize_for_log(raw_error)[:1000] if raw_error is not None else ''
    log.warning('[ref=%s] %s error (status=%s): %s', ref, context, status_code, safe_raw)

    if status_code == 429:
        message = f'Rate limit exceeded. Please try again later. (Ref: {ref})'
    elif status_code in (401, 403):
        message = f'Access to the AI service was denied. (Ref: {ref})'
    elif status_code == 404:
        message = f'The requested model or resource is unavailable. (Ref: {ref})'
    elif status_code == 400:
        message = f'Invalid request. Please check your input and try again. (Ref: {ref})'
    else:
        message = f'The AI service is temporarily unavailable. Please try again later. (Ref: {ref})'

    return message, ref


def build_sanitized_error_response(
    status_code: int,
    raw_error: object = None,
    context: str = 'upstream',
) -> dict:
    """Build a safe, OpenAI- and Open WebUI-compatible error JSON payload with a correlation ID."""
    message, ref = sanitize_upstream_error(status_code, raw_error=raw_error, context=context)
    return {
        'error': {
            'message': message,
            'type': 'service_error',
            'code': status_code,
            'ref': ref,
        },
        'detail': message,
    }

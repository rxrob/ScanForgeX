from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any


_RESERVED_LOG_KEYS = {
    "name", "msg", "args", "levelname", "levelno", "pathname", "filename",
    "module", "exc_info", "exc_text", "stack_info", "lineno", "funcName",
    "created", "msecs", "relativeCreated", "thread", "threadName",
    "processName", "process", "message", "asctime", "taskName",
}


def _structured_fields(record: logging.LogRecord) -> dict[str, Any]:
    extras: dict[str, Any] = {}
    for key, value in record.__dict__.items():
        if key in _RESERVED_LOG_KEYS or key.startswith("_"):
            continue
        if key in ("tag", "fields"):
            continue
        extras[key] = value
    fields = getattr(record, "fields", None)
    if isinstance(fields, dict):
        extras.update(fields)
    return extras


def _format_kv(fields: dict[str, Any]) -> str:
    parts: list[str] = []
    for k, v in fields.items():
        s = str(v)
        if " " in s or "\t" in s or "\n" in s or '"' in s:
            s = '"' + s.replace('"', '\\"').replace("\n", " ") + '"'
        parts.append(f"{k}={s}")
    return " ".join(parts)


class StructuredFormatter(logging.Formatter):
    """
    Emits one of two shapes:
      - tagged structured: `<ts> LEVEL logger [TAG] key=val ... message`
      - plain (legacy):    `<ts> LEVEL logger message`
    """

    default_time_format = "%Y-%m-%dT%H:%M:%S"

    def format(self, record: logging.LogRecord) -> str:
        base_msg = record.getMessage()
        tag = getattr(record, "tag", None)
        fields = _structured_fields(record)
        ts = self.formatTime(record, self.default_time_format)
        head = f"{ts} {record.levelname} {record.name}"
        if tag:
            kv = _format_kv(fields) if fields else ""
            tail = " ".join(p for p in (kv, base_msg) if p).strip()
            line = f"{head} [{tag}] {tail}".rstrip()
        else:
            line = f"{head} {base_msg}".rstrip()
        if record.exc_info:
            line = f"{line}\n{self.formatException(record.exc_info)}"
        return line


class JSONFormatter(logging.Formatter):
    default_time_format = "%Y-%m-%dT%H:%M:%S"

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, self.default_time_format),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        tag = getattr(record, "tag", None)
        if tag:
            payload["tag"] = tag
        fields = _structured_fields(record)
        if fields:
            payload["fields"] = fields
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        try:
            return json.dumps(payload, default=str)
        except (TypeError, ValueError):
            return json.dumps({"ts": payload["ts"], "level": payload["level"],
                               "logger": payload["logger"], "msg": payload["msg"]})


def configure_logging(log_path: Path) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    use_json = (os.environ.get("SITEWATCH_LOG_JSON", "").strip().lower()
                in ("1", "true", "yes", "on"))
    formatter: logging.Formatter = JSONFormatter() if use_json else StructuredFormatter()

    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    fileh = logging.FileHandler(log_path, encoding="utf-8")
    fileh.setFormatter(formatter)

    root = logging.getLogger()
    root.setLevel(logging.INFO)
    for h in list(root.handlers):
        root.removeHandler(h)
    root.addHandler(stream)
    root.addHandler(fileh)


def log_event(
    logger: logging.Logger,
    level: int,
    tag: str,
    message: str = "",
    *,
    exc_info: bool = False,
    **fields: Any,
) -> None:
    """
    Emit a tagged structured log record.

    Example:
        log_event(logger, logging.ERROR, "SCAN_ERROR", "scanner timed out",
                  scanner="nuclei", asset_id=123, duration_s=60)
    -> 2026-04-18T10:00:00 ERROR sitewatch.scan_manager [SCAN_ERROR]
       scanner=nuclei asset_id=123 duration_s=60 scanner timed out
    """
    if not logger.isEnabledFor(level):
        return
    logger.log(level, message, exc_info=exc_info,
               extra={"tag": tag, "fields": fields})


# Convenience wrappers
def log_info(logger: logging.Logger, tag: str, message: str = "", **fields: Any) -> None:
    log_event(logger, logging.INFO, tag, message, **fields)


def log_warn(logger: logging.Logger, tag: str, message: str = "", **fields: Any) -> None:
    log_event(logger, logging.WARNING, tag, message, **fields)


def log_error(logger: logging.Logger, tag: str, message: str = "",
              *, exc_info: bool = False, **fields: Any) -> None:
    log_event(logger, logging.ERROR, tag, message, exc_info=exc_info, **fields)

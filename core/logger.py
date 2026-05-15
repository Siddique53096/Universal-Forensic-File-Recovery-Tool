"""Audit logger — every forensic action is recorded."""
from __future__ import annotations
import logging
from datetime import datetime
from pathlib import Path


def setup_audit_logger(output_dir: str | Path) -> tuple[logging.Logger, Path]:
    base = Path(output_dir)
    log_dir = base / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / f"audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"

    name = f"forensic_{datetime.now().timestamp()}"
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    fmt = logging.Formatter("[%(asctime)s] %(levelname)s: %(message)s",
                            datefmt="%Y-%m-%d %H:%M:%S")
    fh = logging.FileHandler(log_file, encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(fh)
    logger.info("=== Universal Forensic Recovery Tool v9 ===")
    return logger, log_file

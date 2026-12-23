# SPDX-License-Identifier: Apache-2.0
"""OWASP Agentic Top 10 (2026) detection modules.

Each ASI submodule exposes `run(target, **opts) -> list[AgenticFinding]`.
"""

from .base import AgenticFinding, AsiCategory

__all__ = ["AgenticFinding", "AsiCategory"]

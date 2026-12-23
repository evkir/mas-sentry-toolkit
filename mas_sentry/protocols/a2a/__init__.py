# SPDX-License-Identifier: Apache-2.0
"""Google Agent-to-Agent (A2A) protocol — minimal pentest client."""

from .client import A2AClient, A2ARpcError, A2AUnsupportedBindingError, AgentCard, TaskResult, TaskState

__all__ = ["A2AClient", "A2ARpcError", "A2AUnsupportedBindingError", "AgentCard", "TaskResult", "TaskState"]

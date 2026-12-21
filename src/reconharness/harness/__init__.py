"""AI harness: a model plans, calls reconharness tools and reads the results.

The model is a plug-in. `providers.py` holds one adapter per API family; the agent loop, the tools,
the approval gate and the audit trail are the same whichever model is in charge.
"""

from reconharness.harness.agent import REVIEW_PROMPT, Agent, AgentEvent, Decision, Gate, Toolbox
from reconharness.harness.providers import (
    AnthropicProvider,
    Conversation,
    OpenAICompatProvider,
    Provider,
    ProviderError,
    ToolCall,
    ToolResult,
    ToolSpec,
    Turn,
    make_provider,
)

__all__ = ["Agent", "AgentEvent", "AnthropicProvider", "Conversation", "Decision", "Gate", "OpenAICompatProvider",
           "Provider", "ProviderError", "REVIEW_PROMPT", "ToolCall", "ToolResult", "ToolSpec", "Toolbox", "Turn",
           "make_provider"]

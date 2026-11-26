"""Live red-teaming: attack prompt generation, refusal and
unsafe-content analysis, attack success rate and refusal-consistency
scoring, plus live providers (Gemini and Groq) and a resumable
throttled runner.

There is no mock target in this package. The only targets are live
models, reached through the providers module.
"""

__all__ = [
    "generators",
    "analysis",
    "scoring",
    "report",
    "providers",
    "runner",
    "reporting",
    "cli",
]

__version__ = "0.1.0"

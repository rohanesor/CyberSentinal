"""Optional semantic phishing and social-engineering analysis."""

from app.llm.analyzer import LLMAnalyzer, indicator_for_analysis
from app.llm.config import LLMSettings
from app.llm.schemas import LLMAnalysisResult, LLMSemanticIndicator

__all__ = [
    "LLMAnalysisResult",
    "LLMAnalyzer",
    "LLMSettings",
    "LLMSemanticIndicator",
    "indicator_for_analysis",
]

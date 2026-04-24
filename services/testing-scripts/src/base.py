"""BaseTestScript interface for all OWASP MSTG test scenarios."""
from abc import ABC, abstractmethod
from ..dependency_engine.src.models import TestResult  # type: ignore


class BaseTestScript(ABC):
    mstg_id: str = ""
    description: str = ""

    @abstractmethod
    def run(self, context: dict) -> TestResult:
        """Execute the test scenario and return a result."""
        ...

from enum import Enum


class TestResult(Enum):
    TRUE = "true"           # Vulnerability found
    FALSE = "false"         # No vulnerability
    NOT_APPLICABLE = "n/a"  # Test not applicable

from enum import Enum
from pydantic import BaseModel


class TestResult(Enum):
    TRUE = "true"
    FALSE = "false"
    NOT_APPLICABLE = "n/a"


class ScanResult(BaseModel):
    node_id: str
    result: TestResult
    details: str = ""

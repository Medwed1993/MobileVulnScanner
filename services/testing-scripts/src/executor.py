"""Scenario execution engine — walks LIFO stack and runs test scripts."""
from typing import List
from .base import BaseTestScript


class ScenarioExecutor:
    def __init__(self, scripts: List[BaseTestScript]) -> None:
        self.scripts = {s.mstg_id: s for s in scripts}

    def execute(self, mstg_id: str, context: dict) -> dict:
        script = self.scripts.get(mstg_id)
        if not script:
            return {"mstg_id": mstg_id, "result": "n/a", "error": "script not found"}
        result = script.run(context)
        return {"mstg_id": mstg_id, "result": result.value}

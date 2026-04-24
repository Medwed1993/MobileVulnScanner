"""Report generation — technical (Actor 1) and executive (Actor 2)."""
from pathlib import Path

TEMPLATES = Path(__file__).parent / "templates"


def generate_technical(scan_data: dict) -> str:
    template = (TEMPLATES / "technical.html").read_text()
    return template.replace("{{ data }}", str(scan_data))


def generate_executive(scan_data: dict) -> str:
    template = (TEMPLATES / "executive.html").read_text()
    return template.replace("{{ data }}", str(scan_data))

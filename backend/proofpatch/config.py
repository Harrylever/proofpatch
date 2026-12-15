"""Settings read from the environment (.env is loaded, never committed)."""
import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(REPO_ROOT / ".env")


@dataclass(frozen=True)
class Settings:
    api_key: str
    base_url: str
    model: str
    max_files: int
    runs_dir: Path
    max_triage: int = 15
    gallery_dir: Path | None = None  # committed demo runs, replayable anywhere

    @classmethod
    def load(cls) -> "Settings":
        return cls(
            api_key=os.environ.get("FIREWORKS_API_KEY", ""),
            base_url=os.environ.get("FIREWORKS_BASE_URL", "https://api.fireworks.ai/inference/v1"),
            model=os.environ.get("NEXUS_MODEL", "auto"),
            max_files=int(os.environ.get("MAX_FILES", "200")),
            runs_dir=REPO_ROOT / "runs",
            max_triage=int(os.environ.get("MAX_TRIAGE", "15")),
            gallery_dir=REPO_ROOT / "gallery",
        )

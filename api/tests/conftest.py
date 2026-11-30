# Point the app at a throwaway database and data folder BEFORE any test module imports it. Pytest loads this file first,
# so no module (whatever its name or import order) can reach the real api/threatlens.db or api/data.
import os
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="threatlens-tests-"))
os.environ["DATABASE_URL"] = f"sqlite:///{(_TMP / 'test.db').as_posix()}"
os.environ["DATA_DIR"] = str(_TMP / "data")
os.environ["ANTHROPIC_API_KEY"] = ""
# No background feed pulls or overnight runs during tests (tests call feeds.ingest / autorun.run_rule directly).
os.environ["FEEDS_AUTO_INGEST"] = "false"
os.environ["AUTORUN_ENABLED"] = "false"

# Keep the suite network-free: live NVD/KEV/EPSS enrichment is exercised with mocked HTTP in test_wp4.
import pytest  # noqa: E402

from app.config import get_settings  # noqa: E402


@pytest.fixture(autouse=True)
def _no_live_cve_enrichment(request, monkeypatch):
    if request.module.__name__.endswith("test_wp4"):
        return
    monkeypatch.setattr(get_settings(), "cve_enrichment", False)

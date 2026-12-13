"""Make the project root importable and optionally select the baseline app."""

from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import sys


PROJECT_ROOT = str(Path(__file__).resolve().parents[1])
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# The baseline runner selects the saved pre-edit app without replacing app.py.
baseline_path = os.environ.get("CYBERRANGE_APP_PATH")
if baseline_path:
    spec = spec_from_file_location("app", Path(baseline_path).resolve())
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load selected application source: {baseline_path}")
    app_module = module_from_spec(spec)
    sys.modules["app"] = app_module
    spec.loader.exec_module(app_module)

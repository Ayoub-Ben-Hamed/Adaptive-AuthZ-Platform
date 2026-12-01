"""Makes ``pep_app`` (the shared test app) importable from these tests."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

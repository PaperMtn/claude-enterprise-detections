"""Ensures the example root is importable so `detections` and
`run_detections` resolve when pytest is invoked from anywhere."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

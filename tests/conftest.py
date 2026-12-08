import os
import sys
from pathlib import Path

# Tests always use the deterministic offline model, even if a key is set.
os.environ["RAG_LLM"] = "mock"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import os
import sys

if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")

from phishing_metadata_tool.gui import _launch

if __name__ == "__main__":
    _launch()

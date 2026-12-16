"""Build a harmless ZIP archive for real browser-scanner integration testing."""
from __future__ import annotations
import sys
import zipfile
from pathlib import Path

def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: make_smoke_archive.py OUTPUT.zip")
    output = Path(sys.argv[1])
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "project/main.py",
            "from project.service import run\n"
            "def handle(user_input):\n"
            "    value = eval(user_input)\n"
            "    return run(value)\n",
        )
        archive.writestr("project/service.py", "def run(value):\n    return value\n")
        archive.writestr("requirements.txt", "requests==2.31.0\n")
        archive.writestr(
            "contracts/Vault.sol",
            "contract Vault { function destroy() external { selfdestruct(payable(msg.sender)); } }",
        )
        archive.writestr(
            "README.md",
            "# Browser scanner smoke fixture\n"
            "Harmless synthetic source used only by the automated browser test.\n",
        )

if __name__ == "__main__":
    main()

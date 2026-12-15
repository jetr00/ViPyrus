"""PyInstaller entry point for the ViPyrus command-line analyzer."""

from vipyrus.orchestrator import main

if __name__ == "__main__":
    raise SystemExit(main())

"""
Universal Forensic File Recovery Tool — v9.1
Main application entry point.
"""

from gui.app_gui import UniversalRecoveryGUI


def main():
    print("[INFO] Launching Universal Forensic File Recovery Tool...")

    app = UniversalRecoveryGUI()
    app.run()


if __name__ == "__main__":
    main()

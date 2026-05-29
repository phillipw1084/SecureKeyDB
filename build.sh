#!/usr/bin/env bash
# Build SecureKeyDB with the embedded DatabaseProject.ico icon.
# Requirements: pip install pyinstaller PySide6 cryptography

set -e

pyinstaller SecureKeyDB.spec

echo ""
echo "Build complete. Executable: dist/SecureKeyDB"

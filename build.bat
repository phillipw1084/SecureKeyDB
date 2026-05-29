@echo off
:: Build SecureKeyDB.exe with the embedded DatabaseProject.ico icon.
:: Requirements: pip install pyinstaller PySide6 cryptography

pyinstaller SecureKeyDB.spec
if %errorlevel% neq 0 (
    echo.
    echo Build failed. Make sure PyInstaller is installed: pip install pyinstaller
    pause
    exit /b %errorlevel%
)

echo.
echo Build complete. Executable: dist\SecureKeyDB.exe
pause

@echo off
echo ========================================
echo INSTALADOR MEDISECURE
echo ========================================
echo.

echo [1/4] Verificando Python...
python --version
if errorlevel 1 (
    echo ERROR: Python no esta instalado
    echo Por favor instala Python desde: https://www.python.org/downloads/
    echo IMPORTANTE: Marca la casilla "Add Python to PATH"
    pause
    exit /b 1
)
echo OK - Python instalado
echo.

echo [2/4] Verificando pip...
python -m pip --version
if errorlevel 1 (
    echo ERROR: pip no esta disponible
    pause
    exit /b 1
)
echo OK - pip disponible
echo.

echo [3/4] Instalando cryptography...
python -m pip install cryptography
if errorlevel 1 (
    echo ERROR: No se pudo instalar cryptography
    pause
    exit /b 1
)
echo OK - cryptography instalado
echo.

echo [4/4] Verificando instalacion...
python -c "import cryptography; print('OK - Todo listo!')"
if errorlevel 1 (
    echo ERROR: cryptography no se importa correctamente
    pause
    exit /b 1
)
echo.

echo ========================================
echo INSTALACION COMPLETADA
echo ========================================
echo.
echo Ahora puedes ejecutar:
echo     python medisecure_crypto.py
echo.
pause

@echo off
chcp 65001 > nul
echo.
echo ╔════════════════════════════════════════════════════════════╗
echo ║                                                            ║
echo ║          🛡  KIBER-HIMO ANTI-PHISHING BOT 🛡              ║
echo ║                                                            ║
echo ╚════════════════════════════════════════════════════════════╝
echo.

REM Virtual muhit faollashtirilganini tekshirish
if exist "venv\Scripts\activate.bat" (
    echo ✅ Virtual muhit topildi, faollashtirish...
    call venv\Scripts\activate.bat
) else (
    echo ⚠️  Virtual muhit topilmadi. Oddiy Python ishlatiladi.
)

echo.
echo 🚀 Bot ishga tushmoqda...
echo.

python main.py

if %errorlevel% neq 0 (
    echo.
    echo ❌ Xatolik yuz berdi!
    echo.
    echo 💡 Yechimlar:
    echo    1. .env faylida BOT_TOKEN to'g'ri kiritilganini tekshiring
    echo    2. Internet ulanishini tekshiring
    echo    3. Kutubxonalar o'rnatilganini tekshiring: pip install -r requirements.txt
    echo.
    pause
)

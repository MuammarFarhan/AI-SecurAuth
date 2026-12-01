@echo off
title AI-SecurAuth Server
color 0A
echo.
echo  ============================================
echo    AI-SecurAuth - Risk Based Authentication
echo  ============================================
echo.
echo  [1] Memastikan MySQL berjalan (XAMPP)...
echo  [2] Menjalankan Flask server...
echo.
cd /d "D:\AI-SecurAuth"
"D:\AI-SecurAuth\env\Scripts\python.exe" app.py
pause

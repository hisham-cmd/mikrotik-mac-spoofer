@echo off
echo ========================================
echo    MikroTik MAC Spoofer - نظام كامل
echo ========================================
echo.
echo [1] تشغيل الخادم
echo [2] إيقاف الخادم
echo [3] عرض الإحصائيات
echo [4] فتح الواجهة في المتصفح
echo [5] مسح السجلات والبيانات
echo [6] إعادة ضبط النظام
echo [7] الدليل الكامل
echo [Q] خروج
echo.

set /p choice="اختر الخيار: "

if "%choice%"=="1" goto start_server
if "%choice%"=="2" goto stop_server
if "%choice%"=="3" goto show_stats
if "%choice%"=="4" goto open_browser
if "%choice%"=="5" goto clear_data
if "%choice%"=="6" goto reset_system
if "%choice%"=="7" goto show_guide
if /i "%choice%"=="Q" goto exit

echo اختيار غير صحيح
pause
exit /b

:start_server
echo.
echo تشغيل خادم MAC Spoofer...
echo العنوان: http://localhost:3003
echo البروكسي: http://127.0.0.1:8080
echo.
start cmd /k "node src/index.js"
echo تم تشغيل الخادم في نافذة جديدة
pause
exit /b

:stop_server
echo.
echo إيقاف جميع عمليات Node.js...
taskkill /F /IM node.exe 2>nul
echo تم إيقاف الخادم
pause
exit /b

:show_stats
echo.
echo جلب إحصائيات النظام...
curl http://localhost:3003/api/status -s
echo.
echo إحصائيات IP-MAC...
curl http://localhost:3003/api/tracker/ip-mac-pairs -s
echo.
pause
exit /b

:open_browser
echo.
echo فتح الواجهة في المتصفح...
start http://localhost:3003
echo تم فتح المتصفح
pause
exit /b

:clear_data
echo.
echo تحذير: سيتم مسح جميع البيانات والسجلات
set /p confirm="هل أنت متأكد؟ (y/N): "
if /i not "%confirm%"=="y" goto exit

echo مسح بيانات IP-MAC...
del data\*.json 2>nul
echo مسح السجلات...
del logs\*.log 2>nul
echo مسح بيانات المسح...
del data\scan-*.json 2>nul
echo تم مسح البيانات
pause
exit /b

:reset_system
echo.
echo إعادة ضبط النظام الكامل...
call :stop_server
timeout /t 2 /nobreak > nul
call :clear_data
echo تشغيل النظام الجديد...
call :start_server
exit /b

:show_guide
echo.
echo فتح دليل الاستخدام...
start GUIDE_IDENTITY_HIJACK.md
echo تم فتح الدليل
pause
exit /b

:exit
echo.
echo مع السلامة...
timeout /t 2 /nobreak > nul
exit
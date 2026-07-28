@echo off
echo ================================================
echo   Fastjson 1.2.83 RCE Lab - CVE-2026-16723
echo   VULNERABLE ENVIRONMENT - SECURITY RESEARCH ONLY
echo ================================================
echo.
echo Starting on port 18080...
echo.
echo Requirements: JDK 8 (for full RCE reproduction)
echo Endpoints:
echo   GET  http://127.0.0.1:18080/
echo   GET  http://127.0.0.1:18080/status
echo   POST http://127.0.0.1:18080/parse
echo   POST http://127.0.0.1:18080/parseObject
echo.
java -Xms64m -Xmx256m -XX:MaxMetaspaceSize=128m -XX:+UseSerialGC -jar "%~dp0target\fastjson-rce-lab.jar" --server.port=18080
pause

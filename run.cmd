@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if exist "%ProgramFiles%\Java\jdk-18.0.2.1\bin\javac.exe" set "JAVA_HOME=%ProgramFiles%\Java\jdk-18.0.2.1"
if not defined JWT_SECRET if exist "instance\jwt.key" set /p "JWT_SECRET="<"instance\jwt.key"
if not defined JWT_SECRET (
    echo Set JWT_SECRET before starting the server.
    exit /b 1
)
set "MAVEN_CMD=mvn.cmd"
if exist "instance\apache-maven-3.9.12\bin\mvn.cmd" set "MAVEN_CMD=instance\apache-maven-3.9.12\bin\mvn.cmd"
call "%MAVEN_CMD%" -q compile exec:java
exit /b %errorlevel%

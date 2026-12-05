@echo off
setlocal
set "EXEC=java"
if not "%JAVA_HOME%"=="" set "EXEC=%JAVA_HOME%\bin\java.exe"
"%EXEC%" -classpath "%~dp0gradle\wrapper\gradle-wrapper.jar" org.gradle.wrapper.GradleWrapperMain %*
exit /b %ERRORLEVEL%

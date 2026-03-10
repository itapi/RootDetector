@echo off
REM =============================================================================
REM MapsGuard - Magisk Zygisk Module Build Script (Windows)
REM
REM Prerequisites:
REM   - Android NDK installed
REM   - Set ANDROID_NDK_HOME or have it under Android SDK
REM =============================================================================

setlocal enabledelayedexpansion

echo === MapsGuard Build Script ===

REM Find NDK
if defined ANDROID_NDK_HOME (
    set "NDK_DIR=%ANDROID_NDK_HOME%"
) else if defined ANDROID_HOME (
    for /f "delims=" %%i in ('dir /b /ad /o-n "%ANDROID_HOME%\ndk" 2^>nul') do (
        set "NDK_DIR=%ANDROID_HOME%\ndk\%%i"
        goto :found_ndk
    )
) else (
    for /f "delims=" %%i in ('dir /b /ad /o-n "%LOCALAPPDATA%\Android\Sdk\ndk" 2^>nul') do (
        set "NDK_DIR=%LOCALAPPDATA%\Android\Sdk\ndk\%%i"
        goto :found_ndk
    )
)

if not defined NDK_DIR (
    echo ERROR: Cannot find Android NDK.
    echo Set ANDROID_NDK_HOME and try again.
    exit /b 1
)

:found_ndk
set "NDK_BUILD=%NDK_DIR%\ndk-build.cmd"
if not exist "%NDK_BUILD%" (
    echo ERROR: ndk-build.cmd not found at %NDK_BUILD%
    exit /b 1
)

set "SCRIPT_DIR=%~dp0"
set "MODULE_DIR=%SCRIPT_DIR%"
set "ZYGISK_DIR=%MODULE_DIR%zygisk"
set "JNI_DIR=%ZYGISK_DIR%\src\main\jni"
set "OUTPUT_DIR=%MODULE_DIR%out"
set "ZIP_NAME=MapsGuard-v1.0.zip"

echo [1/4] Cleaning previous build...
if exist "%OUTPUT_DIR%" rmdir /s /q "%OUTPUT_DIR%"
if exist "%ZYGISK_DIR%\src\main\libs" rmdir /s /q "%ZYGISK_DIR%\src\main\libs"
if exist "%ZYGISK_DIR%\src\main\obj" rmdir /s /q "%ZYGISK_DIR%\src\main\obj"
mkdir "%OUTPUT_DIR%\zygisk"

echo [2/4] Building native libraries with NDK...
echo       NDK: %NDK_DIR%
cd /d "%JNI_DIR%"
call "%NDK_BUILD%" NDK_PROJECT_PATH="%ZYGISK_DIR%\src\main" APP_BUILD_SCRIPT="%JNI_DIR%\Android.mk" NDK_APPLICATION_MK="%JNI_DIR%\Application.mk" -j%NUMBER_OF_PROCESSORS%
if errorlevel 1 (
    echo ERROR: NDK build failed!
    exit /b 1
)

echo [3/4] Packaging module...
for %%a in (armeabi-v7a arm64-v8a x86 x86_64) do (
    set "SO_FILE=%ZYGISK_DIR%\src\main\libs\%%a\libmapsguard.so"
    if exist "!SO_FILE!" (
        copy "!SO_FILE!" "%OUTPUT_DIR%\zygisk\%%a.so" >nul
        echo       Packed: zygisk/%%a.so
    ) else (
        echo       WARNING: %%a not built
    )
)

copy "%MODULE_DIR%module.prop" "%OUTPUT_DIR%\" >nul
xcopy "%MODULE_DIR%META-INF" "%OUTPUT_DIR%\META-INF\" /s /e /q >nul

echo [4/4] Creating flashable zip...
cd /d "%OUTPUT_DIR%"

REM Use jar (from JDK) to create zip with correct directory structure
jar -cfM "%MODULE_DIR%%ZIP_NAME%" .

echo.
echo === Build Complete ===
echo Output: %MODULE_DIR%%ZIP_NAME%
echo.
echo Flash via Magisk app or:
echo   adb push %ZIP_NAME% /sdcard/
echo   Then install through Magisk Manager
echo.
echo IMPORTANT: Enable Zygisk in Magisk settings!

endlocal

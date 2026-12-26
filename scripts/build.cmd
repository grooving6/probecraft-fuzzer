@echo off
rem Usage: scripts\build.cmd [-DPROBECRAFT_GAME_VERSION=<version>]

setlocal
set "ROOT=%~dp0.."
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
set "BT="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "BT=%%i"
if not defined BT ( echo ERROR: no Visual Studio with the C++ x64 tools found & exit /b 1 )
set "VCVARS=%BT%\VC\Auxiliary\Build\vcvars64.bat"
set "CM=%BT%\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
set "NINJA=%BT%\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"

if not exist "%VCVARS%" ( echo ERROR: vcvars64 not found at "%VCVARS%" & exit /b 1 )
if not exist "%CM%" ( echo ERROR: bundled cmake not found at "%CM%" & exit /b 1 )

call "%VCVARS%" >nul || ( echo ERROR: vcvars64 failed & exit /b 1 )

"%CM%" -S "%ROOT%" -B "%ROOT%\build" -G Ninja ^
    "-DCMAKE_MAKE_PROGRAM=%NINJA%" ^
    -DCMAKE_BUILD_TYPE=Release %* || exit /b 1

"%CM%" --build "%ROOT%\build" --parallel || exit /b 1

echo.
echo Build complete: "%ROOT%\build\probecraft.exe"

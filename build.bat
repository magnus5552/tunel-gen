@echo off
:: Build script for tunnel-gen
:: Run from the tunnel-gen directory: cd tunnel-gen && build.bat
setlocal

echo [1/3] Downloading dependencies...
go mod tidy
if errorlevel 1 (echo go mod tidy failed && exit /b 1)

echo [2/3] Building all packages...
go build ./...
if errorlevel 1 (echo build failed && exit /b 1)

echo [3/3] Building binaries...
go build -o bin\tunnel-client.exe .\cmd\client\
if errorlevel 1 (echo client build failed && exit /b 1)
go build -o bin\tunnel-server.exe .\cmd\server\
if errorlevel 1 (echo server build failed && exit /b 1)
go build -o bin\keygen.exe .\keygen\
if errorlevel 1 (echo keygen build failed && exit /b 1)

echo Done. Binaries in bin\
echo   bin\keygen.exe         - generate Curve25519 keypairs
echo   bin\tunnel-server.exe  - run server side
echo   bin\tunnel-client.exe  - run client side (SOCKS5 on :1080)

@echo off
sc stop AmneziaWGTunnel$AmneziaWarp
sc delete AmneziaWGTunnel$AmneziaWarp
taskkill /IM "AmneziaWarp-service.exe" /F
taskkill /IM "AmneziaWarp.exe" /F
exit /b 0

@echo off
rem ============================================================================
rem WFR Windows Sandbox test setup (LogonCommand of WFR-Sandbox-Teszt.wsb)
rem
rem Runs inside the disposable Sandbox at logon. It
rem   1. creates SYNTHETIC wallet/crypto fixtures in the Sandbox user profile
rem      (positive samples + decoy/negative samples) for the Crypto & Wallet
rem      Triage module,
rem   2. creates an output folder for the test case,
rem   3. starts WFR.exe from the mapped publish folder (C:\WFR).
rem
rem Everything here is fake test data. No real wallet, key or password is used;
rem the mnemonic / WIF / addresses are publicly documented sample values.
rem ASCII only on purpose: cmd.exe code pages mangle accented characters.
rem
rem Expected mappings (see WFR-Sandbox-Teszt.wsb.template):
rem   C:\WFR          <- publish folder produced by Build-Release.ps1
rem   C:\WFRFixtures  <- the folder that contains this script (read-only)
rem ============================================================================

setlocal EnableExtensions
set "LOG=%TEMP%\wfr-setup.log"
set "DOCS=%USERPROFILE%\Documents"
set "OUT=%USERPROFILE%\Desktop\WFR-Kimenet"

echo [%DATE% %TIME%] WFR sandbox setup started > "%LOG%"
echo User: %USERNAME%  AppData: %APPDATA%  LocalAppData: %LOCALAPPDATA% >> "%LOG%"

rem --- sanity check: the release folder must be mapped ------------------------
if not exist "C:\WFR\WFR.exe" (
    echo ERROR: C:\WFR\WFR.exe not found - is the publish folder mapped? >> "%LOG%"
    msg * "WFR sandbox setup: C:\WFR\WFR.exe not found. Check the HostFolder of the .wsb file."
    exit /b 1
)

rem --- positive fixtures: wallet files (rules.json: walletFileRules) -----------
mkdir "%APPDATA%\Bitcoin" 2>nul
rem fake wallet.dat: random-looking bytes, NOT a real wallet
echo FAKE-WALLET-DAT-FIXTURE-0123456789ABCDEF > "%APPDATA%\Bitcoin\wallet.dat"

mkdir "%APPDATA%\Electrum\wallets" 2>nul
echo {"fixture": "fake electrum wallet directory"} > "%APPDATA%\Electrum\wallets\default_wallet.fixture"

rem --- positive fixture: MetaMask extension id in a Chrome profile ------------
mkdir "%LOCALAPPDATA%\Google\Chrome\User Data\Default\Extensions\nkbihfbeogaeaoehlefnkodbefgpgknn\1.0_0" 2>nul
echo {"name": "fixture", "version": "1.0"} > "%LOCALAPPDATA%\Google\Chrome\User Data\Default\Extensions\nkbihfbeogaeaoehlefnkodbefgpgknn\1.0_0\manifest.json"

rem --- negative (decoy) fixtures: must NOT be reported ------------------------
rem look-alike folder name, not an exact wallet directory
mkdir "%APPDATA%\Electrum-notes-decoy" 2>nul
echo nothing to see here > "%APPDATA%\Electrum-notes-decoy\readme.txt"
rem 32-character extension id that is not in any rule
mkdir "%LOCALAPPDATA%\Google\Chrome\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\1.0_0" 2>nul
echo {"name": "decoy", "version": "1.0"} > "%LOCALAPPDATA%\Google\Chrome\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\1.0_0\manifest.json"

rem --- text-search fixtures (rules.json: textSearch roots Desktop/Documents/Downloads)
mkdir "%DOCS%" 2>nul
rem positive: official BIP-39 test mnemonic (all "abandon" ... "about"), public sample WIF,
rem Bitcoin genesis address and the Ethereum Foundation donation address
> "%DOCS%\fixture-positive.txt" echo abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
>> "%DOCS%\fixture-positive.txt" echo 5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ
>> "%DOCS%\fixture-positive.txt" echo 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
>> "%DOCS%\fixture-positive.txt" echo 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe
rem negative: ordinary text, must produce no finding
> "%DOCS%\fixture-negative.txt" echo Shopping list: bread, milk, eggs, coffee.
>> "%DOCS%\fixture-negative.txt" echo Meeting moved to Thursday, bring the printed agenda.

rem --- output folder for the test case ---------------------------------------
mkdir "%OUT%" 2>nul

echo Fixtures created. Expected results: >> "%LOG%"
echo   POSITIVE: file-wallet-dat, dir-electrum, ext-metamask (Chrome Default), 4 text-search signals >> "%LOG%"
echo   NEGATIVE: Electrum-notes-decoy folder, decoy extension id, fixture-negative.txt >> "%LOG%"
echo Output folder for the case: %OUT% >> "%LOG%"

rem --- start WFR (GUI; the examiner enters case id / password and clicks start) ---
echo [%DATE% %TIME%] starting C:\WFR\WFR.exe >> "%LOG%"
start "" "C:\WFR\WFR.exe"

endlocal
exit /b 0

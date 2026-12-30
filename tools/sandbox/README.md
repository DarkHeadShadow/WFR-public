# Windows Sandbox tesztkörnyezet (sablonok)

A `*.wsb.template` fájlok helyőrzőket tartalmaznak. Használat előtt másold le `.wsb` néven (a `*.wsb` a `.gitignore`-ban van),
és cseréld ki a helyőrzőket a saját gép elérési útjaira:

- `{{WFR_PUBLISH_MAPPA}}` – a `Build-Release.ps1` által készített `publish` mappa teljes útvonala
- `{{TESZT_MAPPA}}` – a teszt-fixture/kimeneti mappák szülője (a `...\fixtures`, `...\out`, `...\tool` almappákkal)

## setup.cmd (WFR-Sandbox-Teszt)

A `WFR-Sandbox-Teszt.wsb` bejelentkezéskor a `C:\WFRFixtures\setup.cmd` szkriptet futtatja. A szkript:

1. **szintetikus** teszt-fixture-öket hoz létre a Sandbox felhasználói profiljában a Crypto & Wallet Triage modulhoz:
   - pozitív minták: `Bitcoin\wallet.dat`, `Electrum` könyvtár, MetaMask bővítményazonosító a Chrome `Default` profiljában,
     valamint egy szövegfájl nyilvános teszt-mnemonickal (BIP-39 „abandon … about"), nyilvános minta-WIF kulccsal és két nyilvános címmel;
   - negatív (decoy) minták, amelyek **nem** adhatnak találatot: `Electrum-notes-decoy` mappa, ismeretlen bővítményazonosító, hétköznapi szövegfájl;
2. létrehozza a `Desktop\WFR-Kimenet` kimeneti mappát;
3. elindítja a `C:\WFR\WFR.exe` fájlt (a WFR grafikus felületű: az ügyazonosítót, a nevet és a titkosító jelszót kézzel kell megadni, majd a vizsgálatot elindítani).

Használat: másold a `setup.cmd` fájlt a `{{TESZT_MAPPA}}\Sandbox\fixtures` mappába, majd indítsd a `WFR-Sandbox-Teszt.wsb` fájlt.
A szkript naplója a Sandboxban a `%TEMP%\wfr-setup.log`. **Ne futtasd a szkriptet a saját gépeden:** a fixture-öket a futtató felhasználó profiljába írja.

Elvárt eredmény a lefutott vizsgálat után: `file-wallet-dat`, `dir-electrum`, `ext-metamask` találat, 4 szöveges jelzés
(mnemonic, WIF, Bitcoin-cím, Ethereum-cím), és egyik decoy minta sem jelenik meg.

A `run-locale-test.ps1` (a `WFR-Sandbox-Locale-Teszt` szkriptje) továbbra sem része ennek a tárnak.

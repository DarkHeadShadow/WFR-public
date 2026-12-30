# WinForensicReporter (WFR) – „SZIMAT"

🇭🇺 Magyar · [🇬🇧 English](README.en.md)

Hordozható (USB-ről futtatható) Windows élővizsgálati és jelentéskészítő program hivatásos digitális forenzikusok részére.
Célja a helyszíni (házkutatás) és a nem helyszíni gyors előzetes vizsgálat, valamint annak dokumentálása, hogy a vizsgáló
a gépet módszeresen, reprodukálhatóan átnézte. **Nem helyettesíti a teljes körű adathordozó-vizsgálatot / lemezkép-készítést.**

- **Technológia:** C#, .NET 10 LTS, WPF (`src/WFR.App`) + UI-független gyűjtő/jelentéskészítő könyvtár (`src/WFR.Core`); Windows x64, self-contained, mappás kiadás.
- **Kimenet:** modulonkénti JSON + SHA-256, hash-láncolt (nem kriptográfiailag hitelesített) auditnapló, HTML jelentés, valamint
  az érzékeny találatokat (Wi-Fi/böngésző jelszavak, PowerShell parancsblokkok stb.) tartalmazó, a vizsgáló által megadott jelszóval védett **AES-256 PDF**.
- **Tervezési alapelvek:** minimális beavatkozás a vizsgált gépen (az ideiglenes másolatok csak az ügykönyvtárba kerülnek, soha nem a gép `%TEMP%` mappájába), kis hardverigény, magyar és angol nyelvű felület és jelentés (nyelvválasztóval).

## Mit csinál a WFR?

Egy élő, futó Windows 11 gépen gyors, dokumentált előzetes felmérést végez, például házkutatás közben. Két célt szolgál:

1. **Gyorsaság:** a vizsgáló kézi munka nélkül kapja meg a gép fő nyomait.
2. **Dokumentálhatóság:** az auditnapló és a jelentés megmutatja, hogy a vizsgáló a WFR adott verziójú profilja szerint
   módszeresen átnézte a gépet. Ez **nem** azt jelenti, hogy a gép teljes körűen át lett vizsgálva: a WFR csak arról
   ad számot, amit a profil ténylegesen megkísérelt és elért.

Nem készít lemezképet, nem végez memóriaforenzikát, és nem blokklánc-nyomkövető.

### Egy futás menete

1. A vizsgáló megadja az ügyazonosítót és a nevét, kijelöli a kimeneti helyet, és kétszer megad egy titkosító jelszót
   (legalább 8 karakter, kis- és nagybetű, szám – ezt a `PasswordPolicy` ellenőrzi).
2. A `CaseRunner` létrehozza az ügykönyvtárat, benne a `tmp` mappát az ideiglenes másolatoknak.
3. Elindul a hash-láncolt auditnapló; minden modul indítása és lezárása bekerül.
4. A gyűjtők sorban lefutnak. Ha egy gyűjtő hibával leáll, a modul „Hiba" állapotot kap, a többi modul tovább fut.
5. Minden modul eredménye külön JSON-fájlba kerül, SHA-256 hash-sel.
6. Ha van érzékeny találat, elkészül a jelszóval védett, AES-256 titkosított PDF.
7. Elkészül a HTML jelentés, lezárul az auditnapló, és létrejön a `manifest.json` a fájlok hash-eivel.
8. Ha a futás megszakad (például kihúzzák az USB-t), de a kimenet még írható, a WFR egy külön nevű
   `RESZLEGES-NEM-VEGLEGES-osszesito.json` fájlt ír, amely nem téveszthető össze a végleges manifesttel.

### Gyűjtőmodulok

| Modul | Mit gyűjt |
|---|---|
| Rendszer és hardver | Windows-verzió, gépnév, időzóna, CPU, GPU, RAM, lemezek és kötetek, alaplap- és lemez-sorozatszámok, MAC-címek (WMI) |
| Biztonsági szoftverek | víruskereső és tűzfal állapota; jelzi, ha a víruskereső zavarta a WFR futását |
| Felhasználók | helyi fiókok, profilútvonalak |
| Folyamatok és szolgáltatások | PID, név, útvonal, állapot |
| Hálózat | adapterek, IP, DNS, gateway, aktív kapcsolatok |
| Wi-Fi előzmények | mentett hálózatok és a mentett Wi-Fi jelszavak (natív WLAN API) |
| Telepített alkalmazások | teljes lista a telepítési nyilvántartásból |
| USB és friss használat | korábbi USB-eszközök, Recent/LNK, lomtár-metaadatok |
| Böngészők | Chromium-alapú böngészők (Edge, Chrome, Brave, Vivaldi, Opera, Opera GX) és Firefox: előzmények, letöltések, sütik, mentett jelszavak visszafejtése |
| Kommunikáció | e-mail kliensek és csevegőprogramok jelenléte (nem az üzenetek tartalma); a böngészési előzményből felismert webmail csak lehetséges jelként |
| Távoli hozzáférés | RDP, AnyDesk, TeamViewer és hasonlók nyomai |
| Tárolás/szinkron | hálózati meghajtók, NAS-nyomok, felhőtárhely-kliensek |
| Crypto & Wallet Triage | lásd lent |
| Registry és eseménynapló | autóstart, UserAssist, RecentDocs, szolgáltatások, kijelölt eseménynaplók (a Security napló kimarad) |

Minden modulhoz külön rögzül az állapot (siker, részleges, nincs hozzáférés, nem futott le, hiba) és a találatszám.
Ha valami jogosultság miatt nem érhető el, azt a jelentés kimondja.

### Crypto & Wallet Triage

- Ismert tárcaalkalmazások nyomait keresi (Bitcoin Core, Electrum, Exodus, Ledger Live, Trezor Suite) és tárcafájlneveket, például `wallet.dat`.
- Felismeri a tárca-bővítményeket a Chrome, Edge, Brave, Vivaldi, Opera és Firefox profiljaiban.
- Korlátozott szövegkeresést végez a Desktop, Documents és Downloads mappákban: kriptocímek (Bitcoin, Ethereum, Litecoin, Monero, Tron)
  formátumellenőrzéssel, seed phrase (BIP-39, hivatalos 2048 szavas angol szólista) és Bitcoin WIF privát kulcs. Alapértelmezett limit: 2 MB fájlméret, 500 fájl.
- Keresi a tőzsdékhez és blokklánc-szolgáltatásokhoz kapcsolódó böngészési előzményeket.
- A megbízhatóságot három független tengelyen értékeli (alkalmazás-telepítés, bővítmény-jelenlét, tárcafájl-felismerés), és tudatosan nem vonja össze egyetlen következtetéssé.
- Nem nyit meg tárcát, nem kér le egyenleget, nem elemez tranzakciót. Egy formátumegyezés jelzés, nem tulajdonlás vagy pénzmozgás bizonyítéka.

### Érzékeny adatok kezelése

- Böngészőjelszavak, Wi-Fi kulcsok, seed phrase-ek és privát kulcsok teljes értéke **kizárólag** az `erzekeny-talalatok.pdf` fájlba kerül:
  AES-256 titkosítás (PdfSharp, PDF 2.0, V5), a vizsgáló jelszavával.
- A HTML jelentésbe és az auditnaplóba csak a tény, a típus, a forrás és a darabszám kerül (pl. „Chrome mentett jelszavak: 47 db").
- A jelszó nem kerül se az ügykönyvtárba, se a naplóba. Nincs „elfelejtett jelszó" funkció, tudatos döntésből.
- A Chrome/Edge jelszavak DPAPI-val védettek, ezért jellemzően csak az éppen bejelentkezett felhasználóé fejthető vissza; a jelentés ezt a korlátot jelzi.

### Bizonyíték- és auditkezelés

- **Hash-lánc auditnapló:** minden sor tartalmazza az előző sor hash-ét, így a véletlen sérülés és a naiv utólagos módosítás kimutatható. Ez nem kriptográfiai hitelesítés.
- **Evidence:** minden kimeneti fájlhoz SHA-256 tartozik, ezek a `manifest.json`-ban vannak.
- **Minimális beavatkozás:** a zárolt böngésző-adatbázisok konzisztens másolatai és minden más ideiglenes fájl az ügykönyvtár `tmp` mappájába kerül (`ScratchDirectory`); a vizsgált gép `%TEMP%` mappájába a WFR nem ír.
- **Hardverigény:** a cél a Windows 11 minimumkövetelménye; a nagy adatbázisokat a gyűjtők nem töltik be teljes egészében a memóriába.

### Amit a WFR szándékosan nem csinál

Nincs lemezképkészítés, memóriaforenzika, online egyenleglekérdezés, tranzakcióelemzés, automatikus tárcafeloldás, adatbázis-szerver vagy AI.
A WinPE-alapú offline mód kikerült a jelenlegi hatókörből; a projektterv 12. fejezete csak megvalósíthatósági vizsgálatként tárgyalja.

## Fordítás és kiadás

```powershell
dotnet build WinForensicReporter.sln
dotnet test tests/WFR.Core.Tests   # xUnit tesztek: PasswordPolicy, auditnapló hash-lánc, SensitivePdfWriter tördelés
.\Build-Release.ps1 -Zip      # önálló kiadási mappa a publish\ alá (és verziószámozott zip)
```

## Mappák

| Mappa | Tartalom |
|---|---|
| `src/WFR.App` | WPF felület |
| `src/WFR.Core` | gyűjtők, szabályok, bizonyíték- és auditkezelés, jelentés |
| `tests/WFR.Core.Tests` | xUnit tesztprojekt |
| `Config`, `Templates` | szabálykészlet (`rules.json`), HTML jelentéssablon |
| `LICENSES` | harmadik féltől származó függőségek licencei |
| `tools/sandbox` | Windows Sandbox tesztkörnyezet sablonjai |

## Figyelmeztetés

Az eszköz jelszavakat és kulcsanyagot olvas ki a vizsgált gépről. Kizárólag jogszerű, megfelelő felhatalmazás
(pl. hatósági eljárás) mellett használható. Víruskeresők gyanúsként jelezhetik.

## Licenc

[Apache License 2.0](LICENSE), Copyright 2026 Bálint Szabolcs. A harmadik féltől származó komponensek licencei: `LICENSES/`.

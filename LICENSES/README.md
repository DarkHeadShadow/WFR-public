# Harmadik féltől származó összetevők licencei

A WFR önálló, self-contained kiadása a következő, nyílt forráskódú összetevőket tartalmazza.
Az összes felsorolt licenc engedélyezi a szabad terjesztést és felhasználást; a WFR ezeket
változtatás nélkül, a NuGet-csomagok hivatalos metaadatai (`<license>`/`<copyright>` a
`.nuspec`-ben) alapján, pontosan idézi.

| Összetevő | Verzió | Licenc | Jogtulajdonos |
|---|---|---|---|
| .NET 10 futtatókörnyezet (dotnet/runtime) | 10.x | MIT | © Microsoft Corporation |
| PdfSharp | 6.2.4 | MIT | © 2026 empira (empira Software GmbH) |
| Microsoft.Data.Sqlite / Microsoft.Data.Sqlite.Core | 10.0.12 | MIT | © Microsoft Corporation |
| System.Management | 10.0.12 | MIT | © Microsoft Corporation |
| System.ServiceProcess.ServiceController | 10.0.12 | MIT | © Microsoft Corporation |
| System.Security.Cryptography.ProtectedData | 10.0.12 | MIT | © Microsoft Corporation |
| Microsoft.Extensions.Logging.Abstractions | 8.0.3 | MIT | © Microsoft Corporation |
| System.Security.Cryptography.Pkcs | 10.0.16 | MIT | © Microsoft Corporation |
| SQLitePCLRaw.core / .bundle_e_sqlite3 / .provider.e_sqlite3 / .lib.e_sqlite3 | 2.1.12 | Apache License 2.0 | Copyright 2014-2024 SourceGear, LLC (szerző: Eric Sink) |
| SQLite (e_sqlite3 natív bináris, a SQLitePCLRaw-on keresztül) | - | Public Domain | nincs jogtulajdonos (a SQLite fejlesztői kifejezetten közkinccsé nyilvánították) |

A teljes licencszövegek ebben a mappában:
- [MIT-Microsoft-es-PdfSharp.txt](MIT-Microsoft-es-PdfSharp.txt) - a fenti összes MIT licencű összetevőre (.NET, PdfSharp, és a felsorolt Microsoft-csomagok) egyaránt vonatkozik, a szöveg maga azonos, csak a jogtulajdonos-sor tér el soronként.
- [Apache-2.0-SQLitePCLRaw.txt](Apache-2.0-SQLitePCLRaw.txt)

A BIP-39 angol szólista (`WFR.Core/Rules/bip39-english.txt`, a Crypto & Wallet Triage modulhoz)
a Bitcoin Core projekt hivatalos, nyilvános BIP-0039 specifikációjából származik
(<https://github.com/bitcoin/bips>, MIT licencű repó).

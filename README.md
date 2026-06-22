# LocalAV — Lightweight Local Antivirus for Windows

A lightweight signature-based antivirus written in C++17 for Windows. No third-party dependencies — uses only the Windows SDK (CNG API, WinAPI, Toolhelp32).

Built as a learning project to demonstrate how antivirus engines work at a low level.

---

## Features

| Feature | Description |
|---|---|
| File scanning | MD5 + SHA256 hash-based signature matching |
| Process monitoring | Real-time detection of newly launched processes |
| Quarantine | Move, restore, or permanently delete threats |
| Custom signature DB | JSON-based, extendable via CLI or manually |
| Colored logging | Console output + persistent `av_log.txt` |

---

## Requirements

- Windows 10 / 11
- Visual Studio 2022 Build Tools with **Desktop Development with C++**
- CMake 3.16+

---

## Build

Open **Developer Command Prompt for VS 2022**, then:

```batch
git clone https://github.com/W0ran/LocalAV.git
cd LocalAV
mkdir build && cd build
cmake .. -G "Visual Studio 17 2022"
cmake --build . --config Release
```

The binary will be at `build\Release\LocalAV.exe`.

Copy the signature database next to the executable:
```batch
copy ..\signatures\signatures.json build\Release\
```

---

## Usage

### Scan a file
```batch
LocalAV.exe scan C:\path\to\file.exe
```

### Scan a folder
```batch
LocalAV.exe scan C:\Users\YourName\Downloads
```

### Scan and auto-quarantine threats
```batch
LocalAV.exe scan C:\Users\YourName\Downloads --quarantine
```

### Real-time process monitoring
```batch
LocalAV.exe monitor
```
Press `Ctrl+C` to stop.

### Quarantine management
```batch
LocalAV.exe quarantine list
LocalAV.exe quarantine restore <id>
LocalAV.exe quarantine purge <id>
LocalAV.exe quarantine purge-all
```

### Add a signature manually
```batch
LocalAV.exe db add <MD5_or_SHA256> "Threat.Name" <severity> "Description"
```
Severity levels: `low` / `medium` / `high` / `critical`

---

## Signature Database

The database is a plain JSON file (`signatures.json`) with the following format:

```json
{
  "44d88612fea8a8f36de82e1278abb02f": {
    "name": "EICAR-Test-File",
    "severity": "low",
    "description": "Standard antivirus test file."
  }
}
```

To populate it with real-world malware hashes, download CSV exports from:
- **MalwareBazaar** — https://bazaar.abuse.ch/export/
- **VirusShare** — https://virusshare.com/

---

## Project Structure

```
LocalAV/
├── include/
│   ├── SignatureDB.h       # Signature database interface
│   ├── Hasher.h            # MD5 / SHA256 via Windows CNG
│   ├── Scanner.h           # File & directory scanner
│   ├── ProcessMonitor.h    # Real-time process watcher
│   ├── Quarantine.h        # Quarantine manager
│   └── Logger.h            # Colored console + file logger
├── src/
│   ├── main.cpp            # CLI entry point
│   ├── SignatureDB.cpp
│   ├── Hasher.cpp
│   ├── Scanner.cpp
│   ├── ProcessMonitor.cpp
│   ├── Quarantine.cpp
│   └── Logger.cpp
├── signatures/
│   └── signatures.json     # Default signature DB (EICAR + test entries)
└── CMakeLists.txt
```

---

## How It Works

1. **Scanning** — reads each file, computes MD5 and SHA256 via Windows CNG API, looks up both hashes in the signature database.
2. **Process monitoring** — polls running processes every 1.5s using `CreateToolhelp32Snapshot`, checks the executable path of any new PID against the signature DB.
3. **Quarantine** — moves flagged files to a `quarantine/` folder using `fs::rename`, stores metadata in a pipe-delimited manifest file.

---

## Limitations

- Signature-based only — detects known threats by hash, not behavior
- No kernel-mode driver (no rootkit protection)
- Process monitor uses polling, not ETW hooks
- Designed for personal/educational use

---

## License

MIT

---

## Author

**Yerkebulan Rakhymbay** — QA Engineer & Systems Analyst

- LinkedIn: [linkedin.com/in/yerkebulan-rakhymbay-29444336a](https://www.linkedin.com/in/yerkebulan-rakhymbay-29444336a/)
- GitHub: [github.com/W0ran](https://github.com/W0ran)
- Email: woran.96.kaz.kz@gmail.com

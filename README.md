# FileScan – Malware Scanning API

[![Tests](https://github.com/royalabulov/FileVirusDefender/actions/workflows/tests.yml/badge.svg?branch=master)](https://github.com/royalabulov/FileVirusDefender/actions/workflows/tests.yml)

A web API that checks an uploaded file with **ClamAV** and **VirusTotal** and returns one combined result, with a small React dashboard on top.

Built with **ASP.NET Core 10**, **nClam**, **React 19**, **Vite** and **Tailwind CSS**. The dashboard and result messages are in Azerbaijani.

## How it works

```mermaid
flowchart LR
    UI[React dashboard] -->|upload| API[Scan API]
    API --> E[Extension and<br/>file signature]
    E --> C[ClamAV scan]
    C --> V[VirusTotal<br/>hash lookup]
    V --> R[Final status]
```

1. **Extension**: notes executable, archive and document types.
2. **File signature**: reads the first bytes to recognise EXE/DLL, PDF and ZIP/Office files, and logs a warning when an executable hides behind another extension.
3. **ClamAV**: sends the file to a ClamAV server.
4. **VirusTotal**: looks up the file's SHA-256 hash. The file itself is never sent to VirusTotal.

| Final status | Meaning |
|---|---|
| `Dangerous` | ClamAV or VirusTotal reported a threat |
| `Suspicious` | Neither of them could check the file |
| `Clean` | At least one of them passed the file and neither reported a threat |

## Getting started

### Requirements

- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- [Node.js 24](https://nodejs.org/)
- [Docker](https://www.docker.com/), to run ClamAV
- A [VirusTotal API key](https://docs.virustotal.com/docs/please-give-me-an-api-key) (optional)

The commands below are for PowerShell and start from the repository root.

### 1. Start ClamAV

```powershell
docker run -d --name clamav -p 127.0.0.1:3310:3310 clamav/clamav:stable
```

It needs a few minutes to load its virus database. Until then, ClamAV is reported as unavailable.

### 2. Start the API

The dashboard calls the API over HTTPS, so trust the development certificate once:

```powershell
dotnet dev-certs https --trust
```

```powershell
$env:AntivirusSettings__VirusTotalApiKey = "<your key>"   # optional
dotnet run --project FileVirusDefender --launch-profile https
```

Swagger is at <https://localhost:7038/swagger>. Do not put your API key in `appsettings.json`, because that file is in the repository.

### 3. Start the dashboard

In a second terminal:

```powershell
cd filevirusdefender.client
npm ci
npm run dev
```

Open <http://localhost:62713>.

## API

`POST /api/scan/upload` takes a form field named `file`:

```powershell
curl.exe -F "file=@notes.txt" https://localhost:7038/api/scan/upload
```

| Response field | Content |
|---|---|
| `finalStatus` | `Dangerous`, `Suspicious` or `Clean` |
| `clamAvResult`, `virusTotalResult` | Message from each engine |
| `mimeType` | MIME type based on the file name |
| `magicBytesStatus` | File type based on the first bytes |
| `aiRiskAssessment` | Summary text. It is chosen by fixed rules, not by an AI model |
| `logs` | Details noted during the scan |

An empty or missing file returns `400`.

## Tests

```powershell
dotnet test FileVirusDefender.Tests
```

The tests cover how the final status is decided. They use a fake ClamAV server and fake VirusTotal responses, so neither service is needed.

GitHub Actions runs them on every pull request and on every push to `master`, and also lints and builds the dashboard.

## Known limitations

- ClamAV only checks files up to 25 MB, the default limit of nClam.
- A missing or wrong VirusTotal key is reported as "hash not found".
- Each file is read fully into memory.
- The API has no authentication and accepts requests from any origin, so it is meant for local use.
- The dashboard does not show the file type yet, although the API returns it.

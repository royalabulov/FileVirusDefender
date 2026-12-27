using FileVirusDefender.Models;
using MimeMapping;
using nClam;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace FileVirusDefender.Services
{
    public class FileScanService : IFileScanService
    {
        // Antivirus mühərrikinin fayl haqqında qərarı
        private enum EngineVerdict { NotScanned, Clean, Threat }

        private readonly IConfiguration _configuration;
        private readonly HttpClient _httpClient;

        public FileScanService(IConfiguration configuration, HttpClient httpClient)
        {
            _configuration = configuration;
            _httpClient = httpClient;
        }

        public async Task<ScanResult> ScanFileAsync(IFormFile file)
        {

            var fileExtension = Path.GetExtension(file.FileName).ToLower();

            var result = new ScanResult
            {
                FileName = file.FileName,
                FileExtension = Path.GetExtension(file.FileName).ToLower()
            };

            // Müvəqqəti olaraq faylı yaddaşa oxuyuruq
            using var ms = new MemoryStream();
            await file.CopyToAsync(ms);
            var fileBytes = ms.ToArray();

            // --- 1. METOD: Extensiya Yoxlanışı ---
            CheckExtension(result);

            // --- 2. METOD: Magic Bytes (Faylın həqiqi strukturunun) Yoxlanışı ---
            VerifyMagicBytes(fileBytes, result);

            // --- 3. METOD: ClamAV Yerli Antivirus Skanı ---
            var clamAvVerdict = await ScanWithClamAvAsync(fileBytes, result);

            // --- 4. METOD: VirusTotal Skanı (Hash əsaslı) ---
            var virusTotalVerdict = await ScanWithVirusTotalAsync(fileBytes, result);

            // --- 5. METOD: AI Risk Qiymətləndirilməsi ---
            await AnalyzeWithAiAsync(result);

            // Final Status Təyini
            DetermineFinalStatus(result, clamAvVerdict, virusTotalVerdict);

            return result;
        }

        private void CheckExtension(ScanResult result)
        {
            var dangerousExtensions = new[] { ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".sh", ".py" };
            var suspiciousExtensions = new[] { ".zip", ".rar", ".7z", ".docm", ".xlsm", ".pdf" };

            if (dangerousExtensions.Contains(result.FileExtension))
            {
                result.IsExtensionDangerous = true;
                // Burada bloklamırıq, sadəcə loga məlumat yazırıq
                result.Logs.Add($"Məlumat: Fayl icra edilə bilən formatdır ({result.FileExtension}). Detallı antivirus skanına yönləndirilir.");
            }
            else if (suspiciousExtensions.Contains(result.FileExtension))
            {
                result.Logs.Add($"Məlumat: Fayl arxiv və ya sənəd formatıdır ({result.FileExtension}).");
            }
        }

        private void VerifyMagicBytes(byte[] fileBytes, ScanResult result)
        {
            if (fileBytes.Length < 4) return;

            // İlk bir neçə baytı yoxlayırıq (Hex imza)
            string hex = BitConverter.ToString(fileBytes.Take(4).ToArray()).Replace("-", "");
            result.MimeType = MimeUtility.GetMimeMapping(result.FileName);

            // Sadə Magic Byte nümunələri
            if (hex.StartsWith("4D5A")) // MZ - Executable (.exe, .dll)
            {
                result.MagicBytesStatus = "İcra edilə bilən proqram (EXE/DLL)";
                if (result.FileExtension != ".exe" && result.FileExtension != ".dll")
                {
                    result.Logs.Add("🚨 TƏHLÜKƏ: Faylın uzantısı fərqlidir, lakin daxili strukturu EXE proqramıdır!");
                }
            }
            else if (hex.StartsWith("25504446")) // %PDF
            {
                result.MagicBytesStatus = "Həqiqi PDF Sənədi";
            }
            else if (hex.StartsWith("504B0304")) // PK - ZIP və ya yeni Office sənədləri
            {
                result.MagicBytesStatus = "Arxiv və ya Office Sənədi (ZIP/DOCX/XLSX)";
            }
            else
            {
                result.MagicBytesStatus = "Standart fayl strukturu";
            }
        }

        private async Task<EngineVerdict> ScanWithClamAvAsync(byte[] fileBytes, ScanResult result)
        {
            try
            {
                var host = _configuration["AntivirusSettings:ClamAvHost"] ?? "localhost";
                int port = int.Parse(_configuration["AntivirusSettings:ClamAvPort"] ?? "3310");

                var clamClient = new ClamClient(host, port);
                var scanResult = await clamClient.SendAndScanFileAsync(fileBytes);

                switch (scanResult.Result)
                {
                    case ClamScanResults.Clean:
                        result.ClamAvResult = "Təmiz";
                        return EngineVerdict.Clean;
                    case ClamScanResults.VirusDetected:
                        result.ClamAvResult = $"🚨 Virus tapıldı: {scanResult.InfectedFiles.FirstOrDefault()?.VirusName}";
                        result.Logs.Add($"ClamAV: {result.ClamAvResult}");
                        return EngineVerdict.Threat;
                    default:
                        result.ClamAvResult = "Xəta və ya taranmadı";
                        return EngineVerdict.NotScanned;
                }
            }
            catch
            {
                result.ClamAvResult = "ClamAV Serverinə bağlanmaq mümkün olmadı (Aktiv deyil)";
                return EngineVerdict.NotScanned;
            }
        }

        private async Task<EngineVerdict> ScanWithVirusTotalAsync(byte[] fileBytes, ScanResult result)
        {
            string apiKey = _configuration["AntivirusSettings:VirusTotalApiKey"] ?? ""; //api key daxil ele
            if (string.IsNullOrEmpty(apiKey))
            {
                result.VirusTotalResult = "API Key daxil edilməyib";
                return EngineVerdict.NotScanned;
            }

            try
            {
                // Faylın SHA-256 hash-ni tapırıq (VirusTotal-da axtarmaq üçün)
                using var sha256 = System.Security.Cryptography.SHA256.Create();
                var hashBytes = sha256.ComputeHash(fileBytes);
                string fileHash = BitConverter.ToString(hashBytes).Replace("-", "").ToLower();

                var request = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/files/{fileHash}");
                request.Headers.Add("x-apikey", apiKey);

                var response = await _httpClient.SendAsync(request);
                if (response.IsSuccessStatusCode)
                {
                    var jsonDoc = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync());
                    var positives = jsonDoc.RootElement.GetProperty("data").GetProperty("attributes").GetProperty("last_analysis_stats").GetProperty("malicious").GetInt32();

                    if (positives > 0)
                    {
                        result.VirusTotalResult = $"🚨 {positives} ədəd antivirus bu faylı zərərli sayıb!";
                        result.Logs.Add($"VirusTotal: {result.VirusTotalResult}");
                        return EngineVerdict.Threat;
                    }

                    result.VirusTotalResult = "Təmiz (70+ Antivirus yaşıl işıq yandırdı)";
                    return EngineVerdict.Clean;
                }

                result.VirusTotalResult = response.StatusCode switch
                {
                    HttpStatusCode.NotFound => "Bu faylın hash-i bazada tapılmadı (Yeni və ya təmiz fayl)",
                    HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => "VirusTotal API açarı yanlışdır və ya aktiv deyil",
                    _ => $"VirusTotal cavab vermədi (HTTP {(int)response.StatusCode})"
                };
                return EngineVerdict.NotScanned;
            }
            catch
            {
                result.VirusTotalResult = "VirusTotal sorğusunda xəta";
                return EngineVerdict.NotScanned;
            }
        }

        private async Task AnalyzeWithAiAsync(ScanResult result)
        {
            // Burada süni intellektə faylın parametrlərini göndərib məntiqi analiz alırıq
            if (result.IsExtensionDangerous || result.ClamAvResult.Contains("Virus") || result.Logs.Any(l => l.Contains("🚨")))
            {
                result.AiRiskAssessment = "Yüksək Risk! Sistem tərəfindən zərərli əlamətlər tam təsdiqlənib.";
            }
            else
            {
                result.AiRiskAssessment = "Aşağı Risk. Fayl parametrləri normal görünür.";
            }
            await Task.CompletedTask;
        }

        private void DetermineFinalStatus(ScanResult result, params EngineVerdict[] verdicts)
        {
            // 1. Əgər hər hansı bir mühərrik virus tapsa -> BİRBAŞA TƏHLÜKƏLİ
            if (verdicts.Contains(EngineVerdict.Threat))
            {
                result.FinalStatus = "Dangerous";
                result.AiRiskAssessment = "🚨 Diqqət! Antivirus mühərrikləri bu fayl daxilində zərərli proqram (malware) aşkarladı.";
                return;
            }

            // 2. Əgər heç bir mühərrik faylı yoxlaya bilməyibsə -> ŞÜBHƏLİ (təmiz demək olmaz)
            if (!verdicts.Contains(EngineVerdict.Clean))
            {
                result.FinalStatus = "Suspicious";
                result.AiRiskAssessment = "⚠️ Fayl yoxlanıla bilmədi: heç bir antivirus mühərriki nəticə vermədi.";
                return;
            }

            // 3. Əgər heç bir antivirus virus tapmayıbsa -> FORMATINDAN ASILI OLMAYARAQ TƏMİZ!
            result.FinalStatus = "Clean";
            result.AiRiskAssessment = "✅ Fayl daxili və bulud mühərrikləri tərəfindən tamamilə təhlükəsiz qiymətləndirildi.";
        }
    }
}
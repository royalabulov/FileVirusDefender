namespace FileVirusDefender.Models
{
    public class ScanResult
    {
        public string FileName { get; set; } = string.Empty;
        public string FileExtension { get; set; } = string.Empty;
        public string MimeType { get; set; } = string.Empty;
        public string MagicBytesStatus { get; set; } = "Yoxlanılmadı";
        public bool IsExtensionDangerous { get; set; }
        public string ClamAvResult { get; set; } = "Yoxlanılmadı";
        public string VirusTotalResult { get; set; } = "Yoxlanılmadı";
        public string AiRiskAssessment { get; set; } = "Yoxlanılmadı";
        public string FinalStatus { get; set; } = "Təmiz";
        public List<string> Logs { get; set; } = new List<string>();
    }
}
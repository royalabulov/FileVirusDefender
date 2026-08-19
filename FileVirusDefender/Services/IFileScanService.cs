using FileVirusDefender.Models;

namespace FileVirusDefender.Services
{
    public interface IFileScanService
    {
        Task<ScanResult> ScanFileAsync(IFormFile file);
    }
}
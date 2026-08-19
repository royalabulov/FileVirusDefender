using FileVirusDefender.Models;
using FileVirusDefender.Services;
using Microsoft.AspNetCore.Mvc;

namespace FileVirusDefender.API.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class ScanController : ControllerBase
    {
        private readonly IFileScanService _fileScanService;
        private readonly ILogger<ScanController> _logger;

        public ScanController(IFileScanService fileScanService, ILogger<ScanController> logger)
        {
            _fileScanService = fileScanService;
            _logger = logger;
        }

        /// <summary>
        /// Sürüklənib atılan və ya seçilən faylı qəbul edib skan edir.
        /// </summary>
        [HttpPost("upload")]
        [DisableRequestSizeLimit] // Böyük faylların yüklənməsi zamanı limit xətası almamaq üçün
        public async Task<IActionResult> ScanFile(IFormFile file)
        {
            if (file == null || file.Length == 0)
            {
                return BadRequest(new { message = "Fayl seçilməyib və ya boşdur." });
            }

            try
            {
                _logger.LogInformation($"Yeni fayl skan üçün qəbul edildi: {file.FileName} ({file.Length} bytes)");

                // Skan xidmətini çağırırıq
                ScanResult result = await _fileScanService.ScanFileAsync(file);

                // Nəticəni frontend-ə qaytarırıq
                return Ok(result);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"Fayl skan edilərkən daxili xəta baş verdi: {file.FileName}");
                return StatusCode(500, new { message = "Skan prosesində xəta baş verdi.", detail = ex.Message });
            }
        }
    }
}
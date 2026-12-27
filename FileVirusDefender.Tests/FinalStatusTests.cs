using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using FileVirusDefender.Models;
using FileVirusDefender.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace FileVirusDefender.Tests
{
    public class FinalStatusTests
    {
        private const string ClamClean = "stream: OK";
        private const string ClamInfected = "stream: Eicar-Signature FOUND";
        private const string ClamError = "stream: Can't allocate memory ERROR";

        [Fact]
        public async Task Virus_found_only_by_ClamAV_is_dangerous()
        {
            var result = await ScanAsync(ClamInfected, virusTotalMalicious: null);

            Assert.Equal("Dangerous", result.FinalStatus);
        }

        [Fact]
        public async Task Virus_found_only_by_VirusTotal_is_dangerous()
        {
            var result = await ScanAsync(ClamClean, virusTotalMalicious: 3);

            Assert.Equal("Dangerous", result.FinalStatus);
        }

        [Fact]
        public async Task File_is_not_clean_when_no_engine_could_check_it()
        {
            var result = await ScanAsync(clamReply: null, virusTotalMalicious: null);

            Assert.Equal("Suspicious", result.FinalStatus);
        }

        [Fact]
        public async Task File_is_not_clean_when_ClamAV_fails_and_VirusTotal_does_not_know_it()
        {
            var result = await ScanAsync(ClamError, virusTotalMalicious: null);

            Assert.Equal("Suspicious", result.FinalStatus);
        }

        [Fact]
        public async Task File_is_clean_when_ClamAV_passes_it_and_VirusTotal_does_not_know_it()
        {
            var result = await ScanAsync(ClamClean, virusTotalMalicious: null);

            Assert.Equal("Clean", result.FinalStatus);
        }

        [Fact]
        public async Task File_is_clean_when_VirusTotal_passes_it_and_ClamAV_is_down()
        {
            var result = await ScanAsync(clamReply: null, virusTotalMalicious: 0);

            Assert.Equal("Clean", result.FinalStatus);
        }

        /// <param name="clamReply">Reply of the ClamAV server, or null when it is not running.</param>
        /// <param name="virusTotalMalicious">Engines that flagged the file, or null when VirusTotal does not know it.</param>
        private static async Task<ScanResult> ScanAsync(string? clamReply, int? virusTotalMalicious)
        {
            using var clam = clamReply is null ? null : new FakeClamAvServer(clamReply);
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AntivirusSettings:ClamAvHost"] = "127.0.0.1",
                ["AntivirusSettings:ClamAvPort"] = (clam?.Port ?? UnusedPort()).ToString(),
                ["AntivirusSettings:VirusTotalApiKey"] = "test-key"
            }).Build();
            using var httpClient = new HttpClient(new FakeVirusTotal(virusTotalMalicious));

            var content = Encoding.UTF8.GetBytes("plain text file");
            var file = new FormFile(new MemoryStream(content), 0, content.Length, "file", "notes.txt");

            return await new FileScanService(configuration, httpClient).ScanFileAsync(file);
        }

        private static int UnusedPort()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        private sealed class FakeVirusTotal(int? malicious) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                var response = malicious is null
                    ? new HttpResponseMessage(HttpStatusCode.NotFound)
                    : new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = JsonContent.Create(new { data = new { attributes = new { last_analysis_stats = new { malicious } } } })
                    };
                return Task.FromResult(response);
            }
        }
    }
}

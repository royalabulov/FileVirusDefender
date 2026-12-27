using System.Net;
using System.Text;
using FileVirusDefender.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace FileVirusDefender.Tests
{
    public class VirusTotalMessageTests
    {
        [Fact]
        public async Task Unknown_hash_is_reported_as_not_found()
        {
            Assert.Contains("tapılmadı", await VirusTotalResultAsync(HttpStatusCode.NotFound));
        }

        [Fact]
        public async Task Rejected_key_is_reported_as_a_key_problem()
        {
            var message = await VirusTotalResultAsync(HttpStatusCode.Unauthorized);

            Assert.Contains("API açarı", message);
            Assert.DoesNotContain("tapılmadı", message);
        }

        [Fact]
        public async Task Other_failures_show_the_status_code()
        {
            var message = await VirusTotalResultAsync(HttpStatusCode.TooManyRequests);

            Assert.Contains("429", message);
            Assert.DoesNotContain("tapılmadı", message);
        }

        private static async Task<string> VirusTotalResultAsync(HttpStatusCode statusCode)
        {
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AntivirusSettings:ClamAvHost"] = "127.0.0.1",
                ["AntivirusSettings:ClamAvPort"] = "1", // nothing listens here
                ["AntivirusSettings:VirusTotalApiKey"] = "test-key"
            }).Build();
            using var httpClient = new HttpClient(new FixedStatus(statusCode));

            var content = Encoding.UTF8.GetBytes("plain text file");
            var file = new FormFile(new MemoryStream(content), 0, content.Length, "file", "notes.txt");

            return (await new FileScanService(configuration, httpClient).ScanFileAsync(file)).VirusTotalResult;
        }

        private sealed class FixedStatus(HttpStatusCode statusCode) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
                => Task.FromResult(new HttpResponseMessage(statusCode));
        }
    }
}

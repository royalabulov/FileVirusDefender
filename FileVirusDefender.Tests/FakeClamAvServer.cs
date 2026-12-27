using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace FileVirusDefender.Tests
{
    /// <summary>
    /// Speaks enough of the clamd INSTREAM protocol to answer one scan with a fixed reply.
    /// </summary>
    internal sealed class FakeClamAvServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly string _reply;

        public FakeClamAvServer(string reply)
        {
            _reply = reply;
            _listener.Start();
            _ = AnswerAsync();
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        private async Task AnswerAsync()
        {
            using var client = await _listener.AcceptTcpClientAsync();
            var stream = client.GetStream();

            await stream.ReadExactlyAsync(new byte["zINSTREAM\0".Length]);

            // The file arrives as length-prefixed chunks and ends with a zero length.
            var prefix = new byte[4];
            while (true)
            {
                await stream.ReadExactlyAsync(prefix);
                var length = BinaryPrimitives.ReadInt32BigEndian(prefix);
                if (length == 0) break;
                await stream.ReadExactlyAsync(new byte[length]);
            }

            await stream.WriteAsync(Encoding.ASCII.GetBytes(_reply + "\0"));
        }

        public void Dispose() => _listener.Stop();
    }
}

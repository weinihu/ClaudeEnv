using System;
using System.IO;
using System.Text;

internal interface IClaudeProcessLease : IDisposable
{
    int ProcessId { get; }
    bool HasExited { get; }
    int ExitCode { get; }
}

internal static class ProtectedHostProtocol
{
    internal const int MaximumMessageLength = 65536;
    private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);

    internal static string ReadMessage(Stream stream, int maximumLength = MaximumMessageLength)
    {
        if (stream == null) throw new ArgumentNullException("stream");
        if (!stream.CanRead) throw new ArgumentException("The protected host stream must be readable.", "stream");
        if (maximumLength < 1 || maximumLength > MaximumMessageLength)
            throw new ArgumentOutOfRangeException("maximumLength");

        var header = new byte[4];
        var first = stream.ReadByte();
        if (first < 0) return null;
        header[0] = (byte)first;
        ReadExactly(stream, header, 1, header.Length - 1);

        var length = (uint)(header[0] | (header[1] << 8) | (header[2] << 16) | (header[3] << 24));
        if (length == 0 || length > maximumLength)
            throw new InvalidDataException("The protected host message length is outside the allowed range.");

        var payload = new byte[(int)length];
        ReadExactly(stream, payload, 0, payload.Length);
        try { return StrictUtf8.GetString(payload); }
        catch (DecoderFallbackException error)
        {
            throw new InvalidDataException("The protected host message is not valid UTF-8.", error);
        }
    }

    internal static void WriteMessage(Stream stream, string message, int maximumLength = MaximumMessageLength)
    {
        if (stream == null) throw new ArgumentNullException("stream");
        if (!stream.CanWrite) throw new ArgumentException("The protected host stream must be writable.", "stream");
        if (maximumLength < 1 || maximumLength > MaximumMessageLength)
            throw new ArgumentOutOfRangeException("maximumLength");
        if (String.IsNullOrEmpty(message)) throw new ArgumentException("The protected host message is empty.", "message");

        int byteCount;
        try { byteCount = StrictUtf8.GetByteCount(message); }
        catch (EncoderFallbackException error)
        {
            throw new InvalidDataException("The protected host message cannot be encoded as UTF-8.", error);
        }
        if (byteCount == 0 || byteCount > maximumLength)
            throw new InvalidDataException("The protected host message length is outside the allowed range.");

        byte[] payload;
        try { payload = StrictUtf8.GetBytes(message); }
        catch (EncoderFallbackException error)
        {
            throw new InvalidDataException("The protected host message cannot be encoded as UTF-8.", error);
        }

        var length = (uint)payload.Length;
        var header = new[] {
            (byte)length,
            (byte)(length >> 8),
            (byte)(length >> 16),
            (byte)(length >> 24)
        };
        stream.Write(header, 0, header.Length);
        stream.Write(payload, 0, payload.Length);
        stream.Flush();
    }

    private static void ReadExactly(Stream stream, byte[] buffer, int offset, int count)
    {
        while (count > 0)
        {
            var read = stream.Read(buffer, offset, count);
            if (read == 0) throw new InvalidDataException("The protected host message frame is truncated.");
            offset += read;
            count -= read;
        }
    }
}

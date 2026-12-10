using System;
using System.IO;
using System.Text;

internal enum AdapterTunnelFrameType : byte
{
    Open = 1,
    Opened = 2,
    Data = 3,
    Close = 4,
    Error = 5
}

internal enum AdapterTunnelEndpoint
{
    Adapter,
    Broker
}

internal sealed class AdapterTunnelFrame
{
    private readonly byte[] _payload;

    internal AdapterTunnelFrame(AdapterTunnelFrameType type, ulong streamId, byte[] payload)
    {
        Type = type;
        StreamId = streamId;
        _payload = payload == null ? new byte[0] : (byte[])payload.Clone();
    }

    internal AdapterTunnelFrameType Type { get; private set; }
    internal ulong StreamId { get; private set; }
    internal byte[] Payload { get { return (byte[])_payload.Clone(); } }
}

internal sealed class AdapterTunnelProtocol
{
    internal const int FrameHeaderLength = 9;
    internal const int MaximumFrameLength = 65536;
    internal const int MaximumAuthorityLength = 4096;
    internal const int MaximumErrorLength = 1024;
    internal const int MaximumDataLength = MaximumFrameLength - FrameHeaderLength;
    internal const int MaximumConcurrentStreams = 64;
    internal const byte CloseWriteFlag = 0x01;

    private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);
    private readonly Stream _input;
    private readonly Stream _output;
    private readonly AdapterTunnelEndpoint _endpoint;
    private readonly object _writeLock = new object();
    private readonly object _readLock = new object();
    private readonly object _stateLock = new object();
    private readonly System.Collections.Generic.Dictionary<ulong, StreamState> _streams =
        new System.Collections.Generic.Dictionary<ulong, StreamState>();
    private ulong _highestStreamId;
    private bool _failed;

    internal AdapterTunnelProtocol(Stream input, Stream output, AdapterTunnelEndpoint endpoint)
    {
        if (endpoint != AdapterTunnelEndpoint.Adapter && endpoint != AdapterTunnelEndpoint.Broker)
            throw new ArgumentOutOfRangeException("endpoint");
        if (input != null && !input.CanRead)
            throw new ArgumentException("The adapter tunnel input must be readable.", "input");
        if (output != null && !output.CanWrite)
            throw new ArgumentException("The adapter tunnel output must be writable.", "output");
        _input = input;
        _output = output;
        _endpoint = endpoint;
    }

    internal void WriteFrame(AdapterTunnelFrame frame)
    {
        if (_output == null) throw new InvalidOperationException("The adapter tunnel has no output stream.");
        if (frame == null) throw new ArgumentNullException("frame");
        var payload = frame.Payload;
        ValidateFrame(frame.Type, frame.StreamId, payload);
        var frameLength = FrameHeaderLength + payload.Length;
        var header = new byte[4 + FrameHeaderLength];
        WriteUInt32LittleEndian(header, 0, (uint)frameLength);
        header[4] = (byte)frame.Type;
        WriteUInt64LittleEndian(header, 5, frame.StreamId);

        lock (_writeLock)
        {
            lock (_stateLock) ApplyFrame(frame.Type, frame.StreamId, payload, true);
            try
            {
                _output.Write(header, 0, header.Length);
                if (payload.Length > 0) _output.Write(payload, 0, payload.Length);
                _output.Flush();
            }
            catch
            {
                lock (_stateLock) _failed = true;
                throw;
            }
        }
    }

    internal AdapterTunnelFrame ReadFrame()
    {
        if (_input == null) throw new InvalidOperationException("The adapter tunnel has no input stream.");
        lock (_readLock)
        {
            EnsureUsable();
            try
            {
                var header = new byte[4];
                var first = _input.ReadByte();
                if (first < 0)
                {
                    lock (_stateLock) _failed = true;
                    return null;
                }
                header[0] = (byte)first;
                ReadExactly(_input, header, 1, header.Length - 1);

                var frameLength = ReadUInt32LittleEndian(header, 0);
                if (frameLength < FrameHeaderLength || frameLength > MaximumFrameLength)
                    throw new InvalidDataException("The adapter tunnel frame length is outside the allowed range.");

                var frameHeader = new byte[FrameHeaderLength];
                ReadExactly(_input, frameHeader, 0, frameHeader.Length);
                var frameType = (AdapterTunnelFrameType)frameHeader[0];
                var streamId = ReadUInt64LittleEndian(frameHeader, 1);
                var payloadLength = checked((int)frameLength - FrameHeaderLength);
                var payload = new byte[payloadLength];
                ReadExactly(_input, payload, 0, payload.Length);
                ValidateFrame(frameType, streamId, payload);
                lock (_stateLock) ApplyFrame(frameType, streamId, payload, false);
                return new AdapterTunnelFrame(frameType, streamId, payload);
            }
            catch
            {
                lock (_stateLock) _failed = true;
                throw;
            }
        }
    }

    private void ApplyFrame(AdapterTunnelFrameType type, ulong streamId, byte[] payload, bool local)
    {
        if (_failed) throw new InvalidDataException("The adapter tunnel session has failed.");
        StreamState state;
        if (type == AdapterTunnelFrameType.Open)
        {
            var localOpenAllowed = local ? _endpoint == AdapterTunnelEndpoint.Adapter : _endpoint == AdapterTunnelEndpoint.Broker;
            if (!localOpenAllowed)
                throw new InvalidDataException("The adapter tunnel frame was opened by the wrong endpoint.");
            if (streamId <= _highestStreamId)
                throw new InvalidDataException("The adapter tunnel stream id is duplicated or out of order.");
            if (_streams.Count >= MaximumConcurrentStreams)
                throw new InvalidDataException("The adapter tunnel concurrent stream limit was exceeded.");
            _highestStreamId = streamId;
            _streams.Add(streamId, new StreamState { InitiatedLocally = local });
            return;
        }

        if (!_streams.TryGetValue(streamId, out state))
            throw new InvalidDataException("The adapter tunnel frame references an unknown stream.");

        if (type == AdapterTunnelFrameType.Opened)
        {
            if (state.InitiatedLocally == local || state.Opened)
                throw new InvalidDataException("The adapter tunnel open response is duplicated or out of order.");
            var statusCode = (payload[0] << 8) | payload[1];
            if (statusCode < 100 || statusCode > 599)
                throw new InvalidDataException("The adapter tunnel open response status is invalid.");
            state.Opened = true;
            state.OpenSucceeded = statusCode >= 200 && statusCode < 300;
            return;
        }

        if (type == AdapterTunnelFrameType.Data)
        {
            if (!state.Opened || !state.OpenSucceeded)
                throw new InvalidDataException("The adapter tunnel data arrived before a successful open response.");
            if (local ? state.LocalWriteClosed : state.RemoteWriteClosed)
                throw new InvalidDataException("The adapter tunnel data arrived after that direction was closed.");
            return;
        }

        if (type == AdapterTunnelFrameType.Close)
        {
            if (local)
            {
                if (state.LocalWriteClosed)
                    throw new InvalidDataException("The adapter tunnel local direction was closed twice.");
                state.LocalWriteClosed = true;
            }
            else
            {
                if (state.RemoteWriteClosed)
                    throw new InvalidDataException("The adapter tunnel remote direction was closed twice.");
                state.RemoteWriteClosed = true;
            }
            if (state.LocalWriteClosed && state.RemoteWriteClosed) _streams.Remove(streamId);
            return;
        }

        if (type == AdapterTunnelFrameType.Error)
        {
            _streams.Remove(streamId);
            return;
        }

        throw new InvalidDataException("The adapter tunnel frame type is invalid for a stream.");
    }

    private void EnsureUsable()
    {
        lock (_stateLock)
            if (_failed) throw new InvalidDataException("The adapter tunnel session has failed.");
    }

    private static void ValidateFrame(AdapterTunnelFrameType type, ulong streamId, byte[] payload)
    {
        if (streamId == 0) throw new InvalidDataException("The adapter tunnel stream id is zero.");
        if (FrameHeaderLength + payload.Length > MaximumFrameLength)
            throw new InvalidDataException("The adapter tunnel frame exceeds the size limit.");

        switch (type)
        {
            case AdapterTunnelFrameType.Open:
                if (payload.Length == 0 || payload.Length > MaximumAuthorityLength)
                    throw new InvalidDataException("The adapter tunnel authority length is outside the allowed range.");
                ValidateUtf8(payload, MaximumAuthorityLength, "The adapter tunnel authority is not valid UTF-8.");
                break;
            case AdapterTunnelFrameType.Opened:
                if (payload.Length != 2)
                    throw new InvalidDataException("The adapter tunnel open response must contain a two-byte status code.");
                break;
            case AdapterTunnelFrameType.Data:
                if (payload.Length == 0)
                    throw new InvalidDataException("The adapter tunnel data frame is empty.");
                break;
            case AdapterTunnelFrameType.Close:
                if (payload.Length != 1 || payload[0] != CloseWriteFlag)
                    throw new InvalidDataException("The adapter tunnel close flags are invalid.");
                break;
            case AdapterTunnelFrameType.Error:
                if (payload.Length == 0 || payload.Length > MaximumErrorLength)
                    throw new InvalidDataException("The adapter tunnel error length is outside the allowed range.");
                ValidateUtf8(payload, MaximumErrorLength, "The adapter tunnel error is not valid UTF-8.");
                break;
            default:
                throw new InvalidDataException("The adapter tunnel frame type is unknown.");
        }
    }

    private static void ValidateUtf8(byte[] payload, int maximumLength, string message)
    {
        if (payload.Length > maximumLength) throw new InvalidDataException(message);
        try { StrictUtf8.GetString(payload); }
        catch (DecoderFallbackException error) { throw new InvalidDataException(message, error); }
    }

    private static void ReadExactly(Stream stream, byte[] buffer, int offset, int count)
    {
        while (count > 0)
        {
            var read = stream.Read(buffer, offset, count);
            if (read == 0) throw new InvalidDataException("The adapter tunnel frame is truncated.");
            offset += read;
            count -= read;
        }
    }

    private static uint ReadUInt32LittleEndian(byte[] buffer, int offset)
    {
        return (uint)(buffer[offset] | (buffer[offset + 1] << 8) |
            (buffer[offset + 2] << 16) | (buffer[offset + 3] << 24));
    }

    private static ulong ReadUInt64LittleEndian(byte[] buffer, int offset)
    {
        ulong value = 0;
        for (var i = 0; i < 8; i++) value |= (ulong)buffer[offset + i] << (8 * i);
        return value;
    }

    private static void WriteUInt32LittleEndian(byte[] buffer, int offset, uint value)
    {
        for (var i = 0; i < 4; i++) buffer[offset + i] = (byte)(value >> (8 * i));
    }

    private static void WriteUInt64LittleEndian(byte[] buffer, int offset, ulong value)
    {
        for (var i = 0; i < 8; i++) buffer[offset + i] = (byte)(value >> (8 * i));
    }

    private sealed class StreamState
    {
        internal bool InitiatedLocally;
        internal bool Opened;
        internal bool OpenSucceeded;
        internal bool LocalWriteClosed;
        internal bool RemoteWriteClosed;
    }
}

using System;
using System.IO;

internal sealed class ProtectionDuplexStream : Stream
{
    private readonly Stream read;
    private readonly Stream write;

    internal ProtectionDuplexStream(Stream read, Stream write)
    {
        if (read == null || write == null) throw new ArgumentNullException(read == null ? "read" : "write");
        this.read = read;
        this.write = write;
    }

    public override bool CanRead { get { return read.CanRead; } }
    public override bool CanSeek { get { return false; } }
    public override bool CanWrite { get { return write.CanWrite; } }
    public override long Length { get { throw new NotSupportedException(); } }
    public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
    public override void Flush() { write.Flush(); }
    public override int Read(byte[] buffer, int offset, int count) { return read.Read(buffer, offset, count); }
    public override void Write(byte[] buffer, int offset, int count) { write.Write(buffer, offset, count); }
    public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
    public override void SetLength(long value) { throw new NotSupportedException(); }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            try { read.Dispose(); } catch (IOException) { }
            try { write.Dispose(); } catch (IOException) { }
        }
        base.Dispose(disposing);
    }
}

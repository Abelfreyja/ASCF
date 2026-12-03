using System.Buffers;

namespace ASCF.Util;

internal static class FileFormatStreamReader
{
    public static ValueTask<int> ReadUpToAsync(Stream stream, Memory<byte> buffer, CancellationToken token)
        => stream.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, token);

    public static int ReadUpTo(Stream stream, Span<byte> buffer)
        => stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);

    public static async Task CopyExactlyAsync(
        Stream source,
        Stream? destination,
        long bytesToCopy,
        int bufferSize,
        AscfBufferTransform? transform,
        AscfRawContentHasher? hasher,
        CancellationToken token)
    {
        if (bytesToCopy <= 0)
        {
            return;
        }

        FileFormatBuffers.ValidateBufferSize(bufferSize, nameof(bufferSize));
        var buffer = ArrayPool<byte>.Shared.Rent((int)Math.Min(bufferSize, bytesToCopy));
        try
        {
            await CopyExactlyAsync(source, destination, bytesToCopy, buffer, transform, hasher, token).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public static async Task CopyExactlyAsync(
        Stream source,
        Stream? destination,
        long bytesToCopy,
        Memory<byte> buffer,
        AscfBufferTransform? transform,
        AscfRawContentHasher? hasher,
        CancellationToken token)
    {
        if (bytesToCopy <= 0)
        {
            return;
        }

        if (buffer.Length == 0)
        {
            throw new ArgumentException("Copy buffer must not be empty.", nameof(buffer));
        }

        var remaining = bytesToCopy;
        while (remaining > 0)
        {
            var read = await source.ReadAsync(buffer[..(int)Math.Min(buffer.Length, remaining)], token).ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException();
            }

            var data = buffer[..read];
            transform?.Invoke(data.Span);
            hasher?.AppendData(data.Span);
            if (destination is not null)
                await destination.WriteAsync(data, token).ConfigureAwait(false);
            remaining -= read;
        }
    }

    public static void HashExactly(Stream source, AscfRawContentHasher? hasher, int byteCount, int bufferSize)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(Math.Min(bufferSize, byteCount));
        try
        {
            while (byteCount > 0)
            {
                var data = buffer.AsSpan(0, Math.Min(byteCount, buffer.Length));
                source.ReadExactly(data);
                hasher?.AppendData(data);
                byteCount -= data.Length;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}

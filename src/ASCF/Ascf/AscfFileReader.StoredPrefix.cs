using System.Buffers;
using System.Security.Cryptography;

namespace ASCF;

public static partial class AscfFileReader
{
    public static async Task<AscfChunkIndex> ReadChunkIndexAsync(FileStream input, AscfReaderOptions options, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(input);
        options.Validate();
        long original = input.Position;
        try
        {
            input.Position = 0;
            var header = await ReadHeaderAsync(input, options, token).ConfigureAwait(false);
            return await ReadChunkIndexFromEndAsync(input, header, token).ConfigureAwait(false);
        }
        finally
        {
            input.Position = original;
        }
    }

    public static async Task<long> DecodeVerifiedStoredRawPrefixAsync(
        Stream input, long archiveLength, int rawPrefixLength, ReadOnlyMemory<byte> expectedBlake3,
        AscfReaderOptions options, AscfDecodedChunkConsumer consume, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(consume);
        options.Validate();
        if (!input.CanSeek || input.Length <= AscfFileFormat.HeaderSize || input.Length >= archiveLength
            || rawPrefixLength <= 0 || expectedBlake3.Length != AscfFileFormat.Blake3HashSize)
            throw new InvalidDataException("Invalid ASCF prefix bounds.");

        var buffer = ArrayPool<byte>.Shared.Rent(AscfFileFormat.DefaultBufferSize);
        try
        {
            input.Position = 0;
            using (var hasher = CreateRawHasher(AscfRawHashAlgorithms.Blake3, options))
            {
                var remaining = input.Length;
                while (remaining > 0)
                {
                    var count = (int)Math.Min(buffer.Length, remaining);
                    await input.ReadExactlyAsync(buffer.AsMemory(0, count), token).ConfigureAwait(false);
                    hasher.AppendData(buffer.AsSpan(0, count));
                    remaining -= count;
                }

                Span<byte> digest = stackalloc byte[AscfFileFormat.Blake3HashSize];
                hasher.FinalizeHashes().CopyBlake3To(digest);
                if (!CryptographicOperations.FixedTimeEquals(digest, expectedBlake3.Span))
                    throw new InvalidDataException("ASCF prefix BLAKE3 does not match.");
            }

            input.Position = 0;
            await input.ReadExactlyAsync(buffer.AsMemory(0, AscfFileFormat.HeaderSize), token).ConfigureAwait(false);
            var header = ValidateHeader(buffer.AsSpan(0, AscfFileFormat.HeaderSize), options, archiveLength);
            if (rawPrefixLength >= header.RawSize)
                throw new InvalidDataException("The ASCF prefix does not shorten the raw file.");

            if (header.RawChunkSize > buffer.Length)
            {
                var resized = ArrayPool<byte>.Shared.Rent(header.RawChunkSize);
                ArrayPool<byte>.Shared.Return(buffer);
                buffer = resized;
            }

            long rawOffset = 0;
            for (var index = 0; rawOffset < rawPrefixLength; ++index)
            {
                token.ThrowIfCancellationRequested();
                if (index >= header.ChunkCount)
                    throw new InvalidDataException("ASCF prefix exceeds its chunk count.");

                await input.ReadExactlyAsync(buffer.AsMemory(0, AscfFileFormat.ChunkHeaderSize), token).ConfigureAwait(false);
                var chunk = AscfChunkHeaderCodec.Read(buffer.AsSpan(0, AscfFileFormat.ChunkHeaderSize), header, index, rawOffset);
                if (chunk.Method != AscfFileFormat.MethodRaw)
                    throw new InvalidDataException("An ASCF prefix requires stored raw chunks.");

                var count = (int)Math.Min(chunk.RawLength, rawPrefixLength - rawOffset);
                var payload = buffer.AsMemory(0, count);
                await input.ReadExactlyAsync(payload, token).ConfigureAwait(false);
                if (count == chunk.RawLength)
                    ValidateStoredChecksumAndRawIfStoredRaw(chunk, payload.Span);

                await consume(payload, header.RawSize, token).ConfigureAwait(false);
                rawOffset += count;
            }

            if (input.Position != input.Length)
                throw new InvalidDataException("ASCF prefix contained trailing bytes.");

            return header.RawSize;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}

using System.Buffers;
using System.Security.Cryptography;
using ASCF.Util;

namespace ASCF;

public static partial class AscfFileReader
{
    public static async Task<long> DecodeVerifiedStoredRawPrefixAsync(
        Stream input, long archiveLength, int rawPrefixLength, ReadOnlyMemory<byte> expectedBlake3,
        AscfReaderOptions options, AscfDecodedChunkConsumer consume, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(consume);
        options.Validate();
        if (!input.CanSeek)
            throw new InvalidDataException("Invalid ASCF prefix bounds.");
        long prefixLength = input.Length;
        ValidateStoredPrefixBounds(prefixLength, archiveLength, rawPrefixLength, expectedBlake3.Length);

        bool readOnce = prefixLength <= AscfFileFormat.DefaultRawChunkBytes;
        var buffer = ArrayPool<byte>.Shared.Rent(readOnce ? (int)prefixLength : AscfFileFormat.DefaultBufferSize);
        try
        {
            input.Position = 0;
            if (readOnce)
            {
                var prefix = buffer.AsMemory(0, (int)prefixLength);
                await input.ReadExactlyAsync(prefix, token).ConfigureAwait(false);
                if (input.Position != input.Length)
                    throw new InvalidDataException("ASCF prefix contained trailing bytes.");

                return await DecodeStoredPrefixMemoryAsync(prefix, archiveLength, rawPrefixLength, expectedBlake3,
                    options, consume, token).ConfigureAwait(false);
            }

            using (var hasher = CreateRawHasher(AscfRawHashAlgorithms.Blake3, options))
            {
                await FileFormatStreamReader.CopyExactlyAsync(input, destination: null, prefixLength, buffer,
                    transform: null, hasher, token).ConfigureAwait(false);
                VerifyStoredPrefixDigest(hasher, expectedBlake3.Span);
            }

            input.Position = 0;
            await input.ReadExactlyAsync(buffer.AsMemory(0, AscfFileFormat.HeaderSize), token).ConfigureAwait(false);
            var header = ReadStoredPrefixHeader(buffer.AsSpan(0, AscfFileFormat.HeaderSize), options, archiveLength, rawPrefixLength);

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
                var chunk = ReadStoredPrefixChunkHeader(buffer.AsSpan(0, AscfFileFormat.ChunkHeaderSize), header, index, rawOffset);

                var count = (int)Math.Min(chunk.RawLength, rawPrefixLength - rawOffset);
                var payload = buffer.AsMemory(0, count);
                await input.ReadExactlyAsync(payload, token).ConfigureAwait(false);
                await ConsumeStoredPrefixChunkAsync(payload, chunk, header.RawSize, consume, token).ConfigureAwait(false);
                rawOffset += count;
            }

            if (input.Position != prefixLength || input.Length != prefixLength)
                throw new InvalidDataException("ASCF prefix contained trailing bytes.");

            return header.RawSize;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public static Task<long> DecodeVerifiedStoredRawPrefixAsync(
        ReadOnlyMemory<byte> input, long archiveLength, int rawPrefixLength, ReadOnlyMemory<byte> expectedBlake3,
        AscfReaderOptions options, AscfDecodedChunkConsumer consume, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(consume);
        options.Validate();
        ValidateStoredPrefixBounds(input.Length, archiveLength, rawPrefixLength, expectedBlake3.Length);
        return DecodeStoredPrefixMemoryAsync(input, archiveLength, rawPrefixLength, expectedBlake3, options, consume, token);
    }

    private static async Task<long> DecodeStoredPrefixMemoryAsync(
        ReadOnlyMemory<byte> input, long archiveLength, int rawPrefixLength, ReadOnlyMemory<byte> expectedBlake3,
        AscfReaderOptions options, AscfDecodedChunkConsumer consume, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        using (var hasher = CreateRawHasher(AscfRawHashAlgorithms.Blake3, options))
        {
            hasher.AppendData(input.Span);
            token.ThrowIfCancellationRequested();
            VerifyStoredPrefixDigest(hasher, expectedBlake3.Span);
        }

        var header = ReadStoredPrefixHeader(input.Span[..AscfFileFormat.HeaderSize], options, archiveLength, rawPrefixLength);
        var remaining = input[AscfFileFormat.HeaderSize..];
        long rawOffset = 0;
        for (int index = 0; rawOffset < rawPrefixLength; ++index)
        {
            token.ThrowIfCancellationRequested();
            if (index >= header.ChunkCount)
                throw new InvalidDataException("ASCF prefix exceeds its chunk count.");
            if (remaining.Length < AscfFileFormat.ChunkHeaderSize)
                throw new EndOfStreamException();

            var chunk = ReadStoredPrefixChunkHeader(remaining.Span[..AscfFileFormat.ChunkHeaderSize], header, index, rawOffset);
            int count = (int)Math.Min(chunk.RawLength, rawPrefixLength - rawOffset);
            remaining = remaining[AscfFileFormat.ChunkHeaderSize..];
            if (count > remaining.Length)
                throw new EndOfStreamException();

            await ConsumeStoredPrefixChunkAsync(remaining[..count], chunk, header.RawSize, consume, token).ConfigureAwait(false);
            remaining = remaining[count..];
            rawOffset += count;
        }

        if (!remaining.IsEmpty)
            throw new InvalidDataException("ASCF prefix contained trailing bytes.");

        return header.RawSize;
    }

    private static void ValidateStoredPrefixBounds(long prefixLength, long archiveLength, int rawPrefixLength, int digestLength)
    {
        if (prefixLength <= AscfFileFormat.HeaderSize || prefixLength >= archiveLength
            || rawPrefixLength <= 0 || digestLength != AscfFileFormat.Blake3HashSize)
            throw new InvalidDataException("Invalid ASCF prefix bounds.");
    }

    private static void VerifyStoredPrefixDigest(AscfRawContentHasher hasher, ReadOnlySpan<byte> expectedBlake3)
    {
        Span<byte> digest = stackalloc byte[AscfFileFormat.Blake3HashSize];
        hasher.FinalizeHashes().CopyBlake3To(digest);
        if (!CryptographicOperations.FixedTimeEquals(digest, expectedBlake3))
            throw new InvalidDataException("ASCF prefix BLAKE3 does not match.");
    }

    private static AscfFileHeader ReadStoredPrefixHeader(ReadOnlySpan<byte> bytes, AscfReaderOptions options,
        long archiveLength, int rawPrefixLength)
    {
        var header = ValidateHeader(bytes, options, archiveLength);
        if (rawPrefixLength >= header.RawSize)
            throw new InvalidDataException("The ASCF prefix does not shorten the raw file.");
        return header;
    }

    private static AscfChunkHeader ReadStoredPrefixChunkHeader(ReadOnlySpan<byte> bytes, AscfFileHeader header, int index, long rawOffset)
    {
        var chunk = AscfChunkHeaderCodec.Read(bytes, header, index, rawOffset);
        if (chunk.Method != AscfFileFormat.MethodRaw)
            throw new InvalidDataException("An ASCF prefix requires stored raw chunks.");
        return chunk;
    }

    private static ValueTask ConsumeStoredPrefixChunkAsync(ReadOnlyMemory<byte> payload, AscfChunkHeader chunk,
        long rawSize, AscfDecodedChunkConsumer consume, CancellationToken token)
    {
        if (payload.Length == chunk.RawLength)
            ValidateStoredChecksumAndRawIfStoredRaw(chunk, payload.Span);
        return consume(payload, rawSize, token);
    }
}

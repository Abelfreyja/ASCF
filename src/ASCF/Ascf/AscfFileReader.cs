using ASCF.Lz4;
using ASCF.Util;
using Microsoft.Win32.SafeHandles;
using System.Buffers;
using System.IO.Hashing;
using System.Runtime.InteropServices;

namespace ASCF;

public delegate ValueTask AscfDecodedChunkConsumer(ReadOnlyMemory<byte> chunk, long rawSize, CancellationToken token);

public interface IAscfStreamDecodeScheduler
{
    bool AllowsChunkReadAhead => false;

    ArrayPool<byte> GetScratchPool(int minimumLength) => ArrayPool<byte>.Shared;

    ValueTask WaitForBytesAsync(long encodedLength, CancellationToken token);

    ValueTask<IAsyncDisposable> AcquireAsync(CancellationToken token);
}

public static partial class AscfFileReader
{
    public readonly record struct DecodeResult(AscfRawHashes Hashes, long RawSize);
    public readonly record struct DecodedArrayResult(byte[] Raw, AscfRawHashes Hashes, long RawSize);
    public readonly record struct StoredHashDecodeResult(AscfRawHashes StoredHashes, long RawSize);
    public readonly record struct DecodedArrayStoredHashResult(byte[] Raw, AscfRawHashes StoredHashes, long RawSize);
    public readonly record struct StoredStreamResult(AscfRawHashes Hashes, AscfRawHashes StoredHashes, long RawSize, long StoredSize);

    private readonly record struct DecodeFileResult(AscfRawHashes Hashes, AscfRawHashes StoredHashes, long RawSize, bool HasHashes);
    private readonly record struct DecodedChunkResult(long RawSize, long EncodedOffset, List<AscfChunkIndexEntry> Entries);
    [StructLayout(LayoutKind.Auto)]
    private readonly record struct ChunkRange(int Start, int End);

    private sealed class DecodedRawChunk(PooledBufferOwner raw) : IDisposable
    {
        public ReadOnlyMemory<byte> Raw => raw.ReadOnlyMemory;

        public void Dispose()
            => raw.Dispose();
    }

    public static bool LooksLikeAscf(ReadOnlySpan<byte> buffer)
        => LooksLikeAscf(buffer, AscfReaderOptions.Default);

    public static bool LooksLikeAscf(ReadOnlySpan<byte> buffer, AscfReaderOptions options)
    {
        options.Validate();
        if (buffer.Length < AscfFileFormat.HeaderSize)
        {
            return false;
        }

        return AscfFileHeaderCodec.TryRead(buffer, options.MaxRawFileBytes, out _);
    }

    public static bool TryReadMetadata(ReadOnlySpan<byte> header, long encodedSize, out AscfFileMetadata metadata)
        => TryReadMetadata(header, encodedSize, AscfReaderOptions.Default, out metadata);

    public static bool TryReadMetadata(ReadOnlySpan<byte> header, long encodedSize, AscfReaderOptions options, out AscfFileMetadata metadata)
    {
        options.Validate();
        metadata = default;
        if (header.Length < AscfFileFormat.HeaderSize || encodedSize < AscfFileFormat.HeaderSize)
        {
            return false;
        }

        if (!AscfFileHeaderCodec.TryRead(header[..AscfFileFormat.HeaderSize], options.MaxRawFileBytes, out var fileHeader))
        {
            return false;
        }

        try
        {
            ValidateRequiredStoredHashes(fileHeader, options);
            ValidateEncodedSize(fileHeader, encodedSize);
        }
        catch (InvalidDataException)
        {
            return false;
        }

        metadata = ToMetadata(fileHeader, encodedSize);
        return true;
    }

    public static AscfFileMetadata ReadMetadata(ReadOnlySpan<byte> header, long encodedSize)
        => ReadMetadata(header, encodedSize, AscfReaderOptions.Default);

    public static AscfFileMetadata ReadMetadata(ReadOnlySpan<byte> header, long encodedSize, AscfReaderOptions options)
        => TryReadMetadata(header, encodedSize, options, out var metadata)
            ? metadata
            : throw new InvalidDataException(".ascf header is invalid.");

    public static Task<bool> FileLooksLikeAscfAsync(string path, CancellationToken token)
        => FileLooksLikeAscfAsync(path, AscfReaderOptions.Default, token);

    public static async Task<bool> FileLooksLikeAscfAsync(string path, AscfReaderOptions options, CancellationToken token)
    {
        options.Validate();
        var stream = FileFormatStreams.OpenSequentialReadAsync(path, options.BufferSize, FileShare.ReadWrite | FileShare.Delete);
        await using (stream.ConfigureAwait(false))
        {
            if (stream.Length < AscfFileFormat.HeaderSize)
            {
                return false;
            }

            var header = new byte[AscfFileFormat.HeaderSize];
            await stream.ReadExactlyAsync(header.AsMemory(0, header.Length), token).ConfigureAwait(false);
            return LooksLikeAscf(header, options);
        }
    }

    public static AscfRawHashes ReadRawHashes(string path)
        => ReadRawHashes(path, AscfReaderOptions.Default);

    public static AscfRawHashes ReadRawHashes(string path, AscfReaderOptions options)
    {
        options.Validate();
        using var input = FileFormatStreams.OpenSequentialRead(path, options.BufferSize);

        return ReadHeader(input, options).RawHashes.ToPublic();
    }

    public static AscfFileMetadata ReadMetadata(string path)
        => ReadMetadata(path, AscfReaderOptions.Default);

    public static AscfFileMetadata ReadMetadata(string path, AscfReaderOptions options)
    {
        options.Validate();
        using var input = FileFormatStreams.OpenSequentialRead(path, options.BufferSize);

        var header = ReadHeader(input, options);
        return ToMetadata(header, input.Length);
    }

    public static Task<AscfRawHashes> ReadRawHashesAsync(string path, CancellationToken token)
        => ReadRawHashesAsync(path, AscfReaderOptions.Default, token);

    public static async Task<AscfRawHashes> ReadRawHashesAsync(string path, AscfReaderOptions options, CancellationToken token)
    {
        options.Validate();
        var input = FileFormatStreams.OpenSequentialReadAsync(path, options.BufferSize);
        await using (input.ConfigureAwait(false))
        {
            var fileHeader = await ReadHeaderAsync(input, options, token).ConfigureAwait(false);
            return fileHeader.RawHashes.ToPublic();
        }
    }

    public static Task<AscfFileMetadata> ReadMetadataAsync(string path, CancellationToken token)
        => ReadMetadataAsync(path, AscfReaderOptions.Default, token);

    public static async Task<AscfFileMetadata> ReadMetadataAsync(string path, AscfReaderOptions options, CancellationToken token)
    {
        options.Validate();
        var input = FileFormatStreams.OpenSequentialReadAsync(path, options.BufferSize);
        await using (input.ConfigureAwait(false))
        {
            var fileHeader = await ReadHeaderAsync(input, options, token).ConfigureAwait(false);
            return ToMetadata(fileHeader, input.Length);
        }
    }

    /// <summary> reads metadata from a complete header without requiring the declared encoded length </summary>
    public static Task<AscfFileMetadata> ReadPartialMetadataAsync(string path, CancellationToken token)
        => ReadPartialMetadataAsync(path, AscfReaderOptions.Default, token);

    /// <summary> reads metadata from a complete header without requiring the declared encoded length </summary>
    public static async Task<AscfFileMetadata> ReadPartialMetadataAsync(
        string path,
        AscfReaderOptions options,
        CancellationToken token)
    {
        options.Validate();
        var input = FileFormatStreams.OpenSequentialReadAsync(
            path,
            options.BufferSize,
            FileShare.ReadWrite | FileShare.Delete);
        await using (input.ConfigureAwait(false))
        {
            var header = new byte[AscfFileFormat.HeaderSize];
            await input.ReadExactlyAsync(header.AsMemory(), token).ConfigureAwait(false);
            return ToMetadata(ValidateHeader(header, options, encodedLength: null), input.Length);
        }
    }

    /// <summary> reads metadata and snaps an encoded byte count to a chunk aligned resume point </summary>
    public static Task<AscfResumeInfo> ReadResumeInfoAsync(string path, long encodedBytes, CancellationToken token)
        => ReadResumeInfoAsync(path, encodedBytes, AscfReaderOptions.Default, token);

    /// <summary> reads metadata and snaps an encoded byte count to a chunk aligned resume point </summary>
    public static async Task<AscfResumeInfo> ReadResumeInfoAsync(string path, long encodedBytes, AscfReaderOptions options, CancellationToken token)
    {
        options.Validate();
        var input = FileFormatStreams.OpenSequentialReadAsync(path, options.BufferSize);
        await using (input.ConfigureAwait(false))
            return await ReadResumeInfoAsync(input, encodedBytes, options, token).ConfigureAwait(false);
    }

    public static async Task<AscfResumeInfo> ReadResumeInfoAsync(
        FileStream input, long encodedBytes, AscfReaderOptions options, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(input);
        options.Validate();
        var header = new byte[AscfFileFormat.HeaderSize];
        await ReadExactlyAtAsync(input.SafeFileHandle, header, 0, token).ConfigureAwait(false);
        var fileHeader = ValidateHeader(header, options, input.Length);
        var metadata = ToMetadata(fileHeader, input.Length);
        var position = await ReadResumePositionFromEndAsync(input, fileHeader, metadata, encodedBytes, token)
            .ConfigureAwait(false);
        return new AscfResumeInfo(metadata, position);
    }

    /// <summary> reads the chunk index from a complete file </summary>
    public static AscfChunkIndex ReadChunkIndex(string path)
        => ReadChunkIndex(path, AscfReaderOptions.Default);

    /// <summary> reads the chunk index from a complete file </summary>
    public static AscfChunkIndex ReadChunkIndex(string path, AscfReaderOptions options)
    {
        options.Validate();
        using var input = FileFormatStreams.OpenSequentialRead(path, options.BufferSize);

        var fileHeader = ReadHeader(input, options);
        return ReadChunkIndexFromEnd(input, fileHeader);
    }

    /// <summary> reads the chunk index from a complete file </summary>
    public static Task<AscfChunkIndex> ReadChunkIndexAsync(string path, CancellationToken token)
        => ReadChunkIndexAsync(path, AscfReaderOptions.Default, token);

    /// <summary> reads the chunk index from a complete file </summary>
    public static async Task<AscfChunkIndex> ReadChunkIndexAsync(string path, AscfReaderOptions options, CancellationToken token)
    {
        options.Validate();
        var input = FileFormatStreams.OpenSequentialReadAsync(path, options.BufferSize);
        await using (input.ConfigureAwait(false))
            return await ReadChunkIndexAsync(input, options, token).ConfigureAwait(false);
    }

    /// <summary> validates a partial file for chunk aligned resume </summary>
    public static Task<AscfPartialValidationResult> ValidatePartialFileAsync(string path, CancellationToken token)
        => ValidatePartialFileAsync(path, AscfReaderOptions.Default, token);

    /// <summary> validates a partial file for chunk aligned resume </summary>
    public static async Task<AscfPartialValidationResult> ValidatePartialFileAsync(string path, AscfReaderOptions options, CancellationToken token)
    {
        options.Validate();
        var input = FileFormatStreams.OpenSequentialReadAsync(path, options.BufferSize, FileShare.ReadWrite | FileShare.Delete);
        await using (input.ConfigureAwait(false))
        {
            if (input.Length < AscfFileFormat.HeaderSize)
            {
                return new AscfPartialValidationResult(false, false, false, 0, 0, 0);
            }

            var header = new byte[AscfFileFormat.HeaderSize];
            await input.ReadExactlyAsync(header.AsMemory(0, header.Length), token).ConfigureAwait(false);
            if (!AscfFileHeaderCodec.TryRead(header, options.MaxRawFileBytes, out var fileHeader))
            {
                return new AscfPartialValidationResult(false, false, true, 0, 0, 0);
            }

            if (PartialEncodedSizeExceeded(fileHeader, input.Length))
            {
                return new AscfPartialValidationResult(true, false, true, 0, 0, input.Length);
            }

            return await ValidatePartialChunksAsync(input, fileHeader, token).ConfigureAwait(false);
        }
    }

    public static byte[] DecodeToArray(ReadOnlySpan<byte> encoded)
        => DecodeToArray(encoded, AscfReaderOptions.Default);

    public static byte[] DecodeToArray(ReadOnlySpan<byte> encoded, AscfReaderOptions options)
    {
        options.Validate();
        var fileHeader = ValidateHeader(encoded, options, encoded.Length);
        var raw = AllocateInMemoryDecodeBuffer(fileHeader, options);
        DecodeToArray(encoded, raw, fileHeader, hasher: null);
        return raw;
    }

    public static byte[] DecodeToArray(byte[] encoded)
        => DecodeToArray(encoded.AsSpan(), AscfReaderOptions.Default);

    public static byte[] DecodeToArray(byte[] encoded, AscfReaderOptions options)
        => DecodeToArray(encoded.AsSpan(), options);

    public static DecodedArrayStoredHashResult DecodeToArrayWithStoredHashes(ReadOnlySpan<byte> encoded)
        => DecodeToArrayWithStoredHashes(encoded, AscfReaderOptions.Default);

    public static DecodedArrayStoredHashResult DecodeToArrayWithStoredHashes(ReadOnlySpan<byte> encoded, AscfReaderOptions options)
    {
        options.Validate();
        var fileHeader = ValidateHeader(encoded, options, encoded.Length);
        var raw = AllocateInMemoryDecodeBuffer(fileHeader, options);
        DecodeToArray(encoded, raw, fileHeader, hasher: null);
        return new DecodedArrayStoredHashResult(raw, fileHeader.RawHashes.ToPublic(), fileHeader.RawSize);
    }

    public static DecodedArrayStoredHashResult DecodeToArrayWithStoredHashes(byte[] encoded)
        => DecodeToArrayWithStoredHashes(encoded.AsSpan(), AscfReaderOptions.Default);

    public static DecodedArrayStoredHashResult DecodeToArrayWithStoredHashes(byte[] encoded, AscfReaderOptions options)
        => DecodeToArrayWithStoredHashes(encoded.AsSpan(), options);

    public static DecodedArrayResult DecodeToArrayWithHash(ReadOnlySpan<byte> encoded)
        => DecodeToArrayWithHash(encoded, AscfReaderOptions.Default);

    public static DecodedArrayResult DecodeToArrayWithHash(ReadOnlySpan<byte> encoded, AscfReaderOptions options)
    {
        ValidateHashResultOptions(options);
        var fileHeader = ValidateHeader(encoded, options, encoded.Length);
        var raw = AllocateInMemoryDecodeBuffer(fileHeader, options);
        using var hasher = CreateRawHasher(GetHashAlgorithms(fileHeader, options), options);
        var hashes = DecodeToArray(encoded, raw, fileHeader, hasher);
        return new DecodedArrayResult(raw, GetResultHashes(hashes, options), fileHeader.RawSize);
    }

    public static DecodedArrayResult DecodeToArrayWithHash(byte[] encoded)
        => DecodeToArrayWithHash(encoded.AsSpan(), AscfReaderOptions.Default);

    public static DecodedArrayResult DecodeToArrayWithHash(byte[] encoded, AscfReaderOptions options)
        => DecodeToArrayWithHash(encoded.AsSpan(), options);

    public static Task<byte[]> DecodeFileToArrayAsync(string inputPath, CancellationToken token)
        => DecodeFileToArrayAsync(inputPath, AscfReaderOptions.Default, token);

    public static async Task<byte[]> DecodeFileToArrayAsync(string inputPath, AscfReaderOptions options, CancellationToken token)
    {
        options.Validate();
        var input = FileFormatStreams.OpenSequentialReadAsync(inputPath, options.BufferSize);
        await using (input.ConfigureAwait(false))
        {
            return await DecodeStreamToArrayAsync(input, transform: null, options, token).ConfigureAwait(false);
        }
    }

    public static Task<byte[]> DecodeStreamToArrayAsync(Stream encodedStream, CancellationToken token)
        => DecodeStreamToArrayAsync(encodedStream, transform: null, AscfReaderOptions.Default, token);

    public static Task<byte[]> DecodeStreamToArrayAsync(
        Stream encodedStream,
        AscfReaderOptions options,
        CancellationToken token)
        => DecodeStreamToArrayAsync(encodedStream, transform: null, options, token);

    public static Task<byte[]> DecodeStreamToArrayAsync(
        Stream encodedStream,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
        => DecodeStreamToArrayCoreAsync(encodedStream, transform, options, token);

    public static async Task<byte[]> DecodeStreamToArrayAsync(
        Stream encodedStream,
        long encodedLength,
        AscfReaderOptions options,
        CancellationToken token)
    {
        using LengthLimitedReadStream input = new(encodedStream, encodedLength, leaveOpen: true);
        return await DecodeStreamToArrayCoreAsync(input, transform: null, options, token, encodedLength)
            .ConfigureAwait(false);
    }

    public static DecodeResult ComputeFileHash(string inputPath)
        => ComputeFileHash(inputPath, AscfReaderOptions.Default);

    public static DecodeResult ComputeFileHash(string inputPath, AscfReaderOptions options)
    {
        ValidateHashResultOptions(options);
        using var input = FileFormatStreams.OpenSequentialRead(inputPath, options.BufferSize);
        var fileHeader = ReadHeader(input, options);
        using var hasher = CreateRawHasher(GetHashAlgorithms(fileHeader, options), options);

        var chunkHeader = new byte[AscfFileFormat.ChunkHeaderSize];
        var maxStoredPayloadSize = fileHeader.RawChunkSize;
        var compressedBuffer = ArrayPool<byte>.Shared.Rent(maxStoredPayloadSize);
        var rawBuffer = ArrayPool<byte>.Shared.Rent(fileHeader.RawChunkSize);
        var entries = new List<AscfChunkIndexEntry>(fileHeader.ChunkCount);
        try
        {
            long rawSize = 0;
            long encodedOffset = AscfFileFormat.HeaderSize;
            for (var chunkIndex = 0; chunkIndex < fileHeader.ChunkCount; chunkIndex++)
            {
                input.ReadExactly(chunkHeader);
                var chunk = AscfChunkHeaderCodec.Read(chunkHeader, fileHeader, chunkIndex, rawSize);

                input.ReadExactly(compressedBuffer.AsSpan(0, chunk.StoredLength));
                ValidateStoredChecksumAndRawIfStoredRaw(chunk, compressedBuffer.AsSpan(0, chunk.StoredLength));
                if (chunk.StoresRaw)
                {
                    hasher.AppendData(compressedBuffer.AsSpan(0, chunk.RawLength));
                }
                else
                {
                    Lz4BlockCodec.Decode(compressedBuffer.AsSpan(0, chunk.StoredLength), rawBuffer.AsSpan(0, chunk.RawLength), chunk.RawLength);
                    ValidateRawChecksum(chunk, rawBuffer.AsSpan(0, chunk.RawLength));
                    hasher.AppendData(rawBuffer.AsSpan(0, chunk.RawLength));
                }

                entries.Add(ToIndexEntry(chunk, encodedOffset));
                rawSize += chunk.RawLength;
                encodedOffset += AscfFileFormat.ChunkHeaderSize + chunk.StoredLength;
            }

            if (rawSize != fileHeader.RawSize)
            {
                throw new InvalidDataException(".ascf decoded raw size did not match the header.");
            }

            ReadAndValidateIndex(input, entries, rawSize, encodedOffset);
            if (input.Position != input.Length)
            {
                throw new InvalidDataException(".ascf file contained trailing bytes.");
            }

            return new DecodeResult(GetResultHashes(FinalizeHashes(fileHeader, hasher), options), rawSize);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rawBuffer);
            ArrayPool<byte>.Shared.Return(compressedBuffer);
        }
    }

    public static Task<StoredStreamResult> CopyEncodedStreamToFileAsync(
        Stream encodedStream,
        string outputPath,
        CancellationToken token)
        => CopyEncodedStreamToFileAsync(encodedStream, outputPath, transform: null, AscfReaderOptions.Default, token);

    public static Task<StoredStreamResult> CopyEncodedStreamToFileAsync(
        Stream encodedStream,
        string outputPath,
        AscfBufferTransform? transform,
        CancellationToken token)
        => CopyEncodedStreamToFileAsync(encodedStream, outputPath, transform, AscfReaderOptions.Default, token);

    public static async Task<StoredStreamResult> CopyEncodedStreamToFileAsync(
        Stream encodedStream,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
    {
        ValidateHashResultOptions(options);
        using var stagedFile = FileFormatPaths.CreateStagedFile(outputPath);
        StoredStreamResult result;
        var output = stagedFile.OpenSequentialWrite(options.BufferSize);
        await using (output.ConfigureAwait(false))
            result = await ValidateStoredStreamAsync(encodedStream, output, copyPayload: true, transform, options, token)
                .ConfigureAwait(false);
        stagedFile.Commit();
        return result;
    }

    public static async Task<StoredStreamResult> FinalizeEncodedFileAsync(
        string path, AscfReaderOptions options, CancellationToken token)
    {
        ValidateHashResultOptions(options);
        token.ThrowIfCancellationRequested();
        var file = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None,
            options.BufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
        await using (file.ConfigureAwait(false))
            return await ValidateStoredStreamAsync(file, file, copyPayload: false, transform: null, options, token)
                .ConfigureAwait(false);
    }

    private static async Task<StoredStreamResult> ValidateStoredStreamAsync(
        Stream encodedStream, FileStream output, bool copyPayload,
        AscfBufferTransform? transform, AscfReaderOptions options, CancellationToken token)
    {
        var header = new byte[AscfFileFormat.HeaderSize];
        var encodedStartPosition = encodedStream.CanSeek ? encodedStream.Position : 0;
        await ReadTransformedBytesAsync(encodedStream, header.AsMemory(0, header.Length), transform, token).ConfigureAwait(false);
        var fileHeader = ValidateHeader(
            header,
            options,
            encodedStream.CanSeek ? encodedStream.Length - encodedStartPosition : null);

        using var hasher = CreateRawHasher(GetHashAlgorithms(fileHeader, options), options);
        if (copyPayload) await output.WriteAsync(header.AsMemory(0, header.Length), token).ConfigureAwait(false);

        var chunkHeader = new byte[AscfFileFormat.ChunkHeaderSize];
        var decoded = await DecodeChunksAsync(
                encodedStream,
                copyPayload ? output : Stream.Null,
                hasher,
                fileHeader,
                chunkHeader,
                transform,
                writeWirePayload: true,
                token: token)
            .ConfigureAwait(false);
        await ReadAndValidateIndexAsync(encodedStream, copyPayload ? output : Stream.Null, decoded.Entries, decoded.RawSize, decoded.EncodedOffset, transform, writeWirePayload: true, token: token)
            .ConfigureAwait(false);

        if (await HasTrailingByteAsync(encodedStream, transform, token).ConfigureAwait(false))
        {
            throw new InvalidDataException(".ascf stream contained trailing bytes.");
        }

        var hashes = FinalizeHashes(fileHeader, hasher);
        var storedHashes = fileHeader.RawHashes.Merge(hashes);
        await RewriteStoredHeaderAsync(
                output,
                fileHeader,
                output.Length,
                storedHashes,
                token)
            .ConfigureAwait(false);
        return new StoredStreamResult(GetResultHashes(hashes, options), storedHashes.ToPublic(), decoded.RawSize, output.Length);
    }

    public static Task<DecodeResult> DecodeFileToRawFileAsync(
        string inputPath,
        string outputPath,
        CancellationToken token)
        => DecodeFileToRawFileAsync(inputPath, outputPath, AscfReaderOptions.Default, token);

    public static async Task<DecodeResult> DecodeFileToRawFileAsync(
        string inputPath,
        string outputPath,
        AscfReaderOptions options,
        CancellationToken token)
    {
        ValidateHashResultOptions(options);
        var result = await DecodeCompleteFileCoreAsync(inputPath, outputPath, options, computeHash: true, token)
            .ConfigureAwait(false);
        return RequireHash(result);
    }

    public static Task<long> DecodeFileToFileAsync(
        string inputPath,
        string outputPath,
        CancellationToken token)
        => DecodeFileToFileAsync(inputPath, outputPath, AscfReaderOptions.Default, token);

    public static async Task<long> DecodeFileToFileAsync(
        string inputPath,
        string outputPath,
        AscfReaderOptions options,
        CancellationToken token)
    {
        options.Validate();
        var result = await DecodeCompleteFileCoreAsync(inputPath, outputPath, options, computeHash: false, token)
            .ConfigureAwait(false);
        return result.RawSize;
    }

    public static Task<long> DecodeFileToStreamAsync(
        string inputPath,
        Stream output,
        CancellationToken token)
        => DecodeFileToStreamAsync(inputPath, output, AscfReaderOptions.Default, token);

    public static async Task<long> DecodeFileToStreamAsync(
        string inputPath,
        Stream output,
        AscfReaderOptions options,
        CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(output);
        if (!output.CanWrite)
        {
            throw new ArgumentException("Output stream must be writable.", nameof(output));
        }

        options.Validate();
        var input = FileFormatStreams.OpenSequentialReadAsync(inputPath, options.BufferSize);
        await using (input.ConfigureAwait(false))
        {
            return await DecodeStreamToStreamAsync(input, output, transform: null, options, token)
                .ConfigureAwait(false);
        }
    }

    public static Task<StoredHashDecodeResult> DecodeFileToFileWithStoredHashesAsync(
        string inputPath,
        string outputPath,
        CancellationToken token)
        => DecodeFileToFileWithStoredHashesAsync(inputPath, outputPath, AscfReaderOptions.Default, token);

    public static async Task<StoredHashDecodeResult> DecodeFileToFileWithStoredHashesAsync(
        string inputPath,
        string outputPath,
        AscfReaderOptions options,
        CancellationToken token)
    {
        var result = await DecodeCompleteFileCoreAsync(inputPath, outputPath, options, computeHash: false, token)
            .ConfigureAwait(false);
        return new StoredHashDecodeResult(result.StoredHashes, result.RawSize);
    }

    public static Task<DecodeResult> DecodeFileToRawFileParallelAsync(
        string inputPath,
        string outputPath,
        CancellationToken token)
        => DecodeFileToRawFileParallelAsync(inputPath, outputPath, AscfReaderOptions.Default, token);

    public static Task<DecodeResult> DecodeFileToRawFileParallelAsync(
        string inputPath,
        string outputPath,
        AscfReaderOptions options,
        CancellationToken token)
        => DecodeFileToRawFileParallelWithHashAsync(inputPath, outputPath, options, token);

    public static Task<DecodeResult> DecodeFileToRawFileParallelOrderedAsync(
        string inputPath,
        string outputPath,
        CancellationToken token)
        => DecodeFileToRawFileParallelOrderedAsync(inputPath, outputPath, AscfReaderOptions.Default, token);

    public static Task<DecodeResult> DecodeFileToRawFileParallelOrderedAsync(
        string inputPath,
        string outputPath,
        AscfReaderOptions options,
        CancellationToken token)
        => DecodeFileToRawFileParallelWithHashAsync(inputPath, outputPath, options with
        {
            ParallelDecodeMode = AscfParallelDecodeMode.OrderedWrite
        }, token);

    private static async Task<DecodeFileResult> DecodeCompleteFileCoreAsync(
        string inputPath,
        string outputPath,
        AscfReaderOptions options,
        bool computeHash,
        CancellationToken token)
    {
        options.Validate();
        var input = FileFormatStreams.OpenRandomReadAsync(inputPath, options.BufferSize);
        await using (input.ConfigureAwait(false))
            return await DecodeCompleteFileCoreAsync(input, outputPath, options, computeHash, token).ConfigureAwait(false);
    }

    private static async Task<DecodeFileResult> DecodeCompleteFileCoreAsync(
        FileStream input,
        string outputPath,
        AscfReaderOptions options,
        bool computeHash,
        CancellationToken token)
    {
        options.Validate();
        input.Position = 0;
        using var stagedFile = FileFormatPaths.CreateStagedFile(outputPath);
        var fileHeader = await ReadHeaderAsync(input, options, token).ConfigureAwait(false);
        var chunkIndex = await ReadChunkIndexFromEndAsync(input, fileHeader, token).ConfigureAwait(false);
        var workerCount = options.GetParallelDecodeWorkerCount();
        if (ShouldDecodeCompleteFileInOrder(chunkIndex, workerCount))
        {
            var inOrderResult = await DecodeCompleteFileInOrderAsync(input, stagedFile, fileHeader, chunkIndex, options, computeHash, token)
                .ConfigureAwait(false);
            stagedFile.Commit();
            return inOrderResult;
        }

        var decodeMode = options.ResolveParallelDecodeMode(computeHash);
        var result = decodeMode switch
        {
            AscfParallelDecodeMode.OrderedWrite => await DecodeCompleteFileParallelOrderedAsync(input, stagedFile, fileHeader, chunkIndex, options, workerCount, computeHash, token).ConfigureAwait(false),
            AscfParallelDecodeMode.RandomWrite => await DecodeCompleteFileParallelRandomWriteAsync(input, stagedFile, fileHeader, chunkIndex, options, workerCount, computeHash, token).ConfigureAwait(false),
            _ => throw new ArgumentOutOfRangeException(nameof(options), decodeMode, "Parallel decode mode is not supported.")
        };
        stagedFile.Commit();
        return result;
    }

    private static async Task<DecodeResult> DecodeFileToRawFileParallelWithHashAsync(
        string inputPath,
        string outputPath,
        AscfReaderOptions options,
        CancellationToken token)
    {
        ValidateHashResultOptions(options);
        var result = await DecodeCompleteFileCoreAsync(inputPath, outputPath, options, computeHash: true, token)
            .ConfigureAwait(false);
        return RequireHash(result);
    }

    public static Task<long> DecodeFileToFileParallelAsync(
        string inputPath,
        string outputPath,
        CancellationToken token)
        => DecodeFileToFileParallelAsync(inputPath, outputPath, AscfReaderOptions.Default, token);

    public static async Task<long> DecodeFileToFileParallelAsync(
        string inputPath,
        string outputPath,
        AscfReaderOptions options,
        CancellationToken token)
    {
        var result = await DecodeCompleteFileCoreAsync(inputPath, outputPath, options, computeHash: false, token)
            .ConfigureAwait(false);
        return result.RawSize;
    }

    internal static async Task<long> DecodeFileToFileParallelAsync(
        FileStream input,
        string outputPath,
        AscfReaderOptions options,
        CancellationToken token)
    {
        var result = await DecodeCompleteFileCoreAsync(input, outputPath, options, computeHash: false, token).ConfigureAwait(false);
        return result.RawSize;
    }

    private static bool ShouldDecodeCompleteFileInOrder(AscfChunkIndex chunkIndex, int workerCount)
        => workerCount <= 1 || chunkIndex.Entries.Count <= 1;

    private static async Task<DecodeFileResult> DecodeCompleteFileInOrderAsync(
        FileStream input,
        FileFormatPaths.StagedFile stagedFile,
        AscfFileHeader fileHeader,
        AscfChunkIndex chunkIndex,
        AscfReaderOptions options,
        bool computeHash,
        CancellationToken token)
    {
        var output = stagedFile.OpenSequentialWrite(options.BufferSize);
        await using (output.ConfigureAwait(false))
        {
            using var hasher = computeHash ? CreateRawHasher(GetHashAlgorithms(fileHeader, options), options) : null;
            await DecodeIndexedChunksInOrderAsync(input, output, hasher, fileHeader, chunkIndex, token)
                .ConfigureAwait(false);

            return hasher is null
                ? CreateHashlessDecodeResult(fileHeader, fileHeader.RawSize)
                : CreateHashedDecodeResult(fileHeader, FinalizeHashes(fileHeader, hasher), options, fileHeader.RawSize);
        }
    }

    private static async Task<DecodeFileResult> DecodeCompleteFileParallelRandomWriteAsync(
        FileStream input,
        FileFormatPaths.StagedFile stagedFile,
        AscfFileHeader fileHeader,
        AscfChunkIndex chunkIndex,
        AscfReaderOptions options,
        int workerCount,
        bool computeHash,
        CancellationToken token)
    {
        var output = stagedFile.OpenRandomReadWrite(options.BufferSize);
        await using (output.ConfigureAwait(false))
        {
            await DecodeChunksParallelRandomWriteAsync(
                    input.SafeFileHandle,
                    output.SafeFileHandle,
                    fileHeader,
                    chunkIndex,
                    workerCount,
                    token)
                .ConfigureAwait(false);

            var hashes = AscfRawHashBytes.Empty;
            if (computeHash)
            {
                await output.FlushAsync(token).ConfigureAwait(false);
                output.Position = 0;
                hashes = await ComputeHashesAsync(output, GetHashAlgorithms(fileHeader, options), options, token).ConfigureAwait(false);
                ValidateComputedStoredHashes(fileHeader, hashes);
            }

            return computeHash
                ? CreateHashedDecodeResult(fileHeader, hashes, options, fileHeader.RawSize)
                : CreateHashlessDecodeResult(fileHeader, fileHeader.RawSize);
        }
    }

    private static async Task<DecodeFileResult> DecodeCompleteFileParallelOrderedAsync(
        FileStream input,
        FileFormatPaths.StagedFile stagedFile,
        AscfFileHeader fileHeader,
        AscfChunkIndex chunkIndex,
        AscfReaderOptions options,
        int workerCount,
        bool computeHash,
        CancellationToken token)
    {
        var output = stagedFile.OpenSequentialWrite(options.BufferSize);
        await using (output.ConfigureAwait(false))
        {
            using var hasher = computeHash ? CreateRawHasher(GetHashAlgorithms(fileHeader, options), options) : null;
            await DecodeChunksParallelOrderedAsync(
                    input.SafeFileHandle,
                    output,
                    hasher,
                    fileHeader,
                    chunkIndex,
                    workerCount,
                    token)
                .ConfigureAwait(false);

            return hasher is null
                ? CreateHashlessDecodeResult(fileHeader, fileHeader.RawSize)
                : CreateHashedDecodeResult(fileHeader, FinalizeHashes(fileHeader, hasher), options, fileHeader.RawSize);
        }
    }

    public static Task<WrappedLz4FileFormat.WriteResult?> TryWriteStoredRawWrappedLz4Async(
        string inputPath,
        string outputPath,
        CancellationToken token)
        => TryWriteStoredRawWrappedLz4Async(inputPath, outputPath, AscfReaderOptions.Default, token);

    public static async Task<WrappedLz4FileFormat.WriteResult?> TryWriteStoredRawWrappedLz4Async(
        string inputPath,
        string outputPath,
        AscfReaderOptions options,
        CancellationToken token)
    {
        options.Validate();
        var input = FileFormatStreams.OpenSequentialReadAsync(inputPath, options.BufferSize);
        await using (input.ConfigureAwait(false))
        {
            var result = await TryWriteStoredRawWrappedLz4Async(input, outputPath, options, token).ConfigureAwait(false);
            return result.Written;
        }
    }

    internal static async Task<(WrappedLz4FileFormat.WriteResult? Written, long RawSize)> TryWriteStoredRawWrappedLz4Async(
        FileStream input,
        string outputPath,
        AscfReaderOptions options,
        CancellationToken token)
    {
        options.Validate();
        input.Position = 0;
        using var stagedFile = FileFormatPaths.CreateStagedFile(outputPath);
        var fileHeader = await ReadHeaderAsync(input, options, token).ConfigureAwait(false);
        if (fileHeader.RawSize > int.MaxValue)
        {
            return (null, fileHeader.RawSize);
        }

        var wrappedRawSize = (int)fileHeader.RawSize;

        var output = stagedFile.OpenSequentialWrite(options.BufferSize);
        await using (output.ConfigureAwait(false))
        {
            await WriteWrappedRawHeaderAsync(output, wrappedRawSize, token).ConfigureAwait(false);
            if (!await TryCopyStoredRawChunksAsWrappedLz4Async(input, output, fileHeader, token).ConfigureAwait(false))
            {
                return (null, fileHeader.RawSize);
            }

        }

        stagedFile.Commit();
        return (new WrappedLz4FileFormat.WriteResult(fileHeader.RawSize,
            WrappedLz4FileFormat.HeaderSize + fileHeader.RawSize), fileHeader.RawSize);
    }

    private static async Task<AscfFileHeader> ReadHeaderAsync(Stream input, AscfReaderOptions options, CancellationToken token)
    {
        var header = new byte[AscfFileFormat.HeaderSize];
        var encodedStartPosition = input.CanSeek ? input.Position : 0;
        await input.ReadExactlyAsync(header.AsMemory(0, header.Length), token).ConfigureAwait(false);
        return ValidateHeader(
            header,
            options,
            input.CanSeek ? input.Length - encodedStartPosition : null);
    }

    private static AscfFileHeader ReadHeader(Stream input, AscfReaderOptions options)
    {
        var header = new byte[AscfFileFormat.HeaderSize];
        var encodedStartPosition = input.CanSeek ? input.Position : 0;
        input.ReadExactly(header);
        return ValidateHeader(
            header,
            options,
            input.CanSeek ? input.Length - encodedStartPosition : null);
    }

    private static async Task WriteWrappedRawHeaderAsync(Stream output, int rawSize, CancellationToken token)
    {
        var wrappedHeader = new byte[WrappedLz4FileFormat.HeaderSize];
        WrappedLz4FileFormat.WriteHeader(wrappedHeader, rawSize, rawSize);
        await output.WriteAsync(wrappedHeader.AsMemory(0, wrappedHeader.Length), token).ConfigureAwait(false);
    }

    private static async Task RewriteStoredHeaderAsync(
        FileStream output,
        AscfFileHeader fileHeader,
        long encodedSize,
        AscfRawHashBytes rawHashes,
        CancellationToken token)
    {
        var header = new byte[AscfFileFormat.HeaderSize];
        AscfFileHeaderCodec.Write(
            header,
            fileHeader.RawSize,
            fileHeader.RawChunkSize,
            fileHeader.ChunkCount,
            fileHeader.StreamId,
            encodedSize,
            rawHashes);

        output.Position = 0;
        await output.WriteAsync(header.AsMemory(0, header.Length), token).ConfigureAwait(false);
        output.Position = output.Length;
    }

    private static async Task<bool> TryCopyStoredRawChunksAsWrappedLz4Async(FileStream input, Stream output, AscfFileHeader fileHeader, CancellationToken token)
    {
        var chunkHeader = new byte[AscfFileFormat.ChunkHeaderSize];
        byte[]? copyBuffer = null;
        var entries = new List<AscfChunkIndexEntry>(Math.Min(fileHeader.ChunkCount, 16));
        long rawSize = 0;
        long encodedOffset = AscfFileFormat.HeaderSize;
        try
        {
            for (var chunkIndex = 0; chunkIndex < fileHeader.ChunkCount; chunkIndex++)
            {
                await input.ReadExactlyAsync(chunkHeader.AsMemory(0, chunkHeader.Length), token).ConfigureAwait(false);
                var chunk = AscfChunkHeaderCodec.Read(chunkHeader, fileHeader, chunkIndex, rawSize);

                if (!chunk.StoresRaw)
                {
                    return false;
                }

                copyBuffer ??= ArrayPool<byte>.Shared.Rent((int)Math.Min(fileHeader.RawSize, fileHeader.RawChunkSize));
                await input.ReadExactlyAsync(copyBuffer.AsMemory(0, chunk.StoredLength), token).ConfigureAwait(false);
                ValidateStoredChecksumAndRawIfStoredRaw(chunk, copyBuffer.AsSpan(0, chunk.StoredLength));
                await output.WriteAsync(copyBuffer.AsMemory(0, chunk.StoredLength), token).ConfigureAwait(false);

                entries.Add(ToIndexEntry(chunk, encodedOffset));
                rawSize += chunk.RawLength;
                encodedOffset += AscfFileFormat.ChunkHeaderSize + chunk.StoredLength;
            }

            if (rawSize != fileHeader.RawSize)
            {
                throw new InvalidDataException(".ascf decoded raw size did not match the header.");
            }

            await ReadAndValidateIndexAsync(input, output: null, entries, rawSize, encodedOffset, transform: null, writeWirePayload: false, token: token)
                .ConfigureAwait(false);
            if (input.Position != input.Length)
            {
                throw new InvalidDataException(".ascf file contained trailing bytes.");
            }

            return true;
        }
        finally
        {
            if (copyBuffer is not null)
                ArrayPool<byte>.Shared.Return(copyBuffer);
        }
    }

    public static Task<DecodeResult> DecodeStreamToRawFileAsync(
        Stream encodedStream,
        string outputPath,
        CancellationToken token)
        => DecodeStreamToRawFileAsync(encodedStream, outputPath, transform: null, AscfReaderOptions.Default, token);

    public static Task<DecodeResult> DecodeStreamToRawFileAsync(
        Stream encodedStream,
        string outputPath,
        AscfBufferTransform? transform,
        CancellationToken token)
        => DecodeStreamToRawFileAsync(encodedStream, outputPath, transform, AscfReaderOptions.Default, token);

    public static Task<DecodeResult> DecodeStreamToRawFileAsync(
        Stream encodedStream,
        long encodedLength,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(encodedLength);
        var limitedStream = new LengthLimitedReadStream(encodedStream, encodedLength, leaveOpen: true);
        return DecodeLimitedStreamToRawFileAsync(limitedStream, outputPath, transform, options, token);
    }

    public static async Task<DecodeResult> DecodeStreamToRawFileAsync(
        Stream encodedStream,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
    {
        ValidateHashResultOptions(options);
        var result = await DecodeStreamToFileCoreAsync(
                encodedStream,
                outputPath,
                transform,
                options,
                computeHash: true,
                preferStoredResultHashes: false,
                token)
            .ConfigureAwait(false);
        return RequireHash(result);
    }

    /// <summary> decodes a stream and computes requested hashes only when they are not stored in the header </summary>
    public static Task<DecodeResult> DecodeStreamToRawFilePreferStoredHashesAsync(
        Stream encodedStream,
        long encodedLength,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(encodedLength);
        var limitedStream = new LengthLimitedReadStream(encodedStream, encodedLength, leaveOpen: true);
        return DecodeLimitedStreamToRawFilePreferStoredHashesAsync(limitedStream, outputPath, transform, options, token);
    }

    /// <summary> decodes a stream and computes requested hashes only when they are not stored in the header </summary>
    public static async Task<DecodeResult> DecodeStreamToRawFilePreferStoredHashesAsync(
        Stream encodedStream,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
    {
        ValidateHashResultOptions(options);
        var result = await DecodeStreamToFileCoreAsync(
                encodedStream,
                outputPath,
                transform,
                options,
                computeHash: true,
                preferStoredResultHashes: true,
                token)
            .ConfigureAwait(false);
        return RequireHash(result);
    }

    public static Task<DecodeResult> DecodeReadyStreamToRawFilePreferStoredHashesAsync(
        Stream encodedStream,
        long? encodedLength,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        IAscfStreamDecodeScheduler scheduler,
        CancellationToken token)
        => DecodeReadyStreamToRawFileCoreAsync(encodedStream, encodedLength, outputPath, transform, options,
            scheduler, preferStoredResultHashes: true, token);

    public static Task<DecodeResult> DecodeReadyStreamToRawFileAsync(
        Stream encodedStream,
        long? encodedLength,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        IAscfStreamDecodeScheduler scheduler,
        CancellationToken token)
        => DecodeReadyStreamToRawFileCoreAsync(encodedStream, encodedLength, outputPath, transform, options,
            scheduler, preferStoredResultHashes: false, token);

    public static Task<DecodeResult> DecodeReadyStreamToRawStreamAsync(
        Stream encodedStream,
        long? encodedLength,
        Stream output,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        IAscfStreamDecodeScheduler scheduler,
        CancellationToken token)
        => DecodeReadyStreamToRawStreamAsync(encodedStream, encodedLength, output, transform, options, scheduler, null, token);

    public static async Task<DecodeResult> DecodeReadyStreamToRawStreamAsync(
        Stream encodedStream,
        long? encodedLength,
        Stream output,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        IAscfStreamDecodeScheduler scheduler,
        AscfDecodedChunkConsumer? consumer,
        CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(encodedStream);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(scheduler);
        if (!output.CanWrite)
            throw new ArgumentException("Output stream must be writable.", nameof(output));
        ValidateHashResultOptions(options);
        using LengthLimitedReadStream? limitedStream = encodedLength is { } length
            ? new LengthLimitedReadStream(encodedStream, length, leaveOpen: true)
            : null;
        DecodeFileResult result = await DecodeStreamToStreamCoreAsync(limitedStream ?? encodedStream, output,
            transform, options, computeHash: true, token, scheduler: scheduler, encodedLength: encodedLength, consumer: consumer)
            .ConfigureAwait(false);
        return RequireHash(result);
    }

    public static async Task<long> DecodeReadyStreamToFileAsync(
        Stream encodedStream,
        long? encodedLength,
        string outputPath,
        AscfReaderOptions options,
        IAscfStreamDecodeScheduler scheduler,
        CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(scheduler);
        using LengthLimitedReadStream? limitedStream = encodedLength is { } length
            ? new LengthLimitedReadStream(encodedStream, length, leaveOpen: true)
            : null;
        DecodeFileResult result = await DecodeStreamToFileCoreAsync(limitedStream ?? encodedStream, outputPath, transform: null,
            options, computeHash: false, preferStoredResultHashes: false, token, scheduler, encodedLength)
            .ConfigureAwait(false);
        return result.RawSize;
    }

    public static async Task<long> DecodeReadyStreamAsync(
        Stream encodedStream,
        long? encodedLength,
        AscfReaderOptions options,
        IAscfStreamDecodeScheduler scheduler,
        AscfDecodedChunkConsumer consumer,
        CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(scheduler);
        ArgumentNullException.ThrowIfNull(consumer);
        using LengthLimitedReadStream? limitedStream = encodedLength is { } length
            ? new LengthLimitedReadStream(encodedStream, length, leaveOpen: true)
            : null;
        DecodeFileResult result = await DecodeStreamToStreamCoreAsync(limitedStream ?? encodedStream, null,
            null, options, computeHash: false, token, scheduler: scheduler, encodedLength: encodedLength,
            consumer: consumer).ConfigureAwait(false);
        return result.RawSize;
    }

    private static async Task<DecodeResult> DecodeReadyStreamToRawFileCoreAsync(
        Stream encodedStream,
        long? encodedLength,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        IAscfStreamDecodeScheduler scheduler,
        bool preferStoredResultHashes,
        CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(scheduler);
        ValidateHashResultOptions(options);
        using LengthLimitedReadStream? limitedStream = encodedLength is { } length
            ? new LengthLimitedReadStream(encodedStream, length, leaveOpen: true)
            : null;
        DecodeFileResult result = await DecodeStreamToFileCoreAsync(
            limitedStream ?? encodedStream, outputPath, transform, options,
            computeHash: true, preferStoredResultHashes, token, scheduler, encodedLength).ConfigureAwait(false);
        return RequireHash(result);
    }

    private static async Task<DecodeResult> DecodeLimitedStreamToRawFileAsync(
        LengthLimitedReadStream limitedStream,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
    {
        using (limitedStream)
        {
            return await DecodeStreamToRawFileAsync(limitedStream, outputPath, transform, options, token)
                .ConfigureAwait(false);
        }
    }

    private static async Task<DecodeResult> DecodeLimitedStreamToRawFilePreferStoredHashesAsync(
        LengthLimitedReadStream limitedStream,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
    {
        using (limitedStream)
        {
            return await DecodeStreamToRawFilePreferStoredHashesAsync(limitedStream, outputPath, transform, options, token)
                .ConfigureAwait(false);
        }
    }

    public static Task<long> DecodeStreamToFileAsync(
        Stream encodedStream,
        string outputPath,
        CancellationToken token)
        => DecodeStreamToFileAsync(encodedStream, outputPath, transform: null, AscfReaderOptions.Default, token);

    public static Task<long> DecodeStreamToFileAsync(
        Stream encodedStream,
        string outputPath,
        AscfBufferTransform? transform,
        CancellationToken token)
        => DecodeStreamToFileAsync(encodedStream, outputPath, transform, AscfReaderOptions.Default, token);

    public static async Task<long> DecodeStreamToFileAsync(
        Stream encodedStream,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
    {
        var result = await DecodeStreamToFileCoreAsync(
                encodedStream,
                outputPath,
                transform,
                options,
                computeHash: false,
                preferStoredResultHashes: false,
                token)
            .ConfigureAwait(false);
        return result.RawSize;
    }

    public static Task<long> DecodeStreamToStreamAsync(
        Stream encodedStream,
        Stream output,
        CancellationToken token)
        => DecodeStreamToStreamAsync(encodedStream, output, transform: null, AscfReaderOptions.Default, token);

    public static Task<long> DecodeStreamToStreamAsync(
        Stream encodedStream,
        Stream output,
        AscfBufferTransform? transform,
        CancellationToken token)
        => DecodeStreamToStreamAsync(encodedStream, output, transform, AscfReaderOptions.Default, token);

    public static async Task<long> DecodeStreamToStreamAsync(
        Stream encodedStream,
        Stream output,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(encodedStream);
        ArgumentNullException.ThrowIfNull(output);
        if (!output.CanWrite)
        {
            throw new ArgumentException("Output stream must be writable.", nameof(output));
        }

        var result = await DecodeStreamToStreamCoreAsync(encodedStream, output, transform, options, computeHash: false, token)
            .ConfigureAwait(false);
        return result.RawSize;
    }

    public static Task<StoredHashDecodeResult> DecodeStreamToFileWithStoredHashesAsync(
        Stream encodedStream,
        long encodedLength,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(encodedLength);
        var limitedStream = new LengthLimitedReadStream(encodedStream, encodedLength, leaveOpen: true);
        return DecodeLimitedStreamToFileWithStoredHashesAsync(limitedStream, outputPath, transform, options, token);
    }

    public static async Task<StoredHashDecodeResult> DecodeStreamToFileWithStoredHashesAsync(
        Stream encodedStream,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
    {
        var result = await DecodeStreamToFileCoreAsync(
                encodedStream,
                outputPath,
                transform,
                options,
                computeHash: false,
                preferStoredResultHashes: false,
                token)
            .ConfigureAwait(false);
        return new StoredHashDecodeResult(result.StoredHashes, result.RawSize);
    }

    private static async Task<StoredHashDecodeResult> DecodeLimitedStreamToFileWithStoredHashesAsync(
        LengthLimitedReadStream limitedStream,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token)
    {
        using (limitedStream)
        {
            return await DecodeStreamToFileWithStoredHashesAsync(limitedStream, outputPath, transform, options, token)
                .ConfigureAwait(false);
        }
    }

    private static async Task<DecodeFileResult> DecodeStreamToFileCoreAsync(
        Stream encodedStream,
        string outputPath,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        bool computeHash,
        bool preferStoredResultHashes,
        CancellationToken token,
        IAscfStreamDecodeScheduler? scheduler = null,
        long? encodedLength = null)
    {
        options.Validate();
        using var stagedFile = FileFormatPaths.CreateStagedFile(outputPath);
        DecodeFileResult result;
        var output = stagedFile.OpenSequentialWrite(options.BufferSize);
        await using (output.ConfigureAwait(false))
        {
            result = await DecodeStreamToStreamCoreAsync(encodedStream, output, transform, options,
                computeHash, token, preferStoredResultHashes, scheduler, encodedLength).ConfigureAwait(false);
        }
        stagedFile.Commit();
        return result;
    }

    private static async Task<DecodeFileResult> DecodeStreamToStreamCoreAsync(
        Stream encodedStream,
        Stream? output,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        bool computeHash,
        CancellationToken token,
        bool preferStoredResultHashes = false,
        IAscfStreamDecodeScheduler? scheduler = null,
        long? encodedLength = null,
        AscfDecodedChunkConsumer? consumer = null)
    {
        options.Validate();
        var header = new byte[AscfFileFormat.HeaderSize];
        var encodedStartPosition = encodedStream.CanSeek ? encodedStream.Position : 0;
        await ReadTransformedBytesAsync(encodedStream, header.AsMemory(0, header.Length), transform, token).ConfigureAwait(false);
        var fileHeader = ValidateHeader(
            header,
            options,
            encodedLength ?? (encodedStream.CanSeek ? encodedStream.Length - encodedStartPosition : null));

        var hashAlgorithms = computeHash
            ? GetHashAlgorithms(fileHeader, options, preferStoredResultHashes)
            : AscfRawHashAlgorithms.None;
        using var hasher = hashAlgorithms != AscfRawHashAlgorithms.None
            ? CreateRawHasher(hashAlgorithms, options)
            : null;

        var chunkHeader = new byte[AscfFileFormat.ChunkHeaderSize];
        var decoded = await DecodeChunksAsync(
                encodedStream,
                output,
                hasher,
                fileHeader,
                chunkHeader,
                transform,
                writeWirePayload: false,
                token: token,
                scheduler,
                encodedLength,
                consumer: consumer)
            .ConfigureAwait(false);
        await ReadStreamIndexAsync(encodedStream, decoded, transform, scheduler, encodedLength, token).ConfigureAwait(false);

        return hasher is null
            ? CreateHashlessDecodeResult(fileHeader, decoded.RawSize)
            : preferStoredResultHashes
                ? CreatePreferredHashDecodeResult(fileHeader, hasher, options, decoded.RawSize)
                : CreateHashedDecodeResult(fileHeader, FinalizeHashes(fileHeader, hasher), options, decoded.RawSize);
    }

    private static async Task<DecodedChunkResult> DecodeChunksAsync(
        Stream encodedStream,
        Stream? output,
        AscfRawContentHasher? hasher,
        AscfFileHeader fileHeader,
        byte[] chunkHeader,
        AscfBufferTransform? transform,
        bool writeWirePayload,
        CancellationToken token,
        IAscfStreamDecodeScheduler? scheduler = null,
        long? encodedLength = null,
        byte[]? decodedArray = null,
        AscfDecodedChunkConsumer? consumer = null)
    {
        if (scheduler is { AllowsChunkReadAhead: true } && output is not null && transform is null
            && !writeWirePayload && decodedArray is null && consumer is null
            && fileHeader.ChunkCount >= 4 && fileHeader.RawChunkSize <= AscfFileFormat.DefaultRawChunkBytes
            && _readAheadSlots.Wait(0))
        {
            try
            {
                return await DecodeReadyChunksWithReadAheadAsync(encodedStream, output, hasher, fileHeader, chunkHeader,
                    scheduler, encodedLength, token).ConfigureAwait(false);
            }
            finally
            {
                _readAheadSlots.Release();
            }
        }

        long rawSize = 0;
        long encodedOffset = AscfFileFormat.HeaderSize;
        var entries = new List<AscfChunkIndexEntry>(fileHeader.ChunkCount);
        byte[]? rentedRaw = null;
        var rawPool = ArrayPool<byte>.Shared;
        byte[]? rentedStored = null;
        try
        {
            for (var chunkIndex = 0; chunkIndex < fileHeader.ChunkCount; chunkIndex++)
            {
                if (scheduler is not null && rentedRaw is not null)
                    await WaitForInputAsync(checked(encodedOffset + AscfFileFormat.ChunkHeaderSize)).ConfigureAwait(false);
                await ReadTransformedBytesAsync(encodedStream, chunkHeader.AsMemory(0, chunkHeader.Length), transform, token).ConfigureAwait(false);
                var chunk = AscfChunkHeaderCodec.Read(chunkHeader, fileHeader, chunkIndex, rawSize);
                if (scheduler is not null && chunk.StoresRaw)
                    ReturnRaw();

                if (scheduler is not null)
                {
                    await WaitForInputAsync(checked(encodedOffset + AscfFileFormat.ChunkHeaderSize + chunk.StoredLength)).ConfigureAwait(false);
                }
                IAsyncDisposable? lease = scheduler is null ? null : await scheduler.AcquireAsync(token).ConfigureAwait(false);
                var storedPool = ArrayPool<byte>.Shared;
                byte[]? compressed = null;
                try
                {
                    if (scheduler is not null)
                        storedPool = scheduler.GetScratchPool(chunk.StoredLength);
                    compressed = chunk.StoresRaw && decodedArray is not null
                        ? []
                        : scheduler is null ? RentStored(chunk.StoredLength) : storedPool.Rent(chunk.StoredLength);
                    var raw = chunk.StoresRaw || decodedArray is not null ? [] : rentedRaw ?? RentRaw(chunk.RawLength);
                    Memory<byte>? destination = decodedArray?.AsMemory(checked((int)rawSize), chunk.RawLength);
                    ReadOnlyMemory<byte> decoded = await ReadAndWriteChunkAsync(encodedStream, output, hasher, chunk,
                        chunkHeader, compressed, raw, transform, writeWirePayload, token, destination).ConfigureAwait(false);
                    if (scheduler is not null && consumer is not null && !chunk.StoresRaw)
                    {
                        storedPool.Return(compressed);
                        compressed = null;
                    }
                    if (lease is not null)
                    {
                        await lease.DisposeAsync().ConfigureAwait(false);
                        lease = null;
                    }
                    if (consumer is not null)
                        await consumer(decoded, fileHeader.RawSize, token).ConfigureAwait(false);
                }
                finally
                {
                    try
                    {
                        if (lease is not null)
                            await lease.DisposeAsync().ConfigureAwait(false);
                    }
                    finally
                    {
                        if (scheduler is not null && consumer is null)
                            ReturnRaw();
                        if (scheduler is not null && compressed is { Length: > 0 })
                            storedPool.Return(compressed);
                    }
                }

                entries.Add(ToIndexEntry(chunk, encodedOffset));
                rawSize += chunk.RawLength;
                encodedOffset += AscfFileFormat.ChunkHeaderSize + chunk.StoredLength;
            }

            if (rawSize != fileHeader.RawSize)
            {
                throw new InvalidDataException(".ascf decoded raw size did not match the header.");
            }

            return new DecodedChunkResult(rawSize, encodedOffset, entries);
        }
        finally
        {
            ReturnRaw();
            if (rentedStored is not null)
                ArrayPool<byte>.Shared.Return(rentedStored);
        }

        byte[] RentStored(int length)
        {
            if (rentedStored is not null)
            {
                if (rentedStored.Length >= length)
                    return rentedStored;
                ArrayPool<byte>.Shared.Return(rentedStored);
                rentedStored = null;
            }

            return rentedStored = ArrayPool<byte>.Shared.Rent(length);
        }

        async ValueTask WaitForInputAsync(long requiredLength)
        {
            var available = WaitForDecodeBytesAsync(scheduler!, requiredLength, encodedLength, token);
            if (!available.IsCompletedSuccessfully)
                ReturnRaw();
            await available.ConfigureAwait(false);
        }

        byte[] RentRaw(int length)
        {
            rawPool = scheduler?.GetScratchPool(length) ?? ArrayPool<byte>.Shared;
            return rentedRaw = rawPool.Rent(length);
        }

        void ReturnRaw()
        {
            if (rentedRaw is null)
                return;
            rawPool.Return(rentedRaw);
            rentedRaw = null;
        }
    }

    private static async Task ReadStreamIndexAsync(Stream input, DecodedChunkResult decoded,
        AscfBufferTransform? transform, IAscfStreamDecodeScheduler? scheduler, long? encodedLength, CancellationToken token)
    {
        if (scheduler is not null)
        {
            await WaitForDecodeBytesAsync(scheduler,
                checked(decoded.EncodedOffset + (long)decoded.Entries.Count * AscfFileFormat.IndexEntrySize + AscfFileFormat.IndexFooterSize),
                encodedLength, token).ConfigureAwait(false);
        }
        IAsyncDisposable? lease = scheduler is null ? null : await scheduler.AcquireAsync(token).ConfigureAwait(false);
        try
        {
            await ReadAndValidateIndexAsync(input, output: null, decoded.Entries, decoded.RawSize,
                decoded.EncodedOffset, transform, writeWirePayload: false, token).ConfigureAwait(false);
        }
        finally
        {
            if (lease is not null)
                await lease.DisposeAsync().ConfigureAwait(false);
        }
        if (await HasTrailingByteAsync(input, transform, token).ConfigureAwait(false))
            throw new InvalidDataException(".ascf stream contained trailing bytes.");
    }

    private static ValueTask WaitForDecodeBytesAsync(
        IAscfStreamDecodeScheduler scheduler, long requiredLength, long? encodedLength, CancellationToken token)
    {
        if (encodedLength is { } length && requiredLength > length)
            throw new EndOfStreamException(".ascf chunk or index exceeded its encoded payload length.");
        return scheduler.WaitForBytesAsync(requiredLength, token);
    }

    private static async Task<ReadOnlyMemory<byte>> ReadAndWriteChunkAsync(
        Stream encodedStream, Stream? output, AscfRawContentHasher? hasher, AscfChunkHeader chunk,
        byte[] chunkHeader, byte[] compressedBuffer, byte[] rawBuffer,
        AscfBufferTransform? transform, bool writeWirePayload, CancellationToken token,
        Memory<byte>? destination = null)
    {
        Memory<byte> stored = chunk.StoresRaw && destination.HasValue
            ? destination.Value
            : compressedBuffer.AsMemory(0, chunk.StoredLength);
        await ReadTransformedBytesAsync(encodedStream, stored, transform, token).ConfigureAwait(false);
        ValidateStoredChecksumAndRawIfStoredRaw(chunk, stored.Span);
        if (writeWirePayload)
        {
            await output!.WriteAsync(chunkHeader.AsMemory(0, chunkHeader.Length), token).ConfigureAwait(false);
            await output.WriteAsync(stored, token).ConfigureAwait(false);
        }

        if (chunk.StoresRaw)
        {
            hasher?.AppendData(stored.Span);
            if (!writeWirePayload && !destination.HasValue && output is not null)
            {
                await output!.WriteAsync(stored, token).ConfigureAwait(false);
            }
            return stored;
        }
        else
        {
            Memory<byte> raw = destination ?? rawBuffer.AsMemory(0, chunk.RawLength);
            Lz4BlockCodec.Decode(stored.Span, raw.Span, chunk.RawLength);
            ValidateRawChecksum(chunk, raw.Span);
            hasher?.AppendData(raw.Span);
            if (!writeWirePayload && !destination.HasValue && output is not null)
            {
                await output!.WriteAsync(raw, token).ConfigureAwait(false);
            }
            return raw;
        }
    }

    private static async Task<byte[]> DecodeStreamToArrayCoreAsync(
        Stream encodedStream,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token,
        long? encodedLength = null)
    {
        options.Validate();

        var header = new byte[AscfFileFormat.HeaderSize];
        var encodedStartPosition = encodedStream.CanSeek ? encodedStream.Position : 0;
        await ReadTransformedBytesAsync(encodedStream, header.AsMemory(0, header.Length), transform, token).ConfigureAwait(false);
        var fileHeader = ValidateHeader(
            header,
            options,
            encodedLength ?? (encodedStream.CanSeek ? encodedStream.Length - encodedStartPosition : null));
        var raw = AllocateInMemoryDecodeBuffer(fileHeader, options);

        var chunkHeader = new byte[AscfFileFormat.ChunkHeaderSize];
        var decoded = await DecodeChunksAsync(
                encodedStream,
                output: null,
                hasher: null,
                fileHeader,
                chunkHeader,
                transform,
                writeWirePayload: false,
                token,
                decodedArray: raw)
            .ConfigureAwait(false);
        await ReadStreamIndexAsync(encodedStream, decoded, transform, null, encodedLength, token).ConfigureAwait(false);

        return raw;
    }

    private static async Task DecodeIndexedChunksInOrderAsync(
        FileStream input,
        Stream output,
        AscfRawContentHasher? hasher,
        AscfFileHeader fileHeader,
        AscfChunkIndex chunkIndex,
        CancellationToken token)
    {
        var entries = chunkIndex.Entries;
        input.Position = AscfFileFormat.HeaderSize;
        if (entries.Count == 0)
            return;

        var chunkLength = (int)Math.Min(fileHeader.RawSize, fileHeader.RawChunkSize);
        var recordBuffer = ArrayPool<byte>.Shared.Rent(checked(AscfFileFormat.ChunkHeaderSize + chunkLength));
        byte[]? rawBuffer = null;
        try
        {
            for (var i = 0; i < entries.Count; i++)
            {
                var entry = entries[i];
                if (input.Position != entry.ChunkOffset)
                {
                    throw new InvalidDataException(".ascf index entries do not match the file layout.");
                }

                var recordLength = checked(AscfFileFormat.ChunkHeaderSize + entry.StoredLength);
                await input.ReadExactlyAsync(recordBuffer.AsMemory(0, recordLength), token).ConfigureAwait(false);
                var raw = DecodeIndexedChunkRecord(fileHeader, entry, recordBuffer,
                    entry.Method == AscfFileFormat.MethodRaw ? [] : rawBuffer ??= ArrayPool<byte>.Shared.Rent(chunkLength));
                hasher?.AppendData(raw.Span);
                await output.WriteAsync(raw, token).ConfigureAwait(false);
            }

            var indexOffset = entries.Count == 0
                ? AscfFileFormat.HeaderSize
                : entries[entries.Count - 1].NextEncodedOffset;
            if (input.Position != indexOffset)
            {
                throw new InvalidDataException(".ascf index entries do not match the file layout.");
            }
        }
        finally
        {
            if (rawBuffer is not null)
                ArrayPool<byte>.Shared.Return(rawBuffer);
            ArrayPool<byte>.Shared.Return(recordBuffer);
        }
    }

    private static byte[] AllocateInMemoryDecodeBuffer(AscfFileHeader fileHeader, AscfReaderOptions options)
    {
        if (fileHeader.RawSize > options.MaxInMemoryDecodeBytes || fileHeader.RawSize > int.MaxValue)
        {
            throw new InvalidDataException($".ascf raw size is too large for an in-memory decode ({fileHeader.RawSize} bytes).");
        }

        return fileHeader.RawSize == 0
            ? []
            : GC.AllocateUninitializedArray<byte>(checked((int)fileHeader.RawSize));
    }

    private static AscfRawHashBytes DecodeToArray(
        ReadOnlySpan<byte> encoded,
        byte[] raw,
        AscfFileHeader fileHeader,
        AscfRawContentHasher? hasher)
    {
        var entries = new List<AscfChunkIndexEntry>(fileHeader.ChunkCount);
        long rawSize = 0;
        long encodedOffset = AscfFileFormat.HeaderSize;
        var position = AscfFileFormat.HeaderSize;
        for (var chunkIndex = 0; chunkIndex < fileHeader.ChunkCount; chunkIndex++)
        {
            var chunkHeader = ReadSlice(encoded, ref position, AscfFileFormat.ChunkHeaderSize);
            var chunk = AscfChunkHeaderCodec.Read(chunkHeader, fileHeader, chunkIndex, rawSize);
            var stored = ReadSlice(encoded, ref position, chunk.StoredLength);

            ValidateStoredChecksumAndRawIfStoredRaw(chunk, stored);
            var destination = raw.AsSpan(checked((int)rawSize), chunk.RawLength);
            if (chunk.StoresRaw)
            {
                stored.CopyTo(destination);
            }
            else
            {
                Lz4BlockCodec.Decode(stored, destination, chunk.RawLength);
                ValidateRawChecksum(chunk, destination);
            }

            hasher?.AppendData(destination);
            entries.Add(ToIndexEntry(chunk, encodedOffset));
            rawSize += chunk.RawLength;
            encodedOffset += AscfFileFormat.ChunkHeaderSize + chunk.StoredLength;
        }

        if (rawSize != fileHeader.RawSize)
        {
            throw new InvalidDataException(".ascf decoded raw size did not match the header.");
        }

        ReadAndValidateIndex(encoded, ref position, entries, rawSize, encodedOffset);
        if (position != encoded.Length)
        {
            throw new InvalidDataException(".ascf stream contained trailing bytes.");
        }

        return hasher is null ? default : FinalizeHashes(fileHeader, hasher);
    }

    private static AscfFileHeader ValidateHeader(ReadOnlySpan<byte> header, AscfReaderOptions options, long? encodedLength)
    {
        var fileHeader = AscfFileHeaderCodec.Read(header, options.MaxRawFileBytes);
        ValidateRequiredStoredHashes(fileHeader, options);
        if (encodedLength.HasValue)
        {
            ValidateEncodedSize(fileHeader, encodedLength.Value);
        }

        return fileHeader;
    }

    private static void ValidateRequiredStoredHashes(AscfFileHeader header, AscfReaderOptions options)
    {
        ValidateRequiredStoredHash(header, options, AscfRawHashAlgorithms.Sha1);
        ValidateRequiredStoredHash(header, options, AscfRawHashAlgorithms.Blake3);
    }

    private static void ValidateRequiredStoredHash(AscfFileHeader header, AscfReaderOptions options, AscfRawHashAlgorithms algorithm)
    {
        if (!AscfRawHashAlgorithmFlags.Has(options.RequiredStoredHashAlgorithms, algorithm)
            || header.RawHashes.HasHash(algorithm))
        {
            return;
        }

        throw new InvalidDataException($".ascf raw {AscfRawHashAlgorithmFlags.GetDisplayName(algorithm)} hash is missing.");
    }

    private static void ValidateEncodedSize(AscfFileHeader header, long actualLength)
    {
        if (header.EncodedSize != 0 && header.EncodedSize != actualLength)
        {
            throw new InvalidDataException(".ascf encoded size does not match file length.");
        }
    }

    private static AscfFileMetadata ToMetadata(AscfFileHeader header, long fileLength)
        => new(
            header.RawSize,
            header.EncodedSize > 0 ? header.EncodedSize : fileLength,
            header.RawChunkSize,
            header.ChunkCount,
            header.StreamId,
            header.RawHashes.ToPublic());

    private static bool PartialEncodedSizeExceeded(AscfFileHeader header, long partialLength)
        => header.EncodedSize != 0 && partialLength > header.EncodedSize;

    private static DecodeResult RequireHash(DecodeFileResult result)
        => result.HasHashes
            ? new DecodeResult(result.Hashes, result.RawSize)
            : throw new InvalidOperationException(".ascf decode did not produce a hash.");

    private static DecodeFileResult CreateHashlessDecodeResult(AscfFileHeader fileHeader, long rawSize)
        => new(default, fileHeader.RawHashes.ToPublic(), rawSize, HasHashes: false);

    private static DecodeFileResult CreatePreferredHashDecodeResult(
        AscfFileHeader fileHeader,
        AscfRawContentHasher hasher,
        AscfReaderOptions options,
        long rawSize)
    {
        var computed = hasher.FinalizeHashes();
        ValidateComputedStoredHashes(fileHeader, computed);
        return new DecodeFileResult(
            GetResultHashes(computed.Merge(fileHeader.RawHashes), options),
            fileHeader.RawHashes.ToPublic(),
            rawSize,
            HasHashes: true);
    }

    private static DecodeFileResult CreateHashedDecodeResult(
        AscfFileHeader fileHeader,
        AscfRawHashBytes hashes,
        AscfReaderOptions options,
        long rawSize)
        => new(GetResultHashes(hashes, options), fileHeader.RawHashes.ToPublic(), rawSize, HasHashes: true);

    private static void ValidateHashResultOptions(AscfReaderOptions options)
    {
        options.Validate();
        if (options.GetResultHashAlgorithms() == AscfRawHashAlgorithms.None)
        {
            throw new ArgumentException("At least one result hash algorithm must be selected.", nameof(options));
        }
    }

    private static AscfRawContentHasher CreateRawHasher(AscfRawHashAlgorithms algorithms, AscfReaderOptions options)
    {
        AscfRawHashAlgorithmFlags.ValidateSupported(algorithms, nameof(algorithms));
        return AscfRawContentHasher.Create(algorithms, options.PreferNativeBlake3)
            ?? throw new InvalidOperationException(".ascf hash algorithm is invalid.");
    }

    private static AscfRawHashAlgorithms GetHashAlgorithms(
        AscfFileHeader fileHeader,
        AscfReaderOptions options,
        bool preferStoredResultHashes = false)
    {
        var resultAlgorithms = options.GetResultHashAlgorithms();
        if (!options.VerifyAdditionalStoredHashes)
            return resultAlgorithms;

        if (!preferStoredResultHashes)
        {
            return resultAlgorithms | fileHeader.RawHashes.Algorithms;
        }

        var verificationAlgorithm = fileHeader.RawHashes.HasBlake3
            ? AscfRawHashAlgorithms.Blake3
            : fileHeader.RawHashes.HasSha1
                ? AscfRawHashAlgorithms.Sha1
                : AscfRawHashAlgorithms.None;
        return (resultAlgorithms & ~fileHeader.RawHashes.Algorithms) | verificationAlgorithm;
    }

    private static AscfRawHashes GetResultHashes(AscfRawHashBytes hashes, AscfReaderOptions options)
        => hashes.Filter(options.GetResultHashAlgorithms()).ToPublic();

    private static AscfRawHashBytes FinalizeHashes(AscfFileHeader fileHeader, AscfRawContentHasher hasher)
    {
        var rawHashes = hasher.FinalizeHashes();
        ValidateComputedStoredHashes(fileHeader, rawHashes);
        return rawHashes;
    }

    private static void ValidateComputedStoredHashes(AscfFileHeader fileHeader, AscfRawHashBytes computed)
    {
        ValidateComputedStoredHash(fileHeader.RawHashes, computed, AscfRawHashAlgorithms.Sha1);
        ValidateComputedStoredHash(fileHeader.RawHashes, computed, AscfRawHashAlgorithms.Blake3);
    }

    private static void ValidateComputedStoredHash(
        AscfRawHashBytes stored,
        AscfRawHashBytes computed,
        AscfRawHashAlgorithms algorithm)
    {
        if (computed.HasHash(algorithm))
        {
            ValidateStoredHash(stored, computed, algorithm);
        }
    }

    private static void ValidateStoredHash(AscfRawHashBytes stored, AscfRawHashBytes computed, AscfRawHashAlgorithms algorithm)
    {
        if (!stored.HasHash(algorithm))
        {
            return;
        }

        if (!computed.HashEquals(algorithm, stored))
        {
            throw new InvalidDataException($".ascf raw {AscfRawHashAlgorithmFlags.GetDisplayName(algorithm)} hash does not match decoded content.");
        }
    }

    private static AscfChunkIndexEntry ToIndexEntry(AscfChunkHeader chunk, long chunkOffset)
        => new(
            chunk.ChunkIndex,
            chunk.Method,
            chunk.RawOffset,
            chunkOffset,
            chunk.RawLength,
            chunk.StoredLength,
            chunk.RawChecksum,
            chunk.StoredChecksum);

    private static void ReadAndValidateIndex(
        Stream input,
        List<AscfChunkIndexEntry> entries,
        long rawSize,
        long indexOffset)
    {
        var indexLength = checked((long)entries.Count * AscfFileFormat.IndexEntrySize);
        var indexChecksum = AscfChecksum.CreateIncrementalXxHash3();
        if (entries.Count <= FileFormatBuffers.IndexDirectReadThreshold)
        {
            Span<byte> entryBytes = stackalloc byte[AscfFileFormat.IndexEntrySize];
            for (var i = 0; i < entries.Count; i++)
            {
                input.ReadExactly(entryBytes);
                indexChecksum.Append(entryBytes);
                ValidateIndexEntry(AscfChunkIndexCodec.ReadEntry(entryBytes), entries[i]);
            }
        }
        else
        {
            var pageSize = FileFormatBuffers.GetIndexPageByteCount(entries.Count);
            var page = ArrayPool<byte>.Shared.Rent(pageSize);
            try
            {
                var entryIndex = 0;
                while (entryIndex < entries.Count)
                {
                    var entriesThisPage = Math.Min(FileFormatBuffers.IndexEntriesPerPage, entries.Count - entryIndex);
                    var bytesThisPage = FileFormatBuffers.GetIndexPageByteCount(entriesThisPage);
                    input.ReadExactly(page.AsSpan(0, bytesThisPage));
                    var indexPage = page.AsSpan(0, bytesThisPage);
                    ValidateIndexEntriesPage(indexPage, entriesThisPage, entries, entryIndex);
                    indexChecksum.Append(indexPage);

                    entryIndex += entriesThisPage;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(page);
            }
        }

        var footerBytes = new byte[AscfFileFormat.IndexFooterSize];
        input.ReadExactly(footerBytes);
        var footer = AscfChunkIndexCodec.ReadFooter(footerBytes, indexOffset + indexLength + AscfFileFormat.IndexFooterSize);
        ValidateIndexFooter(footer, entries, rawSize, indexOffset);
        ValidateIndexChecksum(footer, indexChecksum.GetCurrentHashAsUInt64());
    }

    private static void ReadAndValidateIndex(
        ReadOnlySpan<byte> encoded,
        ref int position,
        List<AscfChunkIndexEntry> entries,
        long rawSize,
        long indexOffset)
    {
        var indexLength = checked(entries.Count * AscfFileFormat.IndexEntrySize);
        var index = ReadSlice(encoded, ref position, indexLength);
        ValidateIndexEntriesPage(index, entries.Count, entries, 0);
        var footerBytes = ReadSlice(encoded, ref position, AscfFileFormat.IndexFooterSize);
        var footer = AscfChunkIndexCodec.ReadFooter(footerBytes, indexOffset + indexLength + AscfFileFormat.IndexFooterSize);
        ValidateIndexFooter(footer, entries, rawSize, indexOffset);
        ValidateIndexChecksum(footer, AscfChecksum.ComputeXxHash3(index));
    }

    private static async Task ReadAndValidateIndexAsync(
        Stream input,
        Stream? output,
        List<AscfChunkIndexEntry> entries,
        long rawSize,
        long indexOffset,
        AscfBufferTransform? transform,
        bool writeWirePayload,
        CancellationToken token)
    {
        if (writeWirePayload)
        {
            ArgumentNullException.ThrowIfNull(output);
        }

        var indexLength = checked((long)entries.Count * AscfFileFormat.IndexEntrySize);
        if (transform is null && !writeWirePayload && entries.Count < FileFormatBuffers.IndexEntriesPerPage)
        {
            var length = (int)indexLength + AscfFileFormat.IndexFooterSize;
            var trailer = ArrayPool<byte>.Shared.Rent(length);
            try
            {
                await input.ReadExactlyAsync(trailer.AsMemory(0, length), token).ConfigureAwait(false);
                var index = trailer.AsSpan(0, (int)indexLength);
                ValidateIndexEntriesPage(index, entries.Count, entries, 0);
                var trailerFooter = AscfChunkIndexCodec.ReadFooter(trailer.AsSpan((int)indexLength, AscfFileFormat.IndexFooterSize),
                    indexOffset + length);
                ValidateIndexFooter(trailerFooter, entries, rawSize, indexOffset);
                ValidateIndexChecksum(trailerFooter, AscfChecksum.ComputeXxHash3(index));
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(trailer);
            }
            return;
        }

        var pageSize = FileFormatBuffers.GetIndexPageByteCount(entries.Count);
        var page = ArrayPool<byte>.Shared.Rent(pageSize);
        var indexChecksum = AscfChecksum.CreateIncrementalXxHash3();
        try
        {
            var entryIndex = 0;
            while (entryIndex < entries.Count)
            {
                var entriesThisPage = Math.Min(FileFormatBuffers.IndexEntriesPerPage, entries.Count - entryIndex);
                var bytesThisPage = FileFormatBuffers.GetIndexPageByteCount(entriesThisPage);
                await input.ReadExactlyAsync(page.AsMemory(0, bytesThisPage), token).ConfigureAwait(false);

                TransformIndexEntriesPage(page.AsSpan(0, bytesThisPage), entriesThisPage, transform);
                var indexPage = page.AsSpan(0, bytesThisPage);
                ValidateIndexEntriesPage(indexPage, entriesThisPage, entries, entryIndex);
                indexChecksum.Append(indexPage);

                if (writeWirePayload)
                {
                    await output!.WriteAsync(page.AsMemory(0, bytesThisPage), token).ConfigureAwait(false);
                }

                entryIndex += entriesThisPage;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(page);
        }

        var footerBytes = new byte[AscfFileFormat.IndexFooterSize];
        await ReadTransformedBytesAsync(input, footerBytes.AsMemory(0, footerBytes.Length), transform, token).ConfigureAwait(false);

        var footer = AscfChunkIndexCodec.ReadFooter(footerBytes, indexOffset + indexLength + AscfFileFormat.IndexFooterSize);
        ValidateIndexFooter(footer, entries, rawSize, indexOffset);
        ValidateIndexChecksum(footer, indexChecksum.GetCurrentHashAsUInt64());

        if (writeWirePayload)
        {
            await output!.WriteAsync(footerBytes.AsMemory(0, footerBytes.Length), token).ConfigureAwait(false);
        }
    }

    private static AscfChunkIndex ReadChunkIndexFromEnd(FileStream input, AscfFileHeader fileHeader)
    {
        if (input.Length < AscfFileFormat.HeaderSize + AscfFileFormat.IndexFooterSize)
        {
            throw new InvalidDataException(".ascf file is too short to contain an index footer.");
        }

        input.Position = input.Length - AscfFileFormat.IndexFooterSize;
        var footerBytes = new byte[AscfFileFormat.IndexFooterSize];
        input.ReadExactly(footerBytes);
        var footer = AscfChunkIndexCodec.ReadFooter(footerBytes, input.Length);
        ValidateFooterAgainstHeader(footer, fileHeader);

        input.Position = footer.IndexOffset;
        var chunkIndex = ReadChunkIndexEntries(input, footer);
        chunkIndex.ValidateForRandomAccess(fileHeader, footer.IndexOffset);
        return chunkIndex;
    }

    private static async Task<AscfChunkIndex> ReadChunkIndexFromEndAsync(FileStream input, AscfFileHeader fileHeader, CancellationToken token)
    {
        var footer = await ReadIndexFooterFromEndAsync(input, fileHeader, token).ConfigureAwait(false);
        input.Position = footer.IndexOffset;
        var chunkIndex = await ReadChunkIndexEntriesAsync(input, footer, token).ConfigureAwait(false);
        chunkIndex.ValidateForRandomAccess(fileHeader, footer.IndexOffset);
        return chunkIndex;
    }

    private static async Task<AscfResumePosition> ReadResumePositionFromEndAsync(
        FileStream input,
        AscfFileHeader fileHeader,
        AscfFileMetadata metadata,
        long encodedBytes,
        CancellationToken token)
    {
        if (encodedBytes < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(encodedBytes), encodedBytes, "Encoded byte count must be non-negative.");
        }

        var footer = await ReadIndexFooterFromEndAsync(input, fileHeader, token).ConfigureAwait(false);
        if (encodedBytes >= metadata.EncodedSize)
        {
            return new AscfResumePosition(metadata.ChunkCount, metadata.EncodedSize, metadata.RawSize, IsComplete: true);
        }

        if (encodedBytes < AscfFileFormat.HeaderSize)
        {
            return new AscfResumePosition(0, 0, 0, IsComplete: false);
        }

        if (footer.ChunkCount == 0)
        {
            return new AscfResumePosition(0, AscfFileFormat.HeaderSize, 0, IsComplete: false);
        }

        if (footer.ChunkCount <= FileFormatBuffers.IndexDirectReadThreshold)
        {
            return await ReadResumePositionFromBufferedIndexAsync(input, fileHeader, metadata, footer, encodedBytes, token)
                .ConfigureAwait(false);
        }

        var entryBytes = new byte[AscfFileFormat.IndexEntrySize];
        if (encodedBytes >= footer.IndexOffset)
        {
            await ValidateFinalIndexEntryAsync(input, fileHeader, footer, entryBytes, token).ConfigureAwait(false);
            return new AscfResumePosition(footer.ChunkCount, footer.IndexOffset, fileHeader.RawSize, IsComplete: false);
        }

        var left = 0;
        var right = footer.ChunkCount - 1;
        AscfChunkIndexEntry? candidate = null;
        while (left <= right)
        {
            var entryIndex = left + ((right - left) / 2);
            var entry = await ReadIndexEntryAtAsync(input, footer, entryIndex, entryBytes, token).ConfigureAwait(false);
            AscfChunkIndexValidation.ValidateEntryAgainstHeader(entry, fileHeader, footer.IndexOffset, entryIndex);

            if (encodedBytes < entry.NextEncodedOffset)
            {
                candidate = entry;
                right = entryIndex - 1;
            }
            else
            {
                left = entryIndex + 1;
            }
        }

        if (!candidate.HasValue)
        {
            await ValidateFinalIndexEntryAsync(input, fileHeader, footer, entryBytes, token).ConfigureAwait(false);
            return new AscfResumePosition(footer.ChunkCount, footer.IndexOffset, fileHeader.RawSize, IsComplete: false);
        }

        var resumeEntry = candidate.Value;
        if (resumeEntry.ChunkIndex > 0)
        {
            var previousEntryIndex = resumeEntry.ChunkIndex - 1;
            var previousEntry = await ReadIndexEntryAtAsync(input, footer, previousEntryIndex, entryBytes, token)
                .ConfigureAwait(false);
            AscfChunkIndexValidation.ValidateEntryAgainstHeader(previousEntry, fileHeader, footer.IndexOffset, previousEntryIndex);
            AscfChunkIndexValidation.ValidateChunkOffset(resumeEntry, previousEntry.NextEncodedOffset);
            if (previousEntry.NextEncodedOffset > encodedBytes)
            {
                throw new InvalidDataException(".ascf index entries are invalid.");
            }
        }
        else
        {
            AscfChunkIndexValidation.ValidateChunkOffset(resumeEntry, AscfFileFormat.HeaderSize);
        }

        return new AscfResumePosition(
            resumeEntry.ChunkIndex,
            resumeEntry.ChunkOffset,
            resumeEntry.RawOffset,
            IsComplete: false);
    }

    private static async Task<AscfIndexFooter> ReadIndexFooterFromEndAsync(
        FileStream input,
        AscfFileHeader fileHeader,
        CancellationToken token)
    {
        if (input.Length < AscfFileFormat.HeaderSize + AscfFileFormat.IndexFooterSize)
        {
            throw new InvalidDataException(".ascf file is too short to contain an index footer.");
        }

        var footerBytes = new byte[AscfFileFormat.IndexFooterSize];
        await ReadExactlyAtAsync(
                input.SafeFileHandle,
                footerBytes.AsMemory(0, footerBytes.Length),
                input.Length - AscfFileFormat.IndexFooterSize,
                token)
            .ConfigureAwait(false);
        var footer = AscfChunkIndexCodec.ReadFooter(footerBytes, input.Length);
        ValidateFooterAgainstHeader(footer, fileHeader);
        return footer;
    }

    private static async Task<AscfResumePosition> ReadResumePositionFromBufferedIndexAsync(
        FileStream input,
        AscfFileHeader fileHeader,
        AscfFileMetadata metadata,
        AscfIndexFooter footer,
        long encodedBytes,
        CancellationToken token)
    {
        var indexLength = checked((int)footer.IndexLength);
        var indexBytes = ArrayPool<byte>.Shared.Rent(indexLength);
        try
        {
            var indexMemory = indexBytes.AsMemory(0, indexLength);
            await ReadExactlyAtAsync(input.SafeFileHandle, indexMemory, footer.IndexOffset, token)
                .ConfigureAwait(false);

            ValidateIndexChecksum(footer, AscfChecksum.ComputeXxHash3(indexBytes.AsSpan(0, indexLength)));
            AscfChunkIndexEntry? lastEntry = null;
            long expectedChunkOffset = AscfFileFormat.HeaderSize;
            AscfResumePosition? resumePosition = null;
            for (var i = 0; i < footer.ChunkCount; i++)
            {
                var entryBytes = indexBytes.AsSpan(
                    i * AscfFileFormat.IndexEntrySize,
                    AscfFileFormat.IndexEntrySize);
                var entry = AscfChunkIndexCodec.ReadEntry(entryBytes);
                AscfChunkIndexValidation.ValidateEntryAgainstHeader(entry, fileHeader, footer.IndexOffset, i);
                AscfChunkIndexValidation.ValidateChunkOffset(entry, expectedChunkOffset);
                lastEntry = entry;
                expectedChunkOffset = entry.NextEncodedOffset;

                if (!resumePosition.HasValue && encodedBytes < entry.NextEncodedOffset)
                {
                    resumePosition = new AscfResumePosition(entry.ChunkIndex, entry.ChunkOffset, entry.RawOffset, IsComplete: false);
                }
            }

            if (!lastEntry.HasValue || lastEntry.Value.NextEncodedOffset != footer.IndexOffset)
            {
                throw new InvalidDataException(".ascf index entries do not match the file layout.");
            }

            return resumePosition
                ?? new AscfResumePosition(metadata.ChunkCount, footer.IndexOffset, metadata.RawSize, IsComplete: false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(indexBytes);
        }
    }

    private static async ValueTask<AscfChunkIndexEntry> ReadIndexEntryAtAsync(
        FileStream input,
        AscfIndexFooter footer,
        int entryIndex,
        byte[] entryBytes,
        CancellationToken token)
    {
        if ((uint)entryIndex >= (uint)footer.ChunkCount)
        {
            throw new ArgumentOutOfRangeException(nameof(entryIndex), entryIndex, "Index entry is outside the chunk index.");
        }

        var entryOffset = checked(footer.IndexOffset + ((long)entryIndex * AscfFileFormat.IndexEntrySize));
        await ReadExactlyAtAsync(
                input.SafeFileHandle,
                entryBytes.AsMemory(0, AscfFileFormat.IndexEntrySize),
                entryOffset,
                token)
            .ConfigureAwait(false);
        return AscfChunkIndexCodec.ReadEntry(entryBytes);
    }

    private static async ValueTask ValidateFinalIndexEntryAsync(
        FileStream input,
        AscfFileHeader fileHeader,
        AscfIndexFooter footer,
        byte[] entryBytes,
        CancellationToken token)
    {
        var lastEntry = await ReadIndexEntryAtAsync(input, footer, footer.ChunkCount - 1, entryBytes, token)
            .ConfigureAwait(false);
        AscfChunkIndexValidation.ValidateEntryAgainstHeader(lastEntry, fileHeader, footer.IndexOffset, footer.ChunkCount - 1);
        if (lastEntry.NextEncodedOffset != footer.IndexOffset)
        {
            throw new InvalidDataException(".ascf index entries do not match the file layout.");
        }

        if (footer.ChunkCount == 1)
        {
            AscfChunkIndexValidation.ValidateChunkOffset(lastEntry, AscfFileFormat.HeaderSize);
            return;
        }

        var previousEntryIndex = footer.ChunkCount - 2;
        var previousEntry = await ReadIndexEntryAtAsync(input, footer, previousEntryIndex, entryBytes, token)
            .ConfigureAwait(false);
        AscfChunkIndexValidation.ValidateEntryAgainstHeader(previousEntry, fileHeader, footer.IndexOffset, previousEntryIndex);
        AscfChunkIndexValidation.ValidateChunkOffset(lastEntry, previousEntry.NextEncodedOffset);
    }

    private static AscfChunkIndex ReadChunkIndexEntries(Stream input, AscfIndexFooter footer)
    {
        var entries = new AscfChunkIndexEntry[footer.ChunkCount];
        var indexChecksum = AscfChecksum.CreateIncrementalXxHash3();
        if (entries.Length <= FileFormatBuffers.IndexDirectReadThreshold)
        {
            Span<byte> entryBytes = stackalloc byte[AscfFileFormat.IndexEntrySize];
            for (var i = 0; i < entries.Length; i++)
            {
                input.ReadExactly(entryBytes);
                indexChecksum.Append(entryBytes);
                entries[i] = AscfChunkIndexCodec.ReadEntry(entryBytes);
            }
        }
        else
        {
            var pageSize = FileFormatBuffers.GetIndexPageByteCount(entries.Length);
            var page = ArrayPool<byte>.Shared.Rent(pageSize);
            try
            {
                var entryIndex = 0;
                while (entryIndex < entries.Length)
                {
                    var entriesThisPage = Math.Min(FileFormatBuffers.IndexEntriesPerPage, entries.Length - entryIndex);
                    var bytesThisPage = FileFormatBuffers.GetIndexPageByteCount(entriesThisPage);
                    input.ReadExactly(page.AsSpan(0, bytesThisPage));
                    ReadIndexEntriesPage(page.AsSpan(0, bytesThisPage), entriesThisPage, entries, entryIndex, indexChecksum);

                    entryIndex += entriesThisPage;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(page);
            }
        }

        ValidateIndexChecksum(footer, indexChecksum.GetCurrentHashAsUInt64());
        return new AscfChunkIndex(entries);
    }

    private static async Task<AscfChunkIndex> ReadChunkIndexEntriesAsync(FileStream input, AscfIndexFooter footer, CancellationToken token)
    {
        var entries = new AscfChunkIndexEntry[footer.ChunkCount];
        var pageSize = FileFormatBuffers.GetIndexPageByteCount(entries.Length);
        var page = ArrayPool<byte>.Shared.Rent(pageSize);
        var indexChecksum = AscfChecksum.CreateIncrementalXxHash3();
        try
        {
            var entryIndex = 0;
            while (entryIndex < entries.Length)
            {
                var entriesThisPage = Math.Min(FileFormatBuffers.IndexEntriesPerPage, entries.Length - entryIndex);
                var bytesThisPage = FileFormatBuffers.GetIndexPageByteCount(entriesThisPage);
                await input.ReadExactlyAsync(page.AsMemory(0, bytesThisPage), token).ConfigureAwait(false);
                ReadIndexEntriesPage(page.AsSpan(0, bytesThisPage), entriesThisPage, entries, entryIndex, indexChecksum);

                entryIndex += entriesThisPage;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(page);
        }

        ValidateIndexChecksum(footer, indexChecksum.GetCurrentHashAsUInt64());
        return new AscfChunkIndex(entries);
    }

    private static async Task DecodeChunksParallelRandomWriteAsync(
        SafeFileHandle inputHandle,
        SafeFileHandle outputHandle,
        AscfFileHeader fileHeader,
        AscfChunkIndex chunkIndex,
        int workerCount,
        CancellationToken token)
    {
        var entries = chunkIndex.Entries;
        if (entries.Count == 0)
        {
            return;
        }

        var rangeWorkerCount = Math.Min(workerCount, entries.Count);
        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = rangeWorkerCount,
            CancellationToken = token
        };

        await Parallel.ForAsync(
                0,
                rangeWorkerCount,
                parallelOptions,
                async (workerIndex, cancellationToken) =>
                {
                    var range = GetChunkRange(entries.Count, workerIndex, rangeWorkerCount);
                    await DecodeAndWriteChunkRangeAsync(inputHandle, outputHandle, fileHeader, entries, range, cancellationToken)
                        .ConfigureAwait(false);
                })
            .ConfigureAwait(false);
    }

    private static async Task DecodeAndWriteChunkRangeAsync(
        SafeFileHandle inputHandle,
        SafeFileHandle outputHandle,
        AscfFileHeader fileHeader,
        IReadOnlyList<AscfChunkIndexEntry> entries,
        ChunkRange range,
        CancellationToken token)
    {
        var recordBuffer = ArrayPool<byte>.Shared.Rent(checked(AscfFileFormat.ChunkHeaderSize + fileHeader.RawChunkSize));
        var rawBuffer = ArrayPool<byte>.Shared.Rent(fileHeader.RawChunkSize);
        try
        {
            for (var i = range.Start; i < range.End; i++)
            {
                await DecodeAndWriteChunkAsync(inputHandle, outputHandle, fileHeader, entries[i], recordBuffer, rawBuffer, token)
                    .ConfigureAwait(false);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rawBuffer);
            ArrayPool<byte>.Shared.Return(recordBuffer);
        }
    }

    private static async ValueTask DecodeAndWriteChunkAsync(
        SafeFileHandle inputHandle,
        SafeFileHandle outputHandle,
        AscfFileHeader fileHeader,
        AscfChunkIndexEntry entry,
        byte[] recordBuffer,
        byte[] rawBuffer,
        CancellationToken token)
    {
        var recordLength = checked(AscfFileFormat.ChunkHeaderSize + entry.StoredLength);
        await ReadExactlyAtAsync(inputHandle, recordBuffer.AsMemory(0, recordLength), entry.ChunkOffset, token).ConfigureAwait(false);

        var raw = DecodeIndexedChunkRecord(fileHeader, entry, recordBuffer, rawBuffer);
        await RandomAccess.WriteAsync(outputHandle, raw, entry.RawOffset, token)
            .ConfigureAwait(false);
    }

    private static ReadOnlyMemory<byte> DecodeIndexedChunkRecord(
        AscfFileHeader fileHeader,
        AscfChunkIndexEntry entry,
        byte[] recordBuffer,
        byte[] rawBuffer)
    {
        var header = recordBuffer.AsSpan(0, AscfFileFormat.ChunkHeaderSize);
        var chunk = AscfChunkHeaderCodec.Read(header, fileHeader, entry.ChunkIndex, entry.RawOffset);
        ValidateIndexEntry(ToIndexEntry(chunk, entry.ChunkOffset), entry);

        var stored = recordBuffer.AsSpan(AscfFileFormat.ChunkHeaderSize, chunk.StoredLength);
        ValidateStoredChecksumAndRawIfStoredRaw(chunk, stored);
        if (chunk.StoresRaw)
        {
            return recordBuffer.AsMemory(AscfFileFormat.ChunkHeaderSize, chunk.RawLength);
        }

        Lz4BlockCodec.Decode(stored, rawBuffer.AsSpan(0, chunk.RawLength), chunk.RawLength);
        ValidateRawChecksum(chunk, rawBuffer.AsSpan(0, chunk.RawLength));
        return rawBuffer.AsMemory(0, chunk.RawLength);
    }

    private static ChunkRange GetChunkRange(int chunkCount, int workerIndex, int workerCount)
    {
        var baseLength = chunkCount / workerCount;
        var extra = chunkCount % workerCount;
        var start = (workerIndex * baseLength) + Math.Min(workerIndex, extra);
        var length = baseLength + (workerIndex < extra ? 1 : 0);
        return new ChunkRange(start, start + length);
    }

    private static async Task DecodeChunksParallelOrderedAsync(
        SafeFileHandle inputHandle,
        Stream output,
        AscfRawContentHasher? hasher,
        AscfFileHeader fileHeader,
        AscfChunkIndex chunkIndex,
        int workerCount,
        CancellationToken token)
    {
        var entries = chunkIndex.Entries;
        var pending = new Queue<Task<DecodedRawChunk>>(Math.Min(workerCount, entries.Count));
        var nextEntry = 0;
        try
        {
            while (nextEntry < entries.Count && pending.Count < workerCount)
            {
                pending.Enqueue(DecodeChunkToBufferAsync(inputHandle, fileHeader, entries[nextEntry++], token));
            }

            while (pending.Count > 0)
            {
                using var decoded = await pending.Dequeue().ConfigureAwait(false);
                hasher?.AppendData(decoded.Raw.Span);
                await output.WriteAsync(decoded.Raw, token).ConfigureAwait(false);

                if (nextEntry < entries.Count)
                {
                    pending.Enqueue(DecodeChunkToBufferAsync(inputHandle, fileHeader, entries[nextEntry++], token));
                }
            }
        }
        catch
        {
            await ReturnPendingDecodedChunksAsync(pending).ConfigureAwait(false);
            throw;
        }
    }

    private static async Task ReturnPendingDecodedChunksAsync(Queue<Task<DecodedRawChunk>> pending)
    {
        while (pending.Count > 0)
        {
            try
            {
                using var decoded = await pending.Dequeue().ConfigureAwait(false);
            }
            catch
            {
                // best effort cleanup after a failed parallel decode
            }
        }
    }

    private static async Task<DecodedRawChunk> DecodeChunkToBufferAsync(
        SafeFileHandle inputHandle,
        AscfFileHeader fileHeader,
        AscfChunkIndexEntry entry,
        CancellationToken token)
    {
        var recordLength = checked(AscfFileFormat.ChunkHeaderSize + entry.StoredLength);
        byte[]? recordBuffer = ArrayPool<byte>.Shared.Rent(recordLength);
        byte[]? rawBuffer = null;
        try
        {
            await ReadExactlyAtAsync(inputHandle, recordBuffer.AsMemory(0, recordLength), entry.ChunkOffset, token).ConfigureAwait(false);

            var header = recordBuffer.AsSpan(0, AscfFileFormat.ChunkHeaderSize);
            var chunk = AscfChunkHeaderCodec.Read(header, fileHeader, entry.ChunkIndex, entry.RawOffset);
            ValidateIndexEntry(ToIndexEntry(chunk, entry.ChunkOffset), entry);

            var stored = recordBuffer.AsSpan(AscfFileFormat.ChunkHeaderSize, chunk.StoredLength);
            ValidateStoredChecksumAndRawIfStoredRaw(chunk, stored);
            if (chunk.StoresRaw)
            {
                var decoded = new DecodedRawChunk(new PooledBufferOwner(recordBuffer, chunk.RawLength, AscfFileFormat.ChunkHeaderSize));
                recordBuffer = null;
                return decoded;
            }

            rawBuffer = ArrayPool<byte>.Shared.Rent(chunk.RawLength);
            Lz4BlockCodec.Decode(stored, rawBuffer.AsSpan(0, chunk.RawLength), chunk.RawLength);
            ValidateRawChecksum(chunk, rawBuffer.AsSpan(0, chunk.RawLength));
            var raw = new DecodedRawChunk(new PooledBufferOwner(rawBuffer, chunk.RawLength));
            rawBuffer = null;
            return raw;
        }
        finally
        {
            if (recordBuffer != null)
            {
                ArrayPool<byte>.Shared.Return(recordBuffer);
            }

            if (rawBuffer != null)
            {
                ArrayPool<byte>.Shared.Return(rawBuffer);
            }
        }
    }

    private static async ValueTask ReadExactlyAtAsync(SafeFileHandle handle, Memory<byte> buffer, long fileOffset, CancellationToken token)
    {
        var readTotal = 0;
        while (readTotal < buffer.Length)
        {
            var read = await RandomAccess.ReadAsync(handle, buffer.Slice(readTotal), fileOffset + readTotal, token).ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException();
            }

            readTotal += read;
        }
    }

    private static async Task<AscfPartialValidationResult> ValidatePartialChunksAsync(
        FileStream input,
        AscfFileHeader fileHeader,
        CancellationToken token)
    {
        var chunkHeader = new byte[AscfFileFormat.ChunkHeaderSize];
        var chunkCapacity = (int)Math.Min(fileHeader.RawSize, fileHeader.RawChunkSize);
        byte[]? compressedBuffer = null;
        byte[]? rawBuffer = null;
        var possibleChunks = Math.Max(0, input.Length - input.Position) / AscfFileFormat.ChunkHeaderSize;
        var entries = new List<AscfChunkIndexEntry>((int)Math.Min(fileHeader.ChunkCount, Math.Min(possibleChunks, 1024)));
        try
        {
            long rawSize = 0;
            long encodedOffset = AscfFileFormat.HeaderSize;
            for (var chunkIndex = 0; chunkIndex < fileHeader.ChunkCount; chunkIndex++)
            {
                if (input.Length - input.Position < AscfFileFormat.ChunkHeaderSize)
                {
                    return new AscfPartialValidationResult(true, false, false, chunkIndex, rawSize, encodedOffset);
                }

                await input.ReadExactlyAsync(chunkHeader.AsMemory(0, chunkHeader.Length), token).ConfigureAwait(false);
                AscfChunkHeader chunk;
                try
                {
                    chunk = AscfChunkHeaderCodec.Read(chunkHeader, fileHeader, chunkIndex, rawSize);
                }
                catch (InvalidDataException)
                {
                    return new AscfPartialValidationResult(true, false, true, chunkIndex, rawSize, encodedOffset);
                }

                if (input.Length - input.Position < chunk.StoredLength)
                {
                    return new AscfPartialValidationResult(true, false, false, chunkIndex, rawSize, encodedOffset);
                }

                compressedBuffer ??= ArrayPool<byte>.Shared.Rent(chunkCapacity);
                await input.ReadExactlyAsync(compressedBuffer.AsMemory(0, chunk.StoredLength), token).ConfigureAwait(false);
                if (!TryValidateChunkPayload(chunk, compressedBuffer.AsSpan(0, chunk.StoredLength), ref rawBuffer, chunkCapacity))
                {
                    return new AscfPartialValidationResult(true, false, true, chunkIndex, rawSize, encodedOffset);
                }

                entries.Add(ToIndexEntry(chunk, encodedOffset));
                rawSize += chunk.RawLength;
                encodedOffset += AscfFileFormat.ChunkHeaderSize + chunk.StoredLength;
            }

            if (rawSize != fileHeader.RawSize)
            {
                return new AscfPartialValidationResult(true, false, true, entries.Count, rawSize, encodedOffset);
            }

            var remainingIndexBytes = checked((long)entries.Count * AscfFileFormat.IndexEntrySize) + AscfFileFormat.IndexFooterSize;
            if (input.Length - input.Position < remainingIndexBytes)
            {
                return new AscfPartialValidationResult(true, false, false, entries.Count, rawSize, encodedOffset);
            }

            try
            {
                await ReadAndValidateIndexAsync(input, output: null, entries, rawSize, encodedOffset, transform: null, writeWirePayload: false, token: token)
                    .ConfigureAwait(false);
            }
            catch (InvalidDataException)
            {
                return new AscfPartialValidationResult(true, false, true, entries.Count, rawSize, encodedOffset);
            }

            var isCorrupt = input.Position != input.Length;
            var isMissingDeclaredBytes = fileHeader.EncodedSize != 0 && input.Length < fileHeader.EncodedSize;
            return new AscfPartialValidationResult(true, !isCorrupt && !isMissingDeclaredBytes, isCorrupt, entries.Count, rawSize, input.Position);
        }
        finally
        {
            if (rawBuffer is not null)
                ArrayPool<byte>.Shared.Return(rawBuffer);
            if (compressedBuffer is not null)
                ArrayPool<byte>.Shared.Return(compressedBuffer);
        }
    }

    private static bool TryValidateChunkPayload(AscfChunkHeader chunk, ReadOnlySpan<byte> stored, ref byte[]? rawBuffer, int chunkCapacity)
    {
        try
        {
            ValidateStoredChecksumAndRawIfStoredRaw(chunk, stored);
            if (chunk.StoresRaw)
            {
                return true;
            }

            rawBuffer ??= ArrayPool<byte>.Shared.Rent(chunkCapacity);
            Lz4BlockCodec.Decode(stored, rawBuffer.AsSpan(0, chunk.RawLength), chunk.RawLength);
            ValidateRawChecksum(chunk, rawBuffer.AsSpan(0, chunk.RawLength));
            return true;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    private static void ValidateFooterAgainstHeader(AscfIndexFooter footer, AscfFileHeader fileHeader)
    {
        if (footer.ChunkCount != fileHeader.ChunkCount || footer.RawSize != fileHeader.RawSize)
        {
            throw new InvalidDataException(".ascf index footer does not match the file header.");
        }
    }

    private static void ValidateIndexFooter(
        AscfIndexFooter footer,
        List<AscfChunkIndexEntry> entries,
        long rawSize,
        long indexOffset)
    {
        if (footer.ChunkCount != entries.Count
            || footer.RawSize != rawSize
            || footer.IndexOffset != indexOffset)
        {
            throw new InvalidDataException(".ascf index footer does not match the chunk stream.");
        }
    }

    private static void ValidateIndexEntry(AscfChunkIndexEntry actual, AscfChunkIndexEntry expected)
    {
        if (!actual.Equals(expected))
        {
            throw new InvalidDataException(".ascf index entry mismatch.");
        }
    }

    private static void ValidateIndexChecksum(AscfIndexFooter footer, ulong indexChecksum)
    {
        if (footer.IndexChecksum != indexChecksum)
        {
            throw new InvalidDataException(".ascf index checksum mismatch.");
        }
    }

    private static void ValidateIndexEntriesPage(
        ReadOnlySpan<byte> page,
        int entryCount,
        List<AscfChunkIndexEntry> expectedEntries,
        int entryOffset)
    {
        for (var i = 0; i < entryCount; i++)
        {
            var entryBytes = GetIndexEntryBytes(page, i);
            ValidateIndexEntry(AscfChunkIndexCodec.ReadEntry(entryBytes), expectedEntries[entryOffset + i]);
        }
    }

    private static void ReadIndexEntriesPage(
        ReadOnlySpan<byte> page,
        int entryCount,
        AscfChunkIndexEntry[] entries,
        int entryOffset,
        XxHash3 indexChecksum)
    {
        indexChecksum.Append(page);
        for (var i = 0; i < entryCount; i++)
        {
            var entryBytes = GetIndexEntryBytes(page, i);
            entries[entryOffset + i] = AscfChunkIndexCodec.ReadEntry(entryBytes);
        }
    }

    private static void TransformIndexEntriesPage(Span<byte> page, int entryCount, AscfBufferTransform? transform)
    {
        if (transform == null)
        {
            return;
        }

        for (var i = 0; i < entryCount; i++)
        {
            transform(GetIndexEntryBytes(page, i));
        }
    }

    private static ReadOnlySpan<byte> GetIndexEntryBytes(ReadOnlySpan<byte> page, int entryIndex)
        => page.Slice(checked(entryIndex * AscfFileFormat.IndexEntrySize), AscfFileFormat.IndexEntrySize);

    private static Span<byte> GetIndexEntryBytes(Span<byte> page, int entryIndex)
        => page.Slice(checked(entryIndex * AscfFileFormat.IndexEntrySize), AscfFileFormat.IndexEntrySize);

    private static async Task<AscfRawHashBytes> ComputeHashesAsync(Stream input, AscfRawHashAlgorithms algorithms,
        AscfReaderOptions options, CancellationToken token)
    {
        var bufferSize = options.BufferSize;
        FileFormatBuffers.ValidateBufferSize(bufferSize, nameof(bufferSize));
        using var hasher = CreateRawHasher(algorithms, options);
        var buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
        try
        {
            while (true)
            {
                var read = await input.ReadAsync(buffer.AsMemory(0, buffer.Length), token).ConfigureAwait(false);
                if (read == 0)
                {
                    return hasher.FinalizeHashes();
                }

                hasher.AppendData(buffer.AsSpan(0, read));
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static void ValidateStoredChecksumAndRawIfStoredRaw(AscfChunkHeader chunk, ReadOnlySpan<byte> stored)
    {
        var checksum = AscfChecksum.ComputeXxHash3(stored);
        if (checksum != chunk.StoredChecksum)
        {
            throw new InvalidDataException(".ascf stored chunk checksum mismatch.");
        }

        if (chunk.StoresRaw && checksum != chunk.RawChecksum)
        {
            throw new InvalidDataException(".ascf raw chunk checksum mismatch.");
        }
    }

    private static void ValidateRawChecksum(AscfChunkHeader chunk, ReadOnlySpan<byte> raw)
    {
        var checksum = AscfChecksum.ComputeXxHash3(raw);
        if (checksum != chunk.RawChecksum)
        {
            throw new InvalidDataException(".ascf raw chunk checksum mismatch.");
        }
    }

    private static ReadOnlySpan<byte> ReadSlice(ReadOnlySpan<byte> source, ref int position, int length)
    {
        if ((uint)position > (uint)source.Length || source.Length - position < length)
        {
            throw new EndOfStreamException();
        }

        var slice = source.Slice(position, length);
        position = checked(position + length);
        return slice;
    }

    private static async Task ReadTransformedBytesAsync(Stream stream, Memory<byte> buffer, AscfBufferTransform? transform, CancellationToken token)
    {
        await stream.ReadExactlyAsync(buffer, token).ConfigureAwait(false);

        transform?.Invoke(buffer.Span);
    }

    private static async Task<bool> HasTrailingByteAsync(Stream stream, AscfBufferTransform? transform, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (stream.CanSeek) return stream.Position != stream.Length;

        var buffer = new byte[1];
        var read = await stream.ReadAsync(buffer.AsMemory(0, 1), token).ConfigureAwait(false);
        if (read <= 0)
        {
            return false;
        }

        transform?.Invoke(buffer);

        return true;
    }

}

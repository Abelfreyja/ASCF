using ASCF.Lz4;
using ASCF.Util;
using Microsoft.Win32.SafeHandles;
using System.Buffers;
using System.Runtime.InteropServices;

namespace ASCF;

public static partial class AscfFileReader
{
    public readonly record struct DecodeResult(AscfRawHashes Hashes, long RawSize);
    public readonly record struct DecodedArrayResult(byte[] Raw, AscfRawHashes Hashes, long RawSize);
    public readonly record struct StoredHashDecodeResult(AscfRawHashes StoredHashes, long RawSize);
    public readonly record struct DecodedArrayStoredHashResult(byte[] Raw, AscfRawHashes StoredHashes, long RawSize);
    public readonly record struct StoredStreamResult(AscfRawHashes Hashes, AscfRawHashes StoredHashes, long RawSize, long StoredSize);

    private readonly record struct DecodeFileResult(AscfRawHashes Hashes, AscfRawHashes StoredHashes, long RawSize, bool HasHashes);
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
            ValidateEncodedSize(fileHeader.EncodedSize, encodedSize);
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

            await ReadAndValidateIndexAsync(input, new(rawSize, encodedOffset, entries), transform: null, token)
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
            ValidateEncodedSize(fileHeader.EncodedSize, encodedLength.Value);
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

    private static void ValidateEncodedSize(long declaredLength, long actualLength)
    {
        if (declaredLength != 0 && declaredLength != actualLength)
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
}

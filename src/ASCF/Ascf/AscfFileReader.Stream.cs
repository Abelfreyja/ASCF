using ASCF.Lz4;
using ASCF.Util;
using System.Buffers;

namespace ASCF;

/// <summary> Consumes a borrowed chunk of decoded ASCF bytes in order. </summary>
public delegate ValueTask AscfDecodedChunkConsumer(ReadOnlyMemory<byte> chunk, long rawSize, CancellationToken token);

/// <summary> Coordinates input availability and scratch capacity for an ASCF stream decode. </summary>
public interface IAscfStreamDecodeScheduler
{
    /// <summary> Whether the reader can prepare the next chunk before the current one is delivered. </summary>
    bool AllowsChunkReadAhead => false;

    /// <summary> Expected payload length when known, without treating that boundary as end of stream. </summary>
    long? ExpectedEncodedLength => null;

    /// <summary> Supplies scratch storage for a chunk of at least the requested length. </summary>
    ArrayPool<byte> GetScratchPool(int minimumLength) => ArrayPool<byte>.Shared;

    /// <summary> Waits until at least this many encoded bytes are available. </summary>
    ValueTask WaitForBytesAsync(long encodedLength, CancellationToken token);

    /// <summary> Acquires decode capacity. Disposing the lease releases it. </summary>
    ValueTask<IAsyncDisposable> AcquireAsync(CancellationToken token);
}

public static partial class AscfFileReader
{
    private readonly struct StreamHeaderBuffer(Stream input)
    {
        private readonly long _start = input.CanSeek ? input.Position : 0;
        public readonly byte[] Bytes = new byte[AscfFileFormat.HeaderSize];

        public AscfFileHeader Validate(Stream input, AscfReaderOptions options, long? encodedLength = null)
            => ValidateHeader(Bytes, options, encodedLength ?? (input.CanSeek ? input.Length - _start : null));
    }

    private readonly record struct DecodedChunkResult(long RawSize, long EncodedOffset, List<AscfChunkIndexEntry> Entries)
    {
        public long EncodedSize =>
            checked(EncodedOffset + (long)Entries.Count * AscfFileFormat.IndexEntrySize + AscfFileFormat.IndexFooterSize);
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
            result = await ValidateStoredStreamAsync(encodedStream, output, transform, options, token)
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
            return await ValidateStoredStreamAsync(file, file, transform: null, options, token)
                .ConfigureAwait(false);
    }

    private static async Task<StoredStreamResult> ValidateStoredStreamAsync(
        Stream encodedStream, FileStream output,
        AscfBufferTransform? transform, AscfReaderOptions options, CancellationToken token)
    {
        var header = new StreamHeaderBuffer(encodedStream);
        await ReadTransformedBytesAsync(encodedStream, header.Bytes, transform, token).ConfigureAwait(false);
        var fileHeader = header.Validate(encodedStream, options);
        var wireOutput = ReferenceEquals(encodedStream, output) ? null : output;
        using var hasher = CreateRawHasher(GetHashAlgorithms(fileHeader, options), options);
        if (wireOutput is not null)
            await wireOutput.WriteAsync(header.Bytes, token).ConfigureAwait(false);

        var decoded = await DecodeChunksAsync(encodedStream, fileHeader, token, hasher: hasher, transform: transform, wireOutput: wireOutput)
            .ConfigureAwait(false);
        await ReadStreamIndexAsync(encodedStream, decoded, transform, token, wireOutput: wireOutput).ConfigureAwait(false);
        await ValidateStreamEndAsync(encodedStream, fileHeader.EncodedSize, decoded.EncodedSize, header.Bytes, transform, token)
            .ConfigureAwait(false);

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
        var header = new StreamHeaderBuffer(encodedStream);
        await ReadTransformedBytesAsync(encodedStream, header.Bytes, transform, token).ConfigureAwait(false);
        encodedLength ??= scheduler?.ExpectedEncodedLength;
        var fileHeader = header.Validate(encodedStream, options, encodedLength);

        var hashAlgorithms = computeHash
            ? GetHashAlgorithms(fileHeader, options, preferStoredResultHashes)
            : AscfRawHashAlgorithms.None;
        using var hasher = hashAlgorithms != AscfRawHashAlgorithms.None
            ? CreateRawHasher(hashAlgorithms, options)
            : null;

        var decoded = await DecodeChunksAsync(encodedStream, fileHeader, token, output, hasher, transform,
                scheduler, encodedLength, consumer: consumer)
            .ConfigureAwait(false);
        await ReadStreamIndexAsync(encodedStream, decoded, transform, token, scheduler, encodedLength).ConfigureAwait(false);
        await ValidateStreamEndAsync(encodedStream, encodedLength ?? fileHeader.EncodedSize, decoded.EncodedSize, header.Bytes, transform, token)
            .ConfigureAwait(false);

        return hasher is null
            ? CreateHashlessDecodeResult(fileHeader, decoded.RawSize)
            : preferStoredResultHashes
                ? CreatePreferredHashDecodeResult(fileHeader, hasher, options, decoded.RawSize)
                : CreateHashedDecodeResult(fileHeader, FinalizeHashes(fileHeader, hasher), options, decoded.RawSize);
    }

    private static async Task<DecodedChunkResult> DecodeChunksAsync(
        Stream encodedStream,
        AscfFileHeader fileHeader,
        CancellationToken token,
        Stream? output = null,
        AscfRawContentHasher? hasher = null,
        AscfBufferTransform? transform = null,
        IAscfStreamDecodeScheduler? scheduler = null,
        long? encodedLength = null,
        byte[]? decodedArray = null,
        AscfDecodedChunkConsumer? consumer = null,
        Stream? wireOutput = null)
    {
        var chunkHeader = new byte[AscfFileFormat.ChunkHeaderSize];
        if (scheduler is { AllowsChunkReadAhead: true } && output is not null && transform is null
            && wireOutput is null && decodedArray is null && consumer is null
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
                await ReadTransformedBytesAsync(encodedStream, chunkHeader, transform, token).ConfigureAwait(false);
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
                        chunkHeader, compressed, raw, transform, wireOutput, token, destination).ConfigureAwait(false);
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
        AscfBufferTransform? transform, CancellationToken token, IAscfStreamDecodeScheduler? scheduler = null,
        long? encodedLength = null, Stream? wireOutput = null)
    {
        if (scheduler is not null)
        {
            await WaitForDecodeBytesAsync(scheduler, decoded.EncodedSize, encodedLength, token).ConfigureAwait(false);
        }
        IAsyncDisposable? lease = scheduler is null ? null : await scheduler.AcquireAsync(token).ConfigureAwait(false);
        try
        {
            await ReadAndValidateIndexAsync(input, decoded, transform, token, wireOutput).ConfigureAwait(false);
        }
        finally
        {
            if (lease is not null)
                await lease.DisposeAsync().ConfigureAwait(false);
        }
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
        AscfBufferTransform? transform, Stream? wireOutput, CancellationToken token,
        Memory<byte>? destination = null)
    {
        Memory<byte> stored = chunk.StoresRaw && destination.HasValue
            ? destination.Value
            : compressedBuffer.AsMemory(0, chunk.StoredLength);
        await ReadTransformedBytesAsync(encodedStream, stored, transform, token).ConfigureAwait(false);
        ValidateStoredChecksumAndRawIfStoredRaw(chunk, stored.Span);
        if (wireOutput is not null)
        {
            await wireOutput.WriteAsync(chunkHeader, token).ConfigureAwait(false);
            await wireOutput.WriteAsync(stored, token).ConfigureAwait(false);
        }

        var raw = stored;
        if (!chunk.StoresRaw)
        {
            raw = destination ?? rawBuffer.AsMemory(0, chunk.RawLength);
            Lz4BlockCodec.Decode(stored.Span, raw.Span, chunk.RawLength);
            ValidateRawChecksum(chunk, raw.Span);
        }

        hasher?.AppendData(raw.Span);
        if (output is not null)
            await output.WriteAsync(raw, token).ConfigureAwait(false);
        return raw;
    }

    private static async Task<byte[]> DecodeStreamToArrayCoreAsync(
        Stream encodedStream,
        AscfBufferTransform? transform,
        AscfReaderOptions options,
        CancellationToken token,
        long? encodedLength = null)
    {
        options.Validate();

        var header = new StreamHeaderBuffer(encodedStream);
        await ReadTransformedBytesAsync(encodedStream, header.Bytes, transform, token).ConfigureAwait(false);
        var fileHeader = header.Validate(encodedStream, options, encodedLength);
        var raw = AllocateInMemoryDecodeBuffer(fileHeader, options);
        var decoded = await DecodeChunksAsync(encodedStream, fileHeader, token, transform: transform, decodedArray: raw)
            .ConfigureAwait(false);
        await ReadStreamIndexAsync(encodedStream, decoded, transform, token).ConfigureAwait(false);
        await ValidateStreamEndAsync(encodedStream, encodedLength ?? fileHeader.EncodedSize, decoded.EncodedSize, header.Bytes, transform, token)
            .ConfigureAwait(false);

        return raw;
    }

    private static ValueTask ReadTransformedBytesAsync(Stream stream, Memory<byte> buffer, AscfBufferTransform? transform, CancellationToken token)
    {
        return transform is null ? stream.ReadExactlyAsync(buffer, token) : ReadAndTransformAsync(stream, buffer, transform, token);

        static async ValueTask ReadAndTransformAsync(Stream stream, Memory<byte> buffer, AscfBufferTransform transform, CancellationToken token)
        {
            await stream.ReadExactlyAsync(buffer, token).ConfigureAwait(false);
            transform(buffer.Span);
        }
    }

    private static async ValueTask ValidateStreamEndAsync(Stream stream, long declaredLength, long encodedSize,
        byte[] scratch, AscfBufferTransform? transform, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (stream.CanSeek)
        {
            if (stream.Position != stream.Length)
                throw new InvalidDataException(".ascf stream contained trailing bytes.");
        }
        else if (await stream.ReadAsync(scratch.AsMemory(0, 1), token).ConfigureAwait(false) > 0)
        {
            transform?.Invoke(scratch.AsSpan(0, 1));
            throw new InvalidDataException(".ascf stream contained trailing bytes.");
        }
        ValidateEncodedSize(declaredLength, encodedSize);
    }
}

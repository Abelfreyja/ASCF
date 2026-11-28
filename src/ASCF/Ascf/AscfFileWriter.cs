using ASCF.Lz4;
using ASCF.Util;
using System.Buffers;
using System.Runtime.InteropServices;
using System.Threading.Channels;

namespace ASCF;

public static class AscfFileWriter
{
    [StructLayout(LayoutKind.Auto)]
    public readonly record struct WriteResult(long RawSize, long StoredSize);

    [StructLayout(LayoutKind.Auto)]
    public readonly record struct HashedWriteResult(AscfRawHashes Hashes, long RawSize, long StoredSize);

    [StructLayout(LayoutKind.Auto)]
    private readonly record struct WriteOptions(
        AscfWriterOptions Format,
        Func<int, CancellationToken, ValueTask>? WaitForBytes = null,
        IProgress<long>? Progress = null,
        AscfBufferTransform? Transform = null)
    {
        public long? KnownRawSize { get; init; }
    }

    [StructLayout(LayoutKind.Auto)]
    private readonly record struct CompressedWriteResult(long RawSize, long EncodedOffset, List<AscfChunkIndexEntry> Entries, AscfRawHashBytes RawHashes);

    [StructLayout(LayoutKind.Auto)]
    private readonly record struct CompressedReadResult(long RawSize, int ChunkCount);

    [StructLayout(LayoutKind.Auto)]
    private readonly record struct EncodedChunkResult(int ChunkIndex, AscfChunkCompressor.EncodedChunk Chunk);

    private sealed class RawChunk(int chunkIndex, PooledBufferOwner raw) : IDisposable
    {
        public int ChunkIndex { get; } = chunkIndex;
        public int RawLength => raw.Length;

        public byte[] TakeBuffer()
            => raw.TakeBuffer();

        public void Dispose()
            => raw.Dispose();
    }

    private sealed class CompressedChunkOutput(Stream destination, WriteOptions options, int? knownChunkCount)
    {
        private readonly byte[] _header = new byte[AscfFileFormat.ChunkHeaderSize];
        private long _encodedOffset = AscfFileFormat.HeaderSize;
        private readonly List<AscfChunkIndexEntry> _entries = new(knownChunkCount ?? 0);

        public int? KnownChunkCount { get; } = knownChunkCount;
        public int ChunkCount => _entries.Count;
        public long RawSize { get; private set; }

        public async Task WriteAsync(AscfChunkCompressor.EncodedChunk chunk, bool isFinal, CancellationToken token)
        {
            var chunkIndex = ChunkCount;
            AscfChunkHeaderCodec.Write(_header, new AscfChunkHeader(chunkIndex, chunk.Method, RawSize, chunk.RawLength,
                chunk.StoredLength, chunk.RawChecksum, chunk.StoredChecksum, AscfChunkHeaderCodec.GetFlags(isFinal)));
            _entries.Add(new AscfChunkIndexEntry(chunkIndex, chunk.Method, RawSize, _encodedOffset, chunk.RawLength,
                chunk.StoredLength, chunk.RawChecksum, chunk.StoredChecksum));
            await WriteBytesAsync(destination, _header, options, token).ConfigureAwait(false);
            await WriteBytesAsync(destination, chunk.Payload, options, token).ConfigureAwait(false);
            RawSize += chunk.RawLength;
            _encodedOffset += AscfFileFormat.ChunkHeaderSize + chunk.StoredLength;
            options.Progress?.Report(RawSize);
        }

        public CompressedWriteResult Finish(AscfRawContentHasher? hasher)
            => new(RawSize, _encodedOffset, _entries, hasher?.FinalizeHashes() ?? AscfRawHashBytes.Empty);
    }

    public static Task<long> WriteFileAsync(string sourcePath, string outputPath, CancellationToken token)
        => WriteFileAsync(sourcePath, outputPath, AscfWriterOptions.Default, token);

    public static async Task<long> WriteFileAsync(string sourcePath, string outputPath, AscfWriterOptions options, CancellationToken token)
    {
        options.Validate();
        var result = await WriteFileToStagedPathAsync(sourcePath, outputPath, options, AscfRawHashAlgorithms.None, token)
            .ConfigureAwait(false);
        return result.StoredSize;
    }

    public static async Task<HashedWriteResult> WriteFileWithHashAsync(string sourcePath, string outputPath, AscfWriterOptions options, CancellationToken token)
    {
        ValidateHashOptions(options);
        var hashes = options.GetResultHashAlgorithms();
        var result = await WriteFileToStagedPathAsync(sourcePath, outputPath, options, hashes, token).ConfigureAwait(false);
        return new HashedWriteResult(GetResultHashes(result.RawHashes, hashes), result.RawSize, result.StoredSize);
    }

    public static Task WriteFileAsync(string sourcePath, Stream destination, CancellationToken token)
        => WriteFileAsync(sourcePath, destination, AscfWriterOptions.Default, token);

    public static async Task WriteFileAsync(string sourcePath, Stream destination, AscfWriterOptions options, CancellationToken token)
    {
        options.Validate();
        await WriteFileToStreamAsync(sourcePath, destination, new WriteOptions(options), token)
            .ConfigureAwait(false);
    }

    public static Task WriteFileAsync(
        string sourcePath,
        Stream destination,
        Func<int, CancellationToken, ValueTask>? waitForBytes,
        IProgress<long>? progress,
        AscfBufferTransform? transform,
        CancellationToken token)
        => WriteFileAsync(sourcePath, destination, AscfWriterOptions.Default, waitForBytes, progress, transform, token);

    public static async Task WriteFileAsync(
        string sourcePath,
        Stream destination,
        AscfWriterOptions formatOptions,
        Func<int, CancellationToken, ValueTask>? waitForBytes,
        IProgress<long>? progress,
        AscfBufferTransform? transform,
        CancellationToken token)
    {
        formatOptions.Validate();
        var options = new WriteOptions(formatOptions, waitForBytes, progress, transform);
        await WriteFileToStreamAsync(sourcePath, destination, options, token)
            .ConfigureAwait(false);
    }

    private static async Task<(long RawSize, long StoredSize, AscfRawHashBytes RawHashes)> WriteFileToStagedPathAsync(
        string sourcePath,
        string outputPath,
        AscfWriterOptions options,
        AscfRawHashAlgorithms requiredHashes,
        CancellationToken token)
    {
        using var stagedFile = FileFormatPaths.CreateStagedFile(outputPath);
        (long RawSize, long StoredSize, AscfRawHashBytes RawHashes) result;
        var source = FileFormatStreams.OpenSequentialReadAsync(sourcePath, bufferSize: 1);
        await using (source.ConfigureAwait(false))
        {
            var writeOptions = new WriteOptions(options) { KnownRawSize = source.Length };
            result = await WriteCompressedStageAsync(source, stagedFile, writeOptions, requiredHashes, token).ConfigureAwait(false);
        }

        stagedFile.Commit();
        return result;
    }

    public static async Task<HashedWriteResult> WriteStreamWithHashAsync(
        Stream source, Stream destination, AscfWriterOptions options, CancellationToken token)
    {
        ValidateHashOptions(options);
        if (!source.CanSeek || !source.CanRead)
        {
            throw new ArgumentException("The source must be readable and seekable.", nameof(source));
        }
        if (!destination.CanSeek || !destination.CanWrite || destination.Length != 0 || destination.Position != 0)
        {
            throw new ArgumentException("The destination must be empty, writable and seekable.", nameof(destination));
        }

        var hashes = options.GetResultHashAlgorithms();
        var writeOptions = new WriteOptions(options) { KnownRawSize = source.Length - source.Position };
        var result = await WriteCompressedStreamAsync(source, destination, writeOptions, hashes, token).ConfigureAwait(false);
        return new HashedWriteResult(GetResultHashes(result.RawHashes, hashes), result.RawSize, destination.Length);
    }

    private static async Task WriteFileToStreamAsync(
        string sourcePath,
        Stream destination,
        WriteOptions options,
        CancellationToken token)
    {
        var source = FileFormatStreams.OpenSequentialReadAsync(sourcePath, bufferSize: 1);
        await using (source.ConfigureAwait(false))
        {
            await WriteCompressedStreamAsync(source, destination, options with { KnownRawSize = source.Length },
                    AscfRawHashAlgorithms.None, token)
                .ConfigureAwait(false);
        }
    }

    private static async Task<CompressedWriteResult> WriteCompressedStreamAsync(
        Stream source, Stream destination, WriteOptions options, AscfRawHashAlgorithms requiredHashes, CancellationToken token)
    {
        var format = options.Format;
        ValidateSeekableStreamRawSize(source, options);
        var rawSize = options.KnownRawSize;
        int? chunkCount = rawSize is { } size ? AscfFileFormat.GetChunkCount(size, format.RawChunkSize) : null;
        using var hasher = CreateRawHasher(format.RawHashAlgorithms | requiredHashes);
        var streamId = GetStreamId(format);
        await WriteHeaderAsync(destination, rawSize ?? 0, format.RawChunkSize, chunkCount ?? 0, streamId, 0, options, token)
            .ConfigureAwait(false);
        var result = await WriteCompressedChunksAsync(source, destination, hasher, chunkCount, options, token).ConfigureAwait(false);
        await WriteIndexAsync(destination, result.Entries, result.RawSize, result.EncodedOffset, options, token).ConfigureAwait(false);
        await TryRewriteHeaderAsync(destination, result.RawSize, result.Entries.Count, streamId,
                GetHeaderRawHashes(result.RawHashes, format), options, token)
            .ConfigureAwait(false);
        return result;
    }

    public static Task<WriteResult> WriteStreamToFileAsync(Stream source, string outputPath, CancellationToken token)
        => WriteStreamToFileAsync(source, outputPath, AscfWriterOptions.Default, token);

    public static async Task<WriteResult> WriteStreamToFileAsync(Stream source, string outputPath, AscfWriterOptions options, CancellationToken token)
    {
        options.Validate();
        var result = await WriteStagedCompressedAsync(source, outputPath, new WriteOptions(options), AscfRawHashAlgorithms.None, token)
            .ConfigureAwait(false);
        return new WriteResult(result.RawSize, result.StoredSize);
    }

    public static async Task<HashedWriteResult> WriteStreamToFileWithHashAsync(Stream source, string outputPath, AscfWriterOptions options, CancellationToken token)
    {
        ValidateHashOptions(options);
        var hashes = options.GetResultHashAlgorithms();
        var result = await WriteStagedCompressedAsync(source, outputPath, new WriteOptions(options), hashes, token).ConfigureAwait(false);
        return new HashedWriteResult(GetResultHashes(result.RawHashes, hashes), result.RawSize, result.StoredSize);
    }

    internal static async Task<HashedWriteResult> WriteKnownStreamToFileAsync(
        Stream source, long rawSize, string outputPath, AscfWriterOptions options, CancellationToken token)
    {
        var hashes = options.GetResultHashAlgorithms();
        var writeOptions = new WriteOptions(options) { KnownRawSize = rawSize };
        var result = await WriteStagedCompressedAsync(source, outputPath, writeOptions, hashes, token).ConfigureAwait(false);
        return new HashedWriteResult(GetResultHashes(result.RawHashes, hashes), result.RawSize, result.StoredSize);
    }

    private static async Task<(long RawSize, long StoredSize, AscfRawHashBytes RawHashes)> WriteStagedCompressedAsync(
        Stream source,
        string outputPath,
        WriteOptions options,
        AscfRawHashAlgorithms requiredHashes,
        CancellationToken token)
    {
        using var stagedFile = FileFormatPaths.CreateStagedFile(outputPath);
        var result = await WriteCompressedStageAsync(source, stagedFile, options, requiredHashes, token).ConfigureAwait(false);
        stagedFile.Commit();
        return result;
    }

    private static async Task<(long RawSize, long StoredSize, AscfRawHashBytes RawHashes)> WriteCompressedStageAsync(
        Stream source, FileFormatPaths.StagedFile stagedFile, WriteOptions options,
        AscfRawHashAlgorithms requiredHashes, CancellationToken token)
    {
        var output = stagedFile.OpenSequentialWrite(options.Format.BufferSize);
        await using (output.ConfigureAwait(false))
        {
            var written = await WriteCompressedStreamAsync(source, output, options, requiredHashes, token).ConfigureAwait(false);
            return (written.RawSize, output.Length, written.RawHashes);
        }
    }

    public static Task<long> WriteStoredRawFileAsync(
        string sourcePath,
        long sourceOffset,
        long rawLength,
        string outputPath,
        CancellationToken token)
        => WriteStoredRawFileAsync(sourcePath, sourceOffset, rawLength, outputPath, AscfWriterOptions.Default, token);

    public static async Task<long> WriteStoredRawFileAsync(
        string sourcePath,
        long sourceOffset,
        long rawLength,
        string outputPath,
        AscfWriterOptions options,
        CancellationToken token)
    {
        options.Validate();
        var result = await WriteStoredRawFileInternalAsync(sourcePath, sourceOffset, rawLength, outputPath, options, AscfRawHashAlgorithms.None, token)
            .ConfigureAwait(false);
        return result.StoredSize;
    }

    public static async Task<HashedWriteResult> WriteStoredRawFileWithHashAsync(
        string sourcePath,
        long sourceOffset,
        long rawLength,
        string outputPath,
        AscfWriterOptions options,
        CancellationToken token)
    {
        ValidateHashOptions(options);
        var result = await WriteStoredRawFileInternalAsync(sourcePath, sourceOffset, rawLength, outputPath, options, options.GetResultHashAlgorithms(), token)
            .ConfigureAwait(false);
        return new HashedWriteResult(GetResultHashes(result.RawHashes, options.GetResultHashAlgorithms()), result.RawSize, result.StoredSize);
    }

    public static Task<long> WriteStoredRawStreamToFileAsync(
        Stream source,
        long rawLength,
        string outputPath,
        CancellationToken token)
        => WriteStoredRawStreamToFileAsync(source, rawLength, outputPath, AscfWriterOptions.Default, token);

    public static async Task<long> WriteStoredRawStreamToFileAsync(
        Stream source,
        long rawLength,
        string outputPath,
        AscfWriterOptions options,
        CancellationToken token)
    {
        options.Validate();
        var result = await WriteStoredRawStreamToFileInternalAsync(source, rawLength, outputPath, options, AscfRawHashAlgorithms.None, token)
            .ConfigureAwait(false);
        return result.StoredSize;
    }

    public static async Task<HashedWriteResult> WriteStoredRawStreamToFileWithHashAsync(
        Stream source,
        long rawLength,
        string outputPath,
        AscfWriterOptions options,
        CancellationToken token)
    {
        ValidateHashOptions(options);
        var result = await WriteStoredRawStreamToFileInternalAsync(source, rawLength, outputPath, options, options.GetResultHashAlgorithms(), token)
            .ConfigureAwait(false);
        return new HashedWriteResult(GetResultHashes(result.RawHashes, options.GetResultHashAlgorithms()), result.RawSize, result.StoredSize);
    }

    private static async Task<(long RawSize, long StoredSize, AscfRawHashBytes RawHashes)> WriteStoredRawFileInternalAsync(
        string sourcePath,
        long sourceOffset,
        long rawLength,
        string outputPath,
        AscfWriterOptions options,
        AscfRawHashAlgorithms requiredHashAlgorithms,
        CancellationToken token)
    {
        ValidateRawSize(rawLength, options.MaxRawFileBytes);
        using var stagedFile = FileFormatPaths.CreateStagedFile(outputPath);

        var sourceInfo = new FileInfo(sourcePath);
        if (!sourceInfo.Exists)
        {
            throw new FileNotFoundException($"No raw source found at {sourcePath}.", sourcePath);
        }

        ValidateSourceRange(sourceOffset, rawLength, sourceInfo.Length);

        (long RawSize, long StoredSize, AscfRawHashBytes RawHashes) result;
        var source = FileFormatStreams.OpenSequentialReadAsync(sourcePath, options.BufferSize);
        await using (source.ConfigureAwait(false))
        {
            source.Position = sourceOffset;

            var output = stagedFile.OpenSequentialWrite(options.BufferSize);
            await using (output.ConfigureAwait(false))
            {
                using var hasher = CreateRawHasher(options.RawHashAlgorithms | requiredHashAlgorithms);
                var chunkCount = AscfFileFormat.GetChunkCount(rawLength, options.RawChunkSize);
                var streamId = GetStreamId(options);
                var writeOptions = new WriteOptions(options, null, null, null);
                await WriteHeaderAsync(output, rawLength, options.RawChunkSize, chunkCount, streamId, 0, writeOptions, token).ConfigureAwait(false);
                var entries = await WriteStoredRawChunksAsync(source, output, rawLength, chunkCount, options.RawChunkSize, hasher, token).ConfigureAwait(false);
                await WriteIndexAsync(output, entries, rawLength, output.Position, writeOptions, token).ConfigureAwait(false);
                var rawHashes = hasher?.FinalizeHashes() ?? AscfRawHashBytes.Empty;
                await RewriteHeaderAsync(
                        output,
                        rawLength,
                        options.RawChunkSize,
                        chunkCount,
                        streamId,
                        output.Length,
                        GetHeaderRawHashes(rawHashes, options),
                        token)
                    .ConfigureAwait(false);

                result = (rawLength, output.Length, rawHashes);
            }
        }

        stagedFile.Commit();
        return result;
    }

    private static async Task<(long RawSize, long StoredSize, AscfRawHashBytes RawHashes)> WriteStoredRawStreamToFileInternalAsync(
        Stream source,
        long rawLength,
        string outputPath,
        AscfWriterOptions options,
        AscfRawHashAlgorithms requiredHashAlgorithms,
        CancellationToken token)
    {
        ValidateRawSize(rawLength, options.MaxRawFileBytes);
        ValidateKnownStreamRawSize(source, rawLength);
        using var stagedFile = FileFormatPaths.CreateStagedFile(outputPath);

        (long RawSize, long StoredSize, AscfRawHashBytes RawHashes) result;
        var output = stagedFile.OpenSequentialWrite(options.BufferSize);
        await using (output.ConfigureAwait(false))
        {
            using var hasher = CreateRawHasher(options.RawHashAlgorithms | requiredHashAlgorithms);
            var chunkCount = AscfFileFormat.GetChunkCount(rawLength, options.RawChunkSize);
            var streamId = GetStreamId(options);
            var writeOptions = new WriteOptions(options, null, null, null);
            await WriteHeaderAsync(output, rawLength, options.RawChunkSize, chunkCount, streamId, 0, writeOptions, token).ConfigureAwait(false);
            var entries = await WriteStoredRawChunksAsync(source, output, rawLength, chunkCount, options.RawChunkSize, hasher, token).ConfigureAwait(false);
            await WriteIndexAsync(output, entries, rawLength, output.Position, writeOptions, token).ConfigureAwait(false);
            var rawHashes = hasher?.FinalizeHashes() ?? AscfRawHashBytes.Empty;
            await RewriteHeaderAsync(
                    output,
                    rawLength,
                    options.RawChunkSize,
                    chunkCount,
                    streamId,
                    output.Length,
                    GetHeaderRawHashes(rawHashes, options),
                    token)
                .ConfigureAwait(false);

            result = (rawLength, output.Length, rawHashes);
        }

        stagedFile.Commit();
        return result;
    }

    private static async Task<List<AscfChunkIndexEntry>> WriteStoredRawChunksAsync(
        Stream source,
        Stream output,
        long rawLength,
        int chunkCount,
        int rawChunkSize,
        AscfRawContentHasher? hasher,
        CancellationToken token)
    {
        var remaining = rawLength;
        var chunkHeader = new byte[AscfFileFormat.ChunkHeaderSize];
        byte[] chunkBuffer = rawLength == 0 ? [] : ArrayPool<byte>.Shared.Rent((int)Math.Min(rawLength, rawChunkSize));
        var chunkIndex = 0;
        long rawOffset = 0;
        long chunkOffset = AscfFileFormat.HeaderSize;
        var entries = new List<AscfChunkIndexEntry>(chunkCount);
        try
        {
            while (remaining > 0)
            {
                var chunkLength = checked((int)Math.Min(rawChunkSize, remaining));
                var entry = await WriteStoredRawChunkAsync(source, output, chunkBuffer, chunkHeader, chunkIndex, chunkCount, rawOffset, chunkOffset, chunkLength, hasher, token)
                    .ConfigureAwait(false);

                entries.Add(entry);
                remaining -= chunkLength;
                rawOffset += chunkLength;
                chunkOffset += AscfFileFormat.ChunkHeaderSize + chunkLength;
                chunkIndex++;
            }

            return entries;
        }
        finally
        {
            if (chunkBuffer.Length > 0)
                ArrayPool<byte>.Shared.Return(chunkBuffer);
        }
    }

    private static async Task<AscfChunkIndexEntry> WriteStoredRawChunkAsync(
        Stream source,
        Stream output,
        byte[] chunkBuffer,
        byte[] chunkHeader,
        int chunkIndex,
        int chunkCount,
        long rawOffset,
        long chunkOffset,
        int chunkLength,
        AscfRawContentHasher? hasher,
        CancellationToken token)
    {
        await source.ReadExactlyAsync(chunkBuffer.AsMemory(0, chunkLength), token).ConfigureAwait(false);
        var checksum = AscfChecksum.ComputeXxHash3(chunkBuffer.AsSpan(0, chunkLength));
        AscfChunkHeaderCodec.Write(
            chunkHeader,
            new AscfChunkHeader(
                chunkIndex,
                AscfFileFormat.MethodRaw,
                rawOffset,
                chunkLength,
                chunkLength,
                checksum,
                checksum,
                AscfChunkHeaderCodec.GetFlags(chunkIndex == chunkCount - 1)));

        await output.WriteAsync(chunkHeader.AsMemory(0, chunkHeader.Length), token).ConfigureAwait(false);
        hasher?.AppendData(chunkBuffer.AsSpan(0, chunkLength));
        await output.WriteAsync(chunkBuffer.AsMemory(0, chunkLength), token).ConfigureAwait(false);
        return new AscfChunkIndexEntry(
            chunkIndex,
            AscfFileFormat.MethodRaw,
            rawOffset,
            chunkOffset,
            chunkLength,
            chunkLength,
            checksum,
            checksum);
    }

    private static async Task<CompressedWriteResult> WriteCompressedChunksAsync(
        Stream source,
        Stream destination,
        AscfRawContentHasher? hasher,
        int? knownChunkCount,
        WriteOptions options,
        CancellationToken token)
    {
        var workerCount = options.Format.GetCompressionWorkerCount();
        if (knownChunkCount is { } chunkCount)
        {
            workerCount = Math.Clamp(chunkCount, 1, workerCount);
        }
        var output = new CompressedChunkOutput(destination, options, knownChunkCount);
        if (workerCount == 1)
        {
            await WriteCompressedChunksInlineAsync(source, output, hasher, options, token).ConfigureAwait(false);
            return output.Finish(hasher);
        }

        var maxUsefulCompressedLength = Lz4BlockCodec.MaxUsefulCompressedLength(options.Format.RawChunkSize);
        var pipelineChunkLimit = options.Format.GetCompressionPipelineChunkLimit(workerCount);
        var rawChunks = Channel.CreateBounded<RawChunk>(
            new BoundedChannelOptions(pipelineChunkLimit)
            {
                SingleReader = false,
                SingleWriter = true,
                FullMode = BoundedChannelFullMode.Wait
            });
        var encodedChunks = Channel.CreateBounded<EncodedChunkResult>(
            new BoundedChannelOptions(pipelineChunkLimit)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.Wait
            });
        using var pipelineSlots = new SemaphoreSlim(pipelineChunkLimit);
        using var pipelineCancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
        var pipelineToken = pipelineCancellation.Token;
        var producerTask = ReadRawChunksForCompressionAsync(source, rawChunks.Writer, pipelineSlots, hasher, options, pipelineToken);
        var workerTasks = StartCompressionWorkers(rawChunks.Reader, encodedChunks.Writer, pipelineSlots, workerCount, maxUsefulCompressedLength, pipelineToken);
        var completionTask = CompleteEncodedChunksWhenWorkersFinishAsync(rawChunks.Writer, encodedChunks.Writer, workerTasks);
        try
        {
            await WriteCompressedResultsAsync(output, encodedChunks.Reader, producerTask, pipelineSlots, pipelineToken)
                .ConfigureAwait(false);
            await completionTask.ConfigureAwait(false);
            return output.Finish(hasher);
        }
        catch
        {
            var cancellation = pipelineCancellation.CancelAsync();
            rawChunks.Writer.TryComplete();
            encodedChunks.Writer.TryComplete();
            await ObservePipelineTaskAsync(Task.WhenAll(cancellation, producerTask, completionTask)).ConfigureAwait(false);
            DisposeQueuedCompressionBuffers(rawChunks.Reader, encodedChunks.Reader, pipelineSlots);
            throw;
        }
    }

    private static async Task WriteCompressedChunksInlineAsync(
        Stream source,
        CompressedChunkOutput output,
        AscfRawContentHasher? hasher,
        WriteOptions options,
        CancellationToken token)
    {
        var maxUsefulCompressedLength = Lz4BlockCodec.MaxUsefulCompressedLength(options.Format.RawChunkSize);
        AscfChunkCompressor.EncodedChunk? pendingChunk = null;
        try
        {
            long rawSize = 0;
            while (true)
            {
                using var next = await ReadNextRawChunkAsync(source, 0, rawSize, hasher, options, token).ConfigureAwait(false);
                if (pendingChunk != null)
                {
                    await output.WriteAsync(pendingChunk, isFinal: next is null, token).ConfigureAwait(false);
                    pendingChunk.Dispose();
                    pendingChunk = null;
                }

                if (next is null)
                    return;

                rawSize += next.RawLength;
                pendingChunk = AscfChunkCompressor.Encode(next.TakeBuffer(), next.RawLength, maxUsefulCompressedLength);
            }
        }
        finally
        {
            pendingChunk?.Dispose();
        }
    }

    private static async Task<CompressedReadResult> ReadRawChunksForCompressionAsync(
        Stream source,
        ChannelWriter<RawChunk> rawChunks,
        SemaphoreSlim pipelineSlots,
        AscfRawContentHasher? hasher,
        WriteOptions options,
        CancellationToken token)
    {
        long rawSize = 0;
        var chunkIndex = 0;
        try
        {
            while (true)
            {
                await pipelineSlots.WaitAsync(token).ConfigureAwait(false);
                RawChunk? rawChunk = null;
                var queued = false;
                try
                {
                    rawChunk = await ReadNextRawChunkAsync(source, chunkIndex, rawSize, hasher, options, token).ConfigureAwait(false);
                    if (rawChunk == null)
                    {
                        rawChunks.TryComplete();
                        return new CompressedReadResult(rawSize, chunkIndex);
                    }

                    await rawChunks.WriteAsync(rawChunk, token).ConfigureAwait(false);
                    queued = true;
                    rawSize += rawChunk.RawLength;
                    chunkIndex++;
                }
                finally
                {
                    if (!queued)
                    {
                        rawChunk?.Dispose();
                        pipelineSlots.Release();
                    }
                }
            }
        }
        catch (Exception ex)
        {
            rawChunks.TryComplete(ex);
            throw;
        }
    }

    private static async Task<RawChunk?> ReadNextRawChunkAsync(
        Stream source,
        int chunkIndex,
        long currentRawSize,
        AscfRawContentHasher? hasher,
        WriteOptions options,
        CancellationToken token)
    {
        var knownRawSize = options.KnownRawSize;
        var readSize = knownRawSize is { } knownSize
            ? (int)Math.Min(options.Format.RawChunkSize, knownSize - currentRawSize)
            : options.Format.RawChunkSize;
        var readCapacity = Math.Max(1, readSize);
        byte[]? rawBuffer = ArrayPool<byte>.Shared.Rent(readCapacity);
        try
        {
            var read = await FileFormatStreamReader
                .ReadUpToAsync(source, rawBuffer.AsMemory(0, readCapacity), token)
                .ConfigureAwait(false);
            if (knownRawSize is { } expectedSize && read != readSize)
            {
                throw new InvalidDataException($".ascf source size changed while writing (expected {expectedSize}, read {currentRawSize + read} bytes).");
            }
            if (read == 0)
            {
                return null;
            }

            ValidateRawSize(currentRawSize + read, options.Format.MaxRawFileBytes);
            hasher?.AppendData(rawBuffer.AsSpan(0, read));
            var raw = new PooledBufferOwner(rawBuffer, read);
            rawBuffer = null;
            return new RawChunk(chunkIndex, raw);
        }
        finally
        {
            if (rawBuffer != null)
            {
                ArrayPool<byte>.Shared.Return(rawBuffer);
            }
        }
    }

    private static Task[] StartCompressionWorkers(
        ChannelReader<RawChunk> rawChunks,
        ChannelWriter<EncodedChunkResult> encodedChunks,
        SemaphoreSlim pipelineSlots,
        int workerCount,
        int maxUsefulCompressedLength,
        CancellationToken token)
    {
        var workers = new Task[workerCount];
        for (var i = 0; i < workers.Length; i++)
        {
            workers[i] = Task.Run(
                () => RunCompressionWorkerAsync(rawChunks, encodedChunks, pipelineSlots, maxUsefulCompressedLength, token),
                CancellationToken.None);
        }

        return workers;
    }

    private static async Task RunCompressionWorkerAsync(
        ChannelReader<RawChunk> rawChunks,
        ChannelWriter<EncodedChunkResult> encodedChunks,
        SemaphoreSlim pipelineSlots,
        int maxUsefulCompressedLength,
        CancellationToken token)
    {
        await foreach (var rawChunk in rawChunks.ReadAllAsync(token).ConfigureAwait(false))
        {
            AscfChunkCompressor.EncodedChunk? encodedChunk = null;
            var delivered = false;
            try
            {
                encodedChunk = AscfChunkCompressor.Encode(rawChunk.TakeBuffer(), rawChunk.RawLength, maxUsefulCompressedLength);
                await encodedChunks.WriteAsync(new EncodedChunkResult(rawChunk.ChunkIndex, encodedChunk), token).ConfigureAwait(false);
                delivered = true;
                encodedChunk = null;
            }
            finally
            {
                rawChunk.Dispose();
                encodedChunk?.Dispose();
                if (!delivered)
                {
                    pipelineSlots.Release();
                }
            }
        }
    }

    private static async Task CompleteEncodedChunksWhenWorkersFinishAsync(
        ChannelWriter<RawChunk> rawChunks,
        ChannelWriter<EncodedChunkResult> encodedChunks,
        Task[] workerTasks)
    {
        try
        {
            await Task.WhenAll(workerTasks).ConfigureAwait(false);
            encodedChunks.TryComplete();
        }
        catch (Exception ex)
        {
            rawChunks.TryComplete(ex);
            encodedChunks.TryComplete(ex);
            throw;
        }
    }

    private static async Task WriteCompressedResultsAsync(
        CompressedChunkOutput output,
        ChannelReader<EncodedChunkResult> encodedChunks,
        Task<CompressedReadResult> producerTask,
        SemaphoreSlim pipelineSlots,
        CancellationToken token)
    {
        var pendingChunks = new Dictionary<int, AscfChunkCompressor.EncodedChunk>();
        var highestCompletedChunkIndex = -1;
        try
        {
            await foreach (var result in encodedChunks.ReadAllAsync(token).ConfigureAwait(false))
            {
                highestCompletedChunkIndex = Math.Max(highestCompletedChunkIndex, result.ChunkIndex);
                try
                {
                    pendingChunks.Add(result.ChunkIndex, result.Chunk);
                }
                catch
                {
                    result.Chunk.Dispose();
                    pipelineSlots.Release();
                    throw;
                }

                int? chunkCount = output.KnownChunkCount ?? (producerTask.IsCompletedSuccessfully ? producerTask.Result.ChunkCount : null);
                await WriteReadyCompressedChunksAsync(output, pendingChunks, chunkCount, highestCompletedChunkIndex, pipelineSlots, token)
                    .ConfigureAwait(false);
            }

            var readResult = await producerTask.ConfigureAwait(false);
            await WriteReadyCompressedChunksAsync(output, pendingChunks, readResult.ChunkCount, highestCompletedChunkIndex, pipelineSlots, token)
                .ConfigureAwait(false);

            if (pendingChunks.Count != 0 || output.ChunkCount != readResult.ChunkCount || output.RawSize != readResult.RawSize)
            {
                throw new InvalidDataException(".ascf compression pipeline ended with missing chunks.");
            }
        }
        catch
        {
            foreach (var chunk in pendingChunks.Values)
            {
                chunk.Dispose();
                pipelineSlots.Release();
            }

            throw;
        }
    }

    private static async Task WriteReadyCompressedChunksAsync(
        CompressedChunkOutput output,
        Dictionary<int, AscfChunkCompressor.EncodedChunk> pendingChunks,
        int? totalChunkCount,
        int highestCompletedChunkIndex,
        SemaphoreSlim pipelineSlots,
        CancellationToken token)
    {
        while ((totalChunkCount.HasValue || highestCompletedChunkIndex > output.ChunkCount)
               && pendingChunks.Remove(output.ChunkCount, out var chunk))
        {
            try
            {
                using (chunk)
                {
                    var isFinal = totalChunkCount is { } count && output.ChunkCount == count - 1;
                    await output.WriteAsync(chunk, isFinal, token).ConfigureAwait(false);
                }
            }
            finally
            {
                pipelineSlots.Release();
            }
        }
    }

    private static void DisposeQueuedCompressionBuffers(ChannelReader<RawChunk> rawChunks,
        ChannelReader<EncodedChunkResult> encodedChunks, SemaphoreSlim pipelineSlots)
    {
        while (rawChunks.TryRead(out var rawChunk))
        {
            rawChunk.Dispose();
            pipelineSlots.Release();
        }

        while (encodedChunks.TryRead(out var result))
        {
            result.Chunk.Dispose();
            pipelineSlots.Release();
        }
    }

    private static async Task ObservePipelineTaskAsync(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch
        {
            // best effort cleanup after a failed write
        }
    }

    private static async Task WriteHeaderAsync(
        Stream destination,
        long rawSize,
        int rawChunkSize,
        int chunkCount,
        Guid streamId,
        long encodedSize,
        WriteOptions options,
        CancellationToken token)
    {
        var fileHeader = new byte[AscfFileFormat.HeaderSize];
        AscfFileHeaderCodec.Write(fileHeader, rawSize, rawChunkSize, chunkCount, streamId, encodedSize, AscfRawHashBytes.Empty);
        await WriteBytesAsync(destination, fileHeader.AsMemory(0, fileHeader.Length), options, token).ConfigureAwait(false);
    }

    private static async Task RewriteHeaderAsync(
        Stream destination,
        long rawSize,
        int rawChunkSize,
        int chunkCount,
        Guid streamId,
        long encodedSize,
        AscfRawHashBytes rawHashes,
        CancellationToken token)
    {
        destination.Position = 0;
        var fileHeader = new byte[AscfFileFormat.HeaderSize];
        AscfFileHeaderCodec.Write(fileHeader, rawSize, rawChunkSize, chunkCount, streamId, encodedSize, rawHashes);
        await destination.WriteAsync(fileHeader.AsMemory(0, fileHeader.Length), token).ConfigureAwait(false);
        destination.Position = destination.Length;
    }

    private static async Task TryRewriteHeaderAsync(
        Stream destination,
        long rawSize,
        int chunkCount,
        Guid streamId,
        AscfRawHashBytes rawHashes,
        WriteOptions options,
        CancellationToken token)
    {
        if (!destination.CanSeek || options.Transform != null)
        {
            return;
        }

        await RewriteHeaderAsync(destination, rawSize, options.Format.RawChunkSize, chunkCount, streamId, destination.Length, rawHashes, token).ConfigureAwait(false);
    }

    private static async Task WriteIndexAsync(
        Stream destination,
        List<AscfChunkIndexEntry> entries,
        long rawSize,
        long indexOffset,
        WriteOptions options,
        CancellationToken token)
    {
        var pageSize = FileFormatBuffers.GetIndexPageByteCount(entries.Count);
        var page = ArrayPool<byte>.Shared.Rent(pageSize);
        var indexChecksum = AscfChecksum.CreateIncrementalXxHash3();
        try
        {
            var used = 0;
            foreach (var entry in entries)
            {
                var slot = page.AsSpan(used, AscfFileFormat.IndexEntrySize);
                AscfChunkIndexCodec.WriteEntry(slot, entry);
                used += AscfFileFormat.IndexEntrySize;

                if (used == pageSize)
                {
                    indexChecksum.Append(page.AsSpan(0, used));
                    await WriteBytesAsync(destination, page.AsMemory(0, used), options, token).ConfigureAwait(false);
                    used = 0;
                }
            }

            if (used > 0)
            {
                indexChecksum.Append(page.AsSpan(0, used));
                await WriteBytesAsync(destination, page.AsMemory(0, used), options, token).ConfigureAwait(false);
            }

            var indexLength = checked((long)entries.Count * AscfFileFormat.IndexEntrySize);
            var footer = AscfChunkIndexCodec.WriteFooter(entries.Count, rawSize, indexOffset, indexLength, indexChecksum.GetCurrentHashAsUInt64());
            await WriteBytesAsync(destination, footer, options, token).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(page);
        }
    }

    private static AscfRawContentHasher? CreateRawHasher(AscfRawHashAlgorithms algorithms)
    {
        AscfRawHashAlgorithmFlags.ValidateSupported(algorithms, nameof(algorithms));
        return AscfRawContentHasher.Create(algorithms);
    }

    private static Guid GetStreamId(AscfWriterOptions options)
        => options.StreamId ?? Guid.NewGuid();

    internal static void ValidateHashOptions(AscfWriterOptions options)
    {
        options.Validate();
        if (options.GetResultHashAlgorithms() == AscfRawHashAlgorithms.None)
        {
            throw new ArgumentException("At least one result hash algorithm must be selected.", nameof(options));
        }
    }

    private static AscfRawHashBytes GetHeaderRawHashes(AscfRawHashBytes rawHashes, AscfWriterOptions options)
        => rawHashes.Filter(options.RawHashAlgorithms);

    private static AscfRawHashes GetResultHashes(AscfRawHashBytes rawHashes, AscfRawHashAlgorithms algorithms)
        => rawHashes.Filter(algorithms).ToPublic();

    private static void ValidateSeekableStreamRawSize(Stream source, WriteOptions options)
    {
        if (options.KnownRawSize is { } knownSize)
        {
            ValidateRawSize(knownSize, options.Format.MaxRawFileBytes);
            return;
        }
        if (!source.CanSeek)
        {
            return;
        }

        var rawSize = Math.Max(0, checked(source.Length - source.Position));
        ValidateRawSize(rawSize, options.Format.MaxRawFileBytes);
    }

    private static void ValidateKnownStreamRawSize(Stream source, long rawLength)
    {
        if (!source.CanSeek)
        {
            return;
        }

        var remaining = Math.Max(0, checked(source.Length - source.Position));
        if (remaining < rawLength)
        {
            throw new InvalidDataException($".ascf stored raw stream is shorter than declared ({remaining} < {rawLength} bytes).");
        }
    }

    private static async ValueTask WriteBytesAsync(Stream destination, ReadOnlyMemory<byte> buffer, WriteOptions options, CancellationToken token)
    {
        if (buffer.Length == 0)
        {
            return;
        }

        if (options.WaitForBytes != null)
        {
            await options.WaitForBytes(buffer.Length, token).ConfigureAwait(false);
        }

        if (options.Transform != null)
        {
            if (!MemoryMarshal.TryGetArray(buffer, out var segment) || segment.Array == null)
            {
                throw new InvalidOperationException(".ascf output transform requires array-backed buffers.");
            }

            options.Transform(segment.Array.AsSpan(segment.Offset, buffer.Length));
        }

        await destination.WriteAsync(buffer, token).ConfigureAwait(false);
    }

    private static void ValidateRawSize(long rawSize, long maxRawFileBytes)
    {
        if (rawSize < 0 || rawSize > maxRawFileBytes)
        {
            throw new InvalidDataException($".ascf raw size too large ({rawSize} bytes).");
        }
    }

    private static void ValidateSourceRange(long sourceOffset, long rawLength, long sourceLength)
    {
        if (sourceOffset < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(sourceOffset), sourceOffset, "Source offset must be non-negative.");
        }

        if (rawLength < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(rawLength), rawLength, "Raw length must be non-negative.");
        }

        if (sourceOffset > sourceLength)
        {
            throw new ArgumentOutOfRangeException(nameof(sourceOffset), sourceOffset, "Source offset exceeds source file length.");
        }

        if (rawLength > sourceLength - sourceOffset)
        {
            throw new ArgumentOutOfRangeException(nameof(rawLength), rawLength, "Source range exceeds source file length.");
        }
    }
}

using ASCF.Lz4;
using ASCF.Util;
using System.Buffers;

namespace ASCF;

public static partial class AscfFileReader
{
    public static Task<AscfFileMetadata> ReadPartialMetadataAsync(string path, CancellationToken token)
        => ReadPartialMetadataAsync(path, AscfReaderOptions.Default, token);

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

    public static Task<AscfResumeInfo> ReadResumeInfoAsync(string path, long encodedBytes, CancellationToken token)
        => ReadResumeInfoAsync(path, encodedBytes, AscfReaderOptions.Default, token);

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

    public static Task<AscfPartialValidationResult> ValidatePartialFileAsync(string path, CancellationToken token)
        => ValidatePartialFileAsync(path, AscfReaderOptions.Default, token);

    public static async Task<AscfPartialValidationResult> ValidatePartialFileAsync(string path, AscfReaderOptions options, CancellationToken token)
    {
        options.Validate();
        var input = FileFormatStreams.OpenSequentialReadAsync(path, options.BufferSize, FileShare.ReadWrite | FileShare.Delete);
        await using (input.ConfigureAwait(false))
            return await ValidatePartialFileCoreAsync(input, options, shouldValidateChunks: null, token).ConfigureAwait(false);
    }

    /// <summary> Validates an open ASCF file, with a header check before reading chunks. </summary>
    /// <remarks>
    /// The reader starts at offset zero, scans the bytes present at the start of validation, and leaves the stream open.
    /// If the header check returns false, the result records a valid header and zero validated bytes.
    /// </remarks>
    public static Task<AscfPartialValidationResult> ValidatePartialFileAsync(FileStream input, AscfReaderOptions options,
        Func<AscfFileMetadata, bool> shouldValidateChunks, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(shouldValidateChunks);
        options.Validate();
        return ValidatePartialFileCoreAsync(input, options, shouldValidateChunks, token);
    }

    private static async Task<AscfPartialValidationResult> ValidatePartialFileCoreAsync(FileStream input, AscfReaderOptions options,
        Func<AscfFileMetadata, bool>? shouldValidateChunks, CancellationToken token)
    {
        long length = input.Length;
        input.Position = 0;
        if (length < AscfFileFormat.HeaderSize)
            return default;

        var header = new byte[AscfFileFormat.HeaderSize];
        await input.ReadExactlyAsync(header.AsMemory(), token).ConfigureAwait(false);
        if (!AscfFileHeaderCodec.TryRead(header, options.MaxRawFileBytes, out var fileHeader))
            return new(false, false, true, 0, 0, 0);

        if (shouldValidateChunks is not null)
        {
            ValidateRequiredStoredHashes(fileHeader, options);
            if (!shouldValidateChunks(ToMetadata(fileHeader, length)))
                return new(true, false, false, 0, 0, 0);
        }

        if (PartialEncodedSizeExceeded(fileHeader, length))
            return new(true, false, true, 0, 0, length);

        return await ValidatePartialChunksAsync(input, fileHeader, length, token).ConfigureAwait(false);
    }

    private static bool PartialEncodedSizeExceeded(AscfFileHeader header, long partialLength)
        => header.EncodedSize != 0 && partialLength > header.EncodedSize;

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

    private static async Task<AscfPartialValidationResult> ValidatePartialChunksAsync(
        FileStream input,
        AscfFileHeader fileHeader,
        long length,
        CancellationToken token)
    {
        var chunkHeader = new byte[AscfFileFormat.ChunkHeaderSize];
        var chunkCapacity = (int)Math.Min(fileHeader.RawSize, fileHeader.RawChunkSize);
        byte[]? compressedBuffer = null;
        byte[]? rawBuffer = null;
        var possibleChunks = (length - AscfFileFormat.HeaderSize) / AscfFileFormat.ChunkHeaderSize;
        var entries = new List<AscfChunkIndexEntry>((int)Math.Min(fileHeader.ChunkCount, Math.Min(possibleChunks, 1024)));
        try
        {
            long rawSize = 0;
            long encodedOffset = AscfFileFormat.HeaderSize;
            for (var chunkIndex = 0; chunkIndex < fileHeader.ChunkCount; chunkIndex++)
            {
                if (length - input.Position < AscfFileFormat.ChunkHeaderSize)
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

                if (length - input.Position < chunk.StoredLength)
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
            if (length - input.Position < remainingIndexBytes)
            {
                return new AscfPartialValidationResult(true, false, false, entries.Count, rawSize, encodedOffset);
            }

            try
            {
                await ReadAndValidateIndexAsync(input, new(rawSize, encodedOffset, entries), transform: null, token)
                    .ConfigureAwait(false);
            }
            catch (InvalidDataException)
            {
                return new AscfPartialValidationResult(true, false, true, entries.Count, rawSize, encodedOffset);
            }

            var isCorrupt = input.Position != length || input.Length != length;
            var isMissingDeclaredBytes = fileHeader.EncodedSize != 0 && length < fileHeader.EncodedSize;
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
}

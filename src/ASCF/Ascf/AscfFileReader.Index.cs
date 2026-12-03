using ASCF.Util;
using System.Buffers;
using System.IO.Hashing;

namespace ASCF;

public static partial class AscfFileReader
{
    public static AscfChunkIndex ReadChunkIndex(string path)
        => ReadChunkIndex(path, AscfReaderOptions.Default);

    public static AscfChunkIndex ReadChunkIndex(string path, AscfReaderOptions options)
    {
        options.Validate();
        using var input = FileFormatStreams.OpenSequentialRead(path, options.BufferSize);

        var fileHeader = ReadHeader(input, options);
        return ReadChunkIndexFromEnd(input, fileHeader);
    }

    public static Task<AscfChunkIndex> ReadChunkIndexAsync(string path, CancellationToken token)
        => ReadChunkIndexAsync(path, AscfReaderOptions.Default, token);

    public static async Task<AscfChunkIndex> ReadChunkIndexAsync(string path, AscfReaderOptions options, CancellationToken token)
    {
        options.Validate();
        var input = FileFormatStreams.OpenSequentialReadAsync(path, options.BufferSize);
        await using (input.ConfigureAwait(false))
            return await ReadChunkIndexAsync(input, options, token).ConfigureAwait(false);
    }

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
        DecodedChunkResult decoded,
        AscfBufferTransform? transform,
        CancellationToken token,
        Stream? wireOutput = null)
    {
        var entries = decoded.Entries;
        if (transform is null && entries.Count < FileFormatBuffers.IndexEntriesPerPage)
        {
            var indexLength = entries.Count * AscfFileFormat.IndexEntrySize;
            var length = indexLength + AscfFileFormat.IndexFooterSize;
            var trailer = ArrayPool<byte>.Shared.Rent(length);
            try
            {
                await input.ReadExactlyAsync(trailer.AsMemory(0, length), token).ConfigureAwait(false);
                var index = trailer.AsSpan(0, indexLength);
                ValidateIndexEntriesPage(index, entries.Count, entries, 0);
                ValidateDecodedIndexFooter(trailer.AsSpan(indexLength, AscfFileFormat.IndexFooterSize), decoded,
                    AscfChecksum.ComputeXxHash3(index));
                if (wireOutput is not null)
                    await wireOutput.WriteAsync(trailer.AsMemory(0, length), token).ConfigureAwait(false);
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

                if (wireOutput is not null)
                    await wireOutput.WriteAsync(page.AsMemory(0, bytesThisPage), token).ConfigureAwait(false);

                entryIndex += entriesThisPage;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(page);
        }

        var footerBytes = new byte[AscfFileFormat.IndexFooterSize];
        await ReadTransformedBytesAsync(input, footerBytes, transform, token).ConfigureAwait(false);
        ValidateDecodedIndexFooter(footerBytes, decoded, indexChecksum.GetCurrentHashAsUInt64());
        if (wireOutput is not null)
            await wireOutput.WriteAsync(footerBytes, token).ConfigureAwait(false);
    }

    private static void ValidateDecodedIndexFooter(ReadOnlySpan<byte> bytes, DecodedChunkResult decoded, ulong checksum)
    {
        var footer = AscfChunkIndexCodec.ReadFooter(bytes, decoded.EncodedSize);
        ValidateIndexFooter(footer, decoded.Entries, decoded.RawSize, decoded.EncodedOffset);
        ValidateIndexChecksum(footer, checksum);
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
}

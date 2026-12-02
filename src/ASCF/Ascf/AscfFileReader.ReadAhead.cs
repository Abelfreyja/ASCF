using ASCF.Lz4;
using ASCF.Util;
using System.Buffers;
using System.Runtime.InteropServices;

namespace ASCF;

public static partial class AscfFileReader
{
    private static readonly SemaphoreSlim _readAheadSlots = new(2, 2);

    [StructLayout(LayoutKind.Auto)]
    private readonly record struct ReadAheadChunk(AscfChunkHeader Header, Task<PooledBufferOwner> Payload);

    private static async Task<DecodedChunkResult> DecodeReadyChunksWithReadAheadAsync(
        Stream input, Stream output, AscfRawContentHasher? hasher, AscfFileHeader header, byte[] chunkHeader,
        IAscfStreamDecodeScheduler scheduler, long? encodedLength, CancellationToken token)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var entries = new List<AscfChunkIndexEntry>(header.ChunkCount);
        long rawSize = 0;
        long encodedOffset = AscfFileFormat.HeaderSize;
        Task<ReadAheadChunk>? pending = ReadAheadChunkAsync(input, header, chunkHeader, scheduler, encodedLength,
            0, rawSize, encodedOffset, stop.Token);
        Task<PooledBufferOwner>? payload = null;
        try
        {
            for (var index = 0; index < header.ChunkCount; index++)
            {
                var chunk = await pending!.ConfigureAwait(false);
                pending = null;
                payload = chunk.Payload;
                entries.Add(ToIndexEntry(chunk.Header, encodedOffset));
                rawSize += chunk.Header.RawLength;
                encodedOffset += AscfFileFormat.ChunkHeaderSize + chunk.Header.StoredLength;

                if (index + 1 < header.ChunkCount)
                {
                    pending = ReadAheadChunkAsync(input, header, chunkHeader, scheduler, encodedLength,
                        index + 1, rawSize, encodedOffset, stop.Token);
                }

                using var raw = await payload.ConfigureAwait(false);
                payload = null;
                hasher?.AppendData(raw.ReadOnlyMemory.Span);
                await output.WriteAsync(raw.ReadOnlyMemory, stop.Token).ConfigureAwait(false);
            }

            if (rawSize != header.RawSize)
                throw new InvalidDataException(".ascf decoded raw size did not match the header.");

            return new DecodedChunkResult(rawSize, encodedOffset, entries);
        }
        catch
        {
            await stop.CancelAsync().ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            await DisposeReadAheadPayloadAsync(payload).ConfigureAwait(false);
            if (pending is not null)
            {
                try
                {
                    var outstanding = await pending.ConfigureAwait(false);
                    await DisposeReadAheadPayloadAsync(outstanding.Payload).ConfigureAwait(false);
                }
                catch
                {
                    // preserve the error from the chunk that the caller was consuming
                }
            }
            throw;
        }
    }

    private static async Task<ReadAheadChunk> ReadAheadChunkAsync(Stream input, AscfFileHeader header, byte[] chunkHeader,
        IAscfStreamDecodeScheduler scheduler, long? encodedLength, int index, long rawOffset, long encodedOffset,
        CancellationToken token)
    {
        var payloadOffset = checked(encodedOffset + AscfFileFormat.ChunkHeaderSize);
        await WaitForDecodeBytesAsync(scheduler, payloadOffset, encodedLength, token).ConfigureAwait(false);
        await input.ReadExactlyAsync(chunkHeader.AsMemory(), token).ConfigureAwait(false);
        var chunk = AscfChunkHeaderCodec.Read(chunkHeader, header, index, rawOffset);
        await WaitForDecodeBytesAsync(scheduler, checked(payloadOffset + chunk.StoredLength), encodedLength, token)
            .ConfigureAwait(false);

        var storedPool = scheduler.GetScratchPool(chunk.StoredLength);
        var stored = storedPool.Rent(chunk.StoredLength);
        try
        {
            await input.ReadExactlyAsync(stored.AsMemory(0, chunk.StoredLength), token).ConfigureAwait(false);
        }
        catch
        {
            storedPool.Return(stored);
            throw;
        }

        return new ReadAheadChunk(chunk, DecodeReadAheadPayloadAsync(chunk, stored, storedPool, scheduler, token));
    }

    private static async Task<PooledBufferOwner> DecodeReadAheadPayloadAsync(AscfChunkHeader chunk, byte[] stored,
        ArrayPool<byte> storedPool, IAscfStreamDecodeScheduler scheduler, CancellationToken token)
    {
        PooledBufferOwner? decoded = null;
        byte[]? storedToReturn = stored;
        try
        {
            var lease = await scheduler.AcquireAsync(token).ConfigureAwait(false);
            await using (lease.ConfigureAwait(false))
            {
                token.ThrowIfCancellationRequested();
                ValidateStoredChecksumAndRawIfStoredRaw(chunk, stored.AsSpan(0, chunk.StoredLength));
                if (chunk.StoresRaw)
                {
                    decoded = new PooledBufferOwner(stored, chunk.StoredLength, pool: storedPool);
                    storedToReturn = null;
                }
                else
                {
                    var rawPool = scheduler.GetScratchPool(chunk.RawLength);
                    var buffer = rawPool.Rent(chunk.RawLength);
                    decoded = new PooledBufferOwner(buffer, chunk.RawLength, pool: rawPool);
                    var raw = buffer.AsSpan(0, chunk.RawLength);
                    Lz4BlockCodec.Decode(stored.AsSpan(0, chunk.StoredLength), raw, chunk.RawLength);
                    ValidateRawChecksum(chunk, raw);
                }
            }
            return decoded;
        }
        catch
        {
            decoded?.Dispose();
            throw;
        }
        finally
        {
            if (storedToReturn is not null)
                storedPool.Return(storedToReturn);
        }
    }

    private static async ValueTask DisposeReadAheadPayloadAsync(Task<PooledBufferOwner>? payload)
    {
        if (payload is null)
            return;
        try
        {
            (await payload.ConfigureAwait(false)).Dispose();
        }
        catch
        {
            // observe any error from the abandoned decode
        }
    }
}

extern alias NativeBlake3;
using Blake3;
using System.Security.Cryptography;
using NativeHasher = NativeBlake3::Blake3.Hasher;

namespace ASCF;

/// <summary> Computes SHA-1, BLAKE3, or both over the same sequence of raw bytes. </summary>
/// <remarks> Each instance owns its hash state and is not thread safe. </remarks>
public sealed class AscfRawContentHasher : IDisposable
{
    private readonly IncrementalHash? _sha1;
    private readonly Hasher? _blake3;
    private NativeHasher? _nativeBlake3;
    private bool _disposed;

    /// <summary> Creates an incremental hasher for the selected algorithms. </summary>
    /// <param name="algorithms"> One or both supported algorithms. </param>
    /// <param name="preferNativeBlake3"> Use native BLAKE3 when available. </param>
    public AscfRawContentHasher(AscfRawHashAlgorithms algorithms, bool preferNativeBlake3 = false)
    {
        AscfRawHashAlgorithmFlags.ValidateSupported(algorithms, nameof(algorithms));
        if (algorithms == AscfRawHashAlgorithms.None)
            throw new ArgumentOutOfRangeException(nameof(algorithms), algorithms, "Select at least one raw hash algorithm.");

        _sha1 = AscfRawHashAlgorithmFlags.Has(algorithms, AscfRawHashAlgorithms.Sha1)
            ? IncrementalHash.CreateHash(HashAlgorithmName.SHA1)
            : null;
        if (AscfRawHashAlgorithmFlags.Has(algorithms, AscfRawHashAlgorithms.Blake3))
        {
            if (preferNativeBlake3)
                _nativeBlake3 = AscfNativeBlake3.TryCreate();
            if (_nativeBlake3 is null)
                _blake3 = AscfBlake3.CreateHasher();
        }
    }

    internal static AscfRawContentHasher? Create(AscfRawHashAlgorithms algorithms, bool preferNativeBlake3 = false)
        => algorithms == AscfRawHashAlgorithms.None ? null : new AscfRawContentHasher(algorithms, preferNativeBlake3);

    /// <summary> Adds raw bytes to each selected hash in the order received. </summary>
    public void AppendData(ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _sha1?.AppendData(data);
        if (_nativeBlake3 is { } native)
            native.Update(data);
        else
            _blake3?.Update(data);
    }

    /// <summary> Writes the current digest without resetting the hash state. </summary>
    /// <param name="algorithm"> One of the selected algorithms. </param>
    /// <param name="destination"> A span of exactly 20 bytes for SHA-1 or 32 bytes for BLAKE3. </param>
    public void GetCurrentHash(AscfRawHashAlgorithms algorithm, Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        switch (algorithm)
        {
            case AscfRawHashAlgorithms.Sha1 when _sha1 is not null:
                if (destination.Length != AscfFileFormat.Sha1HashSize)
                    throw new ArgumentException("The SHA-1 destination must have 20 bytes.", nameof(destination));
                if (!_sha1.TryGetCurrentHash(destination, out int written) || written != destination.Length)
                    throw new CryptographicException("SHA-1 hash finalization failed.");
                break;
            case AscfRawHashAlgorithms.Blake3 when _nativeBlake3 is not null || _blake3 is not null:
                if (destination.Length != AscfFileFormat.Blake3HashSize)
                    throw new ArgumentException("The BLAKE3 destination must have 32 bytes.", nameof(destination));
                WriteBlake3(destination);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Select one enabled raw hash algorithm.");
        }
    }

    internal AscfRawHashBytes FinalizeHashes()
    {
        var hashes = AscfRawHashBytes.Empty;
        if (_sha1 != null)
        {
            Span<byte> sha1 = stackalloc byte[AscfFileFormat.Sha1HashSize];
            if (!_sha1.TryGetHashAndReset(sha1, out var bytesWritten) || bytesWritten != AscfFileFormat.Sha1HashSize)
            {
                throw new InvalidOperationException("SHA-1 hash finalization failed.");
            }

            hashes = hashes.WithSha1(sha1);
        }

        if (_nativeBlake3 is not null || _blake3 is not null)
        {
            Span<byte> blake3 = stackalloc byte[AscfFileFormat.Blake3HashSize];
            WriteBlake3(blake3);
            hashes = hashes.WithBlake3(blake3);
        }

        return hashes;
    }

    private void WriteBlake3(Span<byte> destination)
    {
        if (_nativeBlake3 is { } native)
            native.Finalize(destination);
        else
            _blake3!.Finalize(destination);
    }

    /// <summary> Releases the hash state. </summary>
    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        _sha1?.Dispose();
        _blake3?.Dispose();
        var native = _nativeBlake3;
        _nativeBlake3 = null;
        native?.Dispose();
    }
}

extern alias NativeBlake3;
using Blake3;
using System.Security.Cryptography;
using NativeHasher = NativeBlake3::Blake3.Hasher;

namespace ASCF;

internal sealed class AscfRawContentHasher : IDisposable
{
    private readonly IncrementalHash? _sha1;
    private readonly Hasher? _blake3;
    private NativeHasher? _nativeBlake3;

    private AscfRawContentHasher(AscfRawHashAlgorithms algorithms, bool preferNativeBlake3)
    {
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

    public static AscfRawContentHasher? Create(AscfRawHashAlgorithms algorithms, bool preferNativeBlake3 = false)
        => algorithms == AscfRawHashAlgorithms.None ? null : new AscfRawContentHasher(algorithms, preferNativeBlake3);

    public void AppendData(ReadOnlySpan<byte> data)
    {
        _sha1?.AppendData(data);
        if (_nativeBlake3 is { } native)
            native.Update(data);
        else
            _blake3?.Update(data);
    }

    public AscfRawHashBytes FinalizeHashes()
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
            if (_nativeBlake3 is { } native)
                native.Finalize(blake3);
            else
                _blake3!.Finalize(blake3);
            hashes = hashes.WithBlake3(blake3);
        }

        return hashes;
    }

    public void Dispose()
    {
        _sha1?.Dispose();
        _blake3?.Dispose();
        var native = _nativeBlake3;
        _nativeBlake3 = null;
        native?.Dispose();
    }
}

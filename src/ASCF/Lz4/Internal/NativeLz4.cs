using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;

namespace ASCF.Lz4;

internal static unsafe class NativeLz4
{
    private static readonly LibraryHandle? _library = LoadLibrary();

    internal static bool IsAvailable => _library is not null;

    internal static int EncodeHigh(ReadOnlySpan<byte> raw, Span<byte> destination)
    {
        fixed (byte* source = raw)
        fixed (byte* output = destination)
        {
            return _library!.EncodeHigh(source, output, raw.Length, destination.Length, 8);
        }
    }

    internal static int EncodeFast(ReadOnlySpan<byte> raw, Span<byte> destination)
    {
        fixed (byte* source = raw)
        fixed (byte* output = destination)
        {
            return _library!.EncodeFast(source, output, raw.Length, destination.Length);
        }
    }

    internal static int Decode(ReadOnlySpan<byte> stored, Span<byte> raw)
    {
        fixed (byte* source = stored)
        fixed (byte* output = raw)
        {
            return _library!.Decode(source, output, stored.Length, raw.Length);
        }
    }

    private static LibraryHandle? LoadLibrary()
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64)
            return null;
        if (OperatingSystem.IsWindows())
            return new LibraryHandle("ascf_lz4_v1_10_0.dll");
        return OperatingSystem.IsLinux() && RuntimeInformation.RuntimeIdentifier is not "linux-musl-x64"
            ? new LibraryHandle("libascf_lz4_v1_10_0.so")
            : null;
    }

    private sealed class LibraryHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public readonly delegate* unmanaged[Cdecl]<byte*, byte*, int, int, int, int> EncodeHigh;
        public readonly delegate* unmanaged[Cdecl]<byte*, byte*, int, int, int> EncodeFast;
        public readonly delegate* unmanaged[Cdecl]<byte*, byte*, int, int, int> Decode;

        public LibraryHandle(string name) : base(ownsHandle: true)
        {
            SetHandle(NativeLibrary.Load(name, typeof(NativeLz4).Assembly, DllImportSearchPath.AssemblyDirectory));
            try
            {
                var getVersion = (delegate* unmanaged[Cdecl]<int>)NativeLibrary.GetExport(handle, "LZ4_versionNumber");
                if (getVersion() != 11000)
                    throw new InvalidOperationException("The bundled ASCF LZ4 library must be version 1.10.0.");

                EncodeHigh = (delegate* unmanaged[Cdecl]<byte*, byte*, int, int, int, int>)NativeLibrary.GetExport(handle, "LZ4_compress_HC");
                EncodeFast = (delegate* unmanaged[Cdecl]<byte*, byte*, int, int, int>)NativeLibrary.GetExport(handle, "LZ4_compress_default");
                Decode = (delegate* unmanaged[Cdecl]<byte*, byte*, int, int, int>)NativeLibrary.GetExport(handle, "LZ4_decompress_safe");
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        protected override bool ReleaseHandle()
        {
            NativeLibrary.Free(handle);
            return true;
        }
    }
}

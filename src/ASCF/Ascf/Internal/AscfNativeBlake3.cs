extern alias NativeBlake3;

using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using NativeHasher = NativeBlake3::Blake3.Hasher;

namespace ASCF;

internal static class AscfNativeBlake3
{
    private const string LibraryName = "blake3_dotnet";
    private static readonly Lazy<LibraryHandle?> Library = new(LoadLibrary);
    private static bool _unavailable;

    public static NativeHasher? TryCreate()
    {
        if (Volatile.Read(ref _unavailable))
        {
            return null;
        }

        try
        {
            return Library.Value is null ? null : NativeHasher.New();
        }
        catch (Exception exception) when (exception is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            Volatile.Write(ref _unavailable, true);
            return null;
        }
    }

    private static LibraryHandle? LoadLibrary()
    {
        var assembly = typeof(NativeHasher).Assembly;
        if (!NativeLibrary.TryLoad(LibraryName, assembly, null, out var module))
            return null;

        var library = new LibraryHandle(module);
        try
        {
            NativeLibrary.SetDllImportResolver(assembly,
                (name, _, _) => string.Equals(name, LibraryName, StringComparison.Ordinal) ? library.DangerousGetHandle() : IntPtr.Zero);
            return library;
        }
        catch (InvalidOperationException)
        {
            library.Dispose();
            return null;
        }
    }

    private sealed class LibraryHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public LibraryHandle(IntPtr module) : base(ownsHandle: true)
            => SetHandle(module);

        protected override bool ReleaseHandle()
        {
            NativeLibrary.Free(handle);
            return true;
        }
    }
}

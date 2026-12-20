using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Pspkt.Certification.ProcessContainment.Interop;

namespace Pspkt.Certification.ProcessContainment.Streams
{
    internal sealed class ContainedOutputPipe
    {
        private const int MaximumRetainedBytes = 65536;
        private const int ReadChunkBytes = 4096;
        private readonly MemoryStream _retained = new MemoryStream();
        private readonly byte[] _buffer = new byte[ReadChunkBytes];

        private ContainedOutputPipe(ContainedKernelHandle reader, ContainedKernelHandle writer)
        {
            Reader = reader;
            Writer = writer;
        }

        internal ContainedKernelHandle Reader { get; private set; }
        internal ContainedKernelHandle Writer { get; private set; }
        internal ulong ObservedBytes { get; private set; }
        internal bool Eof { get; private set; }
        internal bool Overflowed { get; private set; }
        internal long? EofQpc { get; private set; }

        internal static ContainedOutputPipe Create()
        {
            ContainedNativeMethods.SecurityAttributes attributes = new ContainedNativeMethods.SecurityAttributes();
            attributes.Length = (uint)Marshal.SizeOf(typeof(ContainedNativeMethods.SecurityAttributes));
            IntPtr read = IntPtr.Zero;
            IntPtr write = IntPtr.Zero;
            if (!ContainedNativeMethods.CreatePipe(out read, out write, ref attributes, 0))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "The anonymous output pipe could not be created.");
            }
            return new ContainedOutputPipe(new ContainedKernelHandle(read), new ContainedKernelHandle(write));
        }

        internal bool PumpOnce()
        {
            if (Eof)
            {
                return false;
            }
            uint available;
            if (!ContainedNativeMethods.PeekNamedPipe(Reader.DangerousGetHandle(), IntPtr.Zero, 0, IntPtr.Zero, out available, IntPtr.Zero))
            {
                int error = Marshal.GetLastWin32Error();
                if (IsBrokenPipeError(error))
                {
                    Eof = true;
                    EofQpc = System.Diagnostics.Stopwatch.GetTimestamp();
                    return true;
                }
                throw new Win32Exception(error, "PeekNamedPipe failed before stream EOF.");
            }
            if (available == 0)
            {
                return false;
            }
            uint count = Math.Min(available, ReadChunkBytes);
            uint read;
            if (!ContainedNativeMethods.ReadFile(Reader.DangerousGetHandle(), _buffer, count, out read, IntPtr.Zero))
            {
                int error = Marshal.GetLastWin32Error();
                if (IsBrokenPipeError(error))
                {
                    Eof = true;
                    EofQpc = System.Diagnostics.Stopwatch.GetTimestamp();
                    return true;
                }
                throw new Win32Exception(error, "ReadFile failed before stream EOF.");
            }
            if (read == 0)
            {
                throw new IOException("An available output pipe returned zero bytes without EOF.");
            }
            Retain(_buffer, (int)read);
            return true;
        }

        internal static bool IsBrokenPipeError(int nativeError)
        {
            return nativeError == ContainedNativeMethods.ErrorBrokenPipe;
        }

        internal void Retain(byte[] bytes, int count)
        {
            if (bytes == null || count < 0 || count > bytes.Length)
            {
                throw new ArgumentOutOfRangeException("count", "The observed pipe chunk is invalid.");
            }
            ObservedBytes += (uint)count;
            int space = MaximumRetainedBytes - (int)_retained.Length;
            if (count > space)
            {
                Overflowed = true;
            }
            _retained.Write(bytes, 0, Math.Min(count, space));
        }

        internal byte[] Snapshot()
        {
            return _retained.ToArray();
        }
    }
}

using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Pspkt.Certification.ProcessContainment.Interop
{
    internal sealed class ContainedKernelHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        internal ContainedKernelHandle(IntPtr rawHandle)
            : base(true)
        {
            SetHandle(rawHandle);
        }

        internal bool CloseChecked(out int nativeError)
        {
            nativeError = 0;
            if (IsClosed)
            {
                return true;
            }
            if (IsInvalid)
            {
                SetHandleAsInvalid();
                return true;
            }
            if (!ContainedNativeMethods.CloseHandle(handle))
            {
                nativeError = Marshal.GetLastWin32Error();
                return false;
            }
            SetHandleAsInvalid();
            return true;
        }

        protected override bool ReleaseHandle()
        {
            return ContainedNativeMethods.CloseHandle(handle);
        }
    }
}

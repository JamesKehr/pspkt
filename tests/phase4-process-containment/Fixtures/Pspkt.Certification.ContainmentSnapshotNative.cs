using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Collections.Generic;

namespace Pspkt.Certification.ProcessContainment.Qualification
{
    public static class ContainmentSnapshotNative
    {
        private const int ProcessInformationClass = 0;
        private const int ProcessInformationSize = 704;
        private const int ProcessIdOffset = 28;
        private const int ParentProcessIdOffset = 32;
        private static readonly List<IntPtr> s_unretiredSnapshots = new List<IntPtr>();

        public static int UnretiredSnapshotCount
        {
            get { lock (s_unretiredSnapshots) { return s_unretiredSnapshots.Count; } }
        }

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint PssCaptureSnapshot(IntPtr processHandle, uint captureFlags,
            uint threadContextFlags, out IntPtr snapshotHandle);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint PssFreeSnapshot(IntPtr processHandle, IntPtr snapshotHandle);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint PssQuerySnapshot(IntPtr snapshotHandle, int informationClass,
            IntPtr buffer, uint bufferLength);

        public static uint RequireParentProcessId(IntPtr heldProcess, uint expectedProcessId, uint expectedParentId)
        {
            if (heldProcess == IntPtr.Zero || heldProcess == new IntPtr(-1) ||
                expectedProcessId == 0 || expectedParentId == 0)
            {
                throw new InvalidDataException("Snapshot.InvalidHeldGeneration");
            }
            uint parent = ReadParentProcessId(heldProcess, expectedProcessId);
            if (parent != expectedParentId)
            {
                throw new InvalidDataException("Snapshot.ParentGenerationMismatch");
            }
            return parent;
        }

        public static uint ReadParentProcessId(IntPtr heldProcess, uint expectedProcessId)
        {
            if (IntPtr.Size != 8 || heldProcess == IntPtr.Zero ||
                heldProcess == new IntPtr(-1) || expectedProcessId == 0)
            {
                throw new InvalidDataException("Snapshot.InvalidHeldGeneration");
            }
            IntPtr snapshot = IntPtr.Zero;
            IntPtr information = IntPtr.Zero;
            Exception failure = null;
            uint parent = 0;
            try
            {
                uint captureError = PssCaptureSnapshot(heldProcess, 0, 0, out snapshot);
                if (captureError != 0 || snapshot == IntPtr.Zero)
                {
                    throw new Win32Exception((int)captureError, "PssCaptureSnapshot(PSS_CAPTURE_NONE) failed.");
                }
                information = Marshal.AllocHGlobal(ProcessInformationSize);
                for (int offset = 0; offset < ProcessInformationSize; offset += 4)
                {
                    Marshal.WriteInt32(information, offset, 0);
                }
                uint queryError = PssQuerySnapshot(snapshot, ProcessInformationClass,
                    information, ProcessInformationSize);
                if (queryError != 0)
                {
                    throw new Win32Exception((int)queryError, "PssQuerySnapshot(PROCESS_INFORMATION) failed.");
                }
                uint processId = unchecked((uint)Marshal.ReadInt32(information, ProcessIdOffset));
                parent = unchecked((uint)Marshal.ReadInt32(information, ParentProcessIdOffset));
                if (processId != expectedProcessId || parent == 0)
                {
                    throw new InvalidDataException("Snapshot.ParentGenerationMismatch");
                }
            }
            catch (Exception exception)
            {
                failure = exception;
            }
            finally
            {
                if (information != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(information);
                }
                if (snapshot != IntPtr.Zero)
                {
                    uint freeError = PssFreeSnapshot(GetCurrentProcess(), snapshot);
                    if (freeError != 0)
                    {
                        lock (s_unretiredSnapshots) { s_unretiredSnapshots.Add(snapshot); }
                        Win32Exception cleanupFailure = new Win32Exception((int)freeError, "PssFreeSnapshot failed; the probe is not retired.");
                        failure = failure == null ? (Exception)cleanupFailure :
                            new AggregateException("The PSS parent observation and snapshot retirement both failed.", failure, cleanupFailure);
                    }
                }
            }
            if (failure != null)
            {
                throw failure;
            }
            return parent;
        }
    }
}

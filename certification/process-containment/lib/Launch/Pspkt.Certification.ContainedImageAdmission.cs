using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Pspkt.Certification.ProcessContainment.Interop;

namespace Pspkt.Certification.ProcessContainment.Launch
{
    internal sealed class ContainedImageAdmission
    {
        internal const int MaximumMappingRegions = 4096;

        internal sealed class AdmissionFailure : IOException
        {
            internal AdmissionFailure(string reason, string message)
                : base(message)
            {
                Reason = reason;
            }

            internal string Reason { get; private set; }
        }

        private readonly ContainedKernelHandle _handle;
        private readonly string _expectedDigest;
        private readonly string _expectedIdentity;
        private readonly string _path;

        private ContainedImageAdmission(ContainedKernelHandle handle, string path, string expectedDigest, string expectedIdentity)
        {
            _handle = handle;
            _path = path;
            _expectedDigest = expectedDigest;
            _expectedIdentity = expectedIdentity;
        }

        internal string Identity { get; private set; }
        internal string Sha256 { get; private set; }

        internal static ContainedImageAdmission Open(string path, string expectedSha256, string expectedIdentity)
        {
            RequirePlainPath(path, false);
            IntPtr raw = ContainedNativeMethods.CreateFileW(path, ContainedNativeMethods.GenericRead,
                ContainedNativeMethods.FileShareRead, IntPtr.Zero, ContainedNativeMethods.OpenExisting, 0, IntPtr.Zero);
            if (raw == IntPtr.Zero || raw == new IntPtr(-1))
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "The admitted file could not be opened without write or delete sharing.");
            }
            return new ContainedImageAdmission(new ContainedKernelHandle(raw), path, expectedSha256, expectedIdentity);
        }

        internal void Revalidate(long deadline, CancellationToken cancellationToken)
        {
            CheckBudget(deadline, cancellationToken);
            RequirePlainPath(_path, false);
            IntPtr raw = _handle.DangerousGetHandle();
            if (!string.Equals(GetFinalPath(raw), @"\\?\" + _path, StringComparison.OrdinalIgnoreCase))
            {
                throw new AdmissionFailure("PathRejected", "A retained file changed its final path before creation.");
            }
            string identity = GetIdentity(raw);
            if ((_expectedIdentity != null && !string.Equals(identity, _expectedIdentity, StringComparison.Ordinal)) ||
                (Identity != null && !string.Equals(identity, Identity, StringComparison.Ordinal)))
            {
                throw new AdmissionFailure(_expectedIdentity == null ? "ScriptPinMismatch" :
                    "ExecutableIdentityMismatch", "A retained file changed its admitted file identity.");
            }
            long position;
            if (!ContainedNativeMethods.SetFilePointerEx(raw, 0, out position, 0))
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "The admitted file could not be rewound for hashing.");
            }
            if (position != 0)
            {
                throw new InvalidDataException("The admitted file rewind returned a nonzero offset.");
            }
            string digest;
            using (SHA256 algorithm = SHA256.Create())
            {
                byte[] buffer = new byte[65536];
                while (true)
                {
                    CheckBudget(deadline, cancellationToken);
                    uint read;
                    if (!ContainedNativeMethods.ReadFile(raw, buffer, (uint)buffer.Length, out read, IntPtr.Zero))
                    {
                        throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Reading the admitted file failed.");
                    }
                    if (read == 0) { break; }
                    algorithm.TransformBlock(buffer, 0, (int)read, buffer, 0);
                }
                algorithm.TransformFinalBlock(new byte[0], 0, 0);
                digest = BitConverter.ToString(algorithm.Hash).Replace("-", "").ToLowerInvariant();
            }
            CheckBudget(deadline, cancellationToken);
            if (!string.Equals(digest, _expectedDigest, StringComparison.Ordinal))
            {
                throw new AdmissionFailure(_expectedIdentity == null ? "ScriptPinMismatch" :
                    "ExecutablePinMismatch", "The retained file bytes differ from their admitted SHA-256.");
            }
            if (!ContainedNativeMethods.SetFilePointerEx(raw, 0, out position, 0))
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "The admitted file could not be rewound after hashing.");
            }
            if (position != 0)
            {
                throw new InvalidDataException("The admitted file rewind returned a nonzero offset.");
            }
            Identity = identity;
            Sha256 = digest;
        }

        internal bool CloseChecked(out int nativeError)
        {
            return _handle.CloseChecked(out nativeError);
        }

        internal bool IsClosed
        {
            get { return _handle.IsClosed; }
        }

        private static void CheckBudget(long deadline, CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException("Admitted file hashing was cancelled.");
            }
            if (Stopwatch.GetTimestamp() >= deadline)
            {
                throw new TimeoutException("Admitted file hashing exceeded the execution deadline.");
            }
        }

        internal static string GetIdentity(IntPtr handle)
        {
            ContainedNativeMethods.FileIdInformation information;
            if (!ContainedNativeMethods.GetFileInformationByHandleEx(handle, ContainedNativeMethods.FileIdInfoClass,
                out information, (uint)Marshal.SizeOf(typeof(ContainedNativeMethods.FileIdInformation))))
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "FILE_ID_INFO could not be read.");
            }
            if (information.FileId == null || information.FileId.Length != 16)
            {
                throw new InvalidDataException("FILE_ID_INFO did not contain a complete 128-bit file identity.");
            }
            StringBuilder buffer = new StringBuilder(information.VolumeSerialNumber.ToString(CultureInfo.InvariantCulture));
            buffer.Append(':');
            foreach (byte value in information.FileId)
            {
                buffer.Append(value.ToString("x2", CultureInfo.InvariantCulture));
            }
            return buffer.ToString();
        }

        internal static void RequireUniqueMappedIdentity(string expectedIdentity, IList<string> mappedIdentities, bool scanComplete)
        {
            if (!scanComplete || string.IsNullOrEmpty(expectedIdentity) || mappedIdentities == null ||
                mappedIdentities.Count > MaximumMappingRegions)
            {
                throw new InvalidDataException("The suspended image mapping scan was incomplete.");
            }
            int matches = 0;
            foreach (string identity in mappedIdentities)
            {
                if (string.IsNullOrEmpty(identity))
                {
                    throw new InvalidDataException("A mapped image lacks a complete file identity.");
                }
                if (string.Equals(identity, expectedIdentity, StringComparison.Ordinal))
                {
                    matches++;
                }
            }
            if (matches != 1)
            {
                throw new InvalidDataException("The suspended root did not have exactly one admitted image mapping.");
            }
        }

        internal static bool RequireMappingQueryCompletion(IntPtr queryLength, int nativeError)
        {
            if (queryLength != IntPtr.Zero)
            {
                return false;
            }
            if (nativeError != 87)
            {
                throw new Win32Exception(nativeError, "VirtualQueryEx failed before the complete image scan.");
            }
            return true;
        }

        internal static void RequireMappedName(string devicePath, uint copiedCharacters, int bufferCapacity, int nativeError)
        {
            if (copiedCharacters == 0)
            {
                throw new Win32Exception(nativeError, "GetMappedFileNameW could not observe a mapped image.");
            }
            if (copiedCharacters >= bufferCapacity || devicePath == null ||
                devicePath.Length != copiedCharacters ||
                devicePath.IndexOf('\0') >= 0 ||
                !devicePath.StartsWith(@"\Device\", StringComparison.Ordinal))
            {
                throw new InvalidDataException("A mapped image has no complete NT device path.");
            }
        }

        internal static void RequireMappedFileOpen(IntPtr mappedHandle, int nativeError)
        {
            if (mappedHandle == IntPtr.Zero || mappedHandle == new IntPtr(-1))
            {
                throw new Win32Exception(nativeError, "The mapped image backing file could not be opened.");
            }
        }

        internal static void RequireExpectedPackage(string expectedPackage, string observedPackage)
        {
            if (!string.Equals(expectedPackage, observedPackage == null ? "NoPackage" : observedPackage, StringComparison.Ordinal))
            {
                throw new InvalidDataException("The suspended root package identity differs from its admitted package.");
            }
        }

        internal static bool RequirePackageProbe(int status, uint length)
        {
            if (status == ContainedNativeMethods.AppmodelErrorNoPackage)
            {
                return false;
            }
            if (status != 122 || length < 2 || length > 4096)
            {
                throw new Win32Exception(status, "GetPackageFullName could not determine the root package name.");
            }
            return true;
        }

        internal static string RequirePackageRead(int status, string observedPackage)
        {
            if (status != 0)
            {
                throw new Win32Exception(status, "GetPackageFullName failed to read the root package name.");
            }
            if (string.IsNullOrEmpty(observedPackage))
            {
                throw new InvalidDataException("The root package name was empty after a successful package read.");
            }
            return observedPackage;
        }

        internal static string GetFinalPath(IntPtr handle)
        {
            StringBuilder buffer = new StringBuilder(32768);
            uint written = ContainedNativeMethods.GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, 0);
            if (written == 0 || written >= buffer.Capacity)
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "The complete final file path could not be read.");
            }
            return buffer.ToString();
        }

        internal static void RequirePlainPath(string path, bool directory)
        {
            string current = Path.GetPathRoot(path);
            if (current == null || current.Length != 3 || current[1] != ':' || current[2] != '\\')
            {
                throw new InvalidDataException("The path is not a rooted drive path.");
            }
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
            {
                throw new AdmissionFailure("ReparseRejected", "A reparse point is present in the path.");
            }
            if (path.Length == current.Length)
            {
                if (!directory)
                {
                    throw new InvalidDataException("A file cannot be the volume root.");
                }
                return;
            }
            string[] segments = path.Substring(current.Length).Split('\\');
            foreach (string segment in segments)
            {
                if (segment.Length == 0)
                {
                    throw new InvalidDataException("An empty path component is not supported.");
                }
                current = Path.Combine(current, segment);
                FileAttributes attributes = File.GetAttributes(current);
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                {
                    throw new AdmissionFailure("ReparseRejected", "A reparse point is present in the path.");
                }
            }
            bool isDirectory = (File.GetAttributes(path) & FileAttributes.Directory) != 0;
            if (isDirectory != directory)
            {
                throw new InvalidDataException("The path has the wrong file type.");
            }
        }
    }
}

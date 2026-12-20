using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace Pspkt.Certification.ProcessContainment.Qualification
{
    public static class FixtureNative
    {
        private const int MaximumRecordBytes = 4096;
        private const int ExpiryMilliseconds = 60000;
        private const int AcknowledgmentMilliseconds = 6000;
        private const int DescendantReadinessMilliseconds = 8000;
        private const uint ExpiryStatus = 0xE0530001;
        private const uint FileTypePipe = 3;
        private const uint JobActiveLimit = 0x00000008;
        private const uint JobKillOnClose = 0x00002000;
        private const int JobBasicAccountingInformation = 1;
        private const int JobBasicProcessIdList = 3;
        private const int JobExtendedLimitInformation = 9;
        private const int SnapshotProcessInformationBytes = 704;
        private const int SnapshotParentProcessIdOffset = 32;
        private const int MaximumPermitMilliseconds = 20000;
        private const int MaximumSelfImageBytes = 16777216;
        private static readonly UTF8Encoding s_utf8 = new UTF8Encoding(false, true);
        private static readonly List<IntPtr> s_unretiredArgumentBlocks = new List<IntPtr>();
        private static readonly List<IntPtr> s_unretiredSnapshots = new List<IntPtr>();
        private static readonly List<object> s_unretiredCancellationWitnesses = new List<object>();
        private static int s_readinessCancellationAttempted;
        private static IntPtr s_retainedDescendant;
        private static readonly string[] s_parameterNames = new string[]
        {
            "-CaseId", "-Role", "-RunDirectory", "-Nonce", "-SupportImagePath",
            "-SupportImageSha256", "-NamedValue", "-QuotedValue", "-EmptyValue",
            "-TrailingValue", "-ExpiryEventName"
        };

        public static object StartReadinessCancellation(
            CancellationTokenSource cancellation, string runDirectory, string nonce,
            long sharedDeadlineQpc)
        {
            if (cancellation == null || cancellation.IsCancellationRequested ||
                !IsLowerHexOfLength(nonce, 32) ||
                sharedDeadlineQpc <= Stopwatch.GetTimestamp() ||
                Stopwatch.Frequency <= 0 ||
                ((double)sharedDeadlineQpc - Stopwatch.GetTimestamp()) * 1000 /
                    Stopwatch.Frequency > 10000)
            {
                throw new InvalidDataException("The fixed readiness cancellation arguments are invalid.");
            }
            RequirePermitDirectory(runDirectory);
            if (Interlocked.Exchange(ref s_readinessCancellationAttempted, 1) != 0)
            {
                throw new InvalidOperationException("The dedicated cancellation witness was already attempted.");
            }
            CancellationWitnessState state = new CancellationWitnessState(
                cancellation, runDirectory, nonce, sharedDeadlineQpc);
            state.Worker.Start();
            return state;
        }

        public static string[] CompleteReadinessCancellation(object lease, long sharedDeadlineQpc)
        {
            CancellationWitnessState state = lease as CancellationWitnessState;
            if (state == null || state.DeadlineQpc != sharedDeadlineQpc ||
                Interlocked.Exchange(ref state.CompletionAttempted, 1) != 0)
            {
                throw new InvalidDataException("The fixed cancellation witness lease or deadline differs.");
            }
            while (state.Worker.IsAlive && Stopwatch.GetTimestamp() < sharedDeadlineQpc)
            {
                long remaining = sharedDeadlineQpc - Stopwatch.GetTimestamp();
                int waitMilliseconds = (int)Math.Min(25, Math.Max(1,
                    (double)remaining * 1000 / Stopwatch.Frequency));
                state.Worker.Join(waitMilliseconds);
            }
            if (state.Worker.IsAlive)
            {
                lock (s_unretiredCancellationWitnesses)
                {
                    s_unretiredCancellationWitnesses.Add(state);
                }
                throw new TimeoutException(
                    "The cancellation witness did not retire before its shared deadline; its thread and token source remain held.");
            }
            if (state.Failure != null)
            {
                throw new InvalidDataException(
                    "The readiness-bound cancellation witness failed without an early cancellation.",
                    state.Failure);
            }
            if (state.ReadyQpc <= 0 || state.CancelQpc < state.ReadyQpc ||
                state.CancelQpc > sharedDeadlineQpc || state.RootPid == 0 ||
                state.RootCreation <= 0 || !IsLowerHexOfLength(state.RecordSha256, 64))
            {
                throw new InvalidDataException(
                    "The readiness-bound cancellation witness has incomplete causal timestamps.");
            }
            return new string[]
            {
                "CancellationReadyObserved|pid=" + Number(state.RootPid) +
                    "|creation=" + Number(state.RootCreation) +
                    "|readyQpc=" + Number(state.ReadyQpc) +
                    "|recordSha256=" + state.RecordSha256,
                "CancellationSignaled|pid=" + Number(state.RootPid) +
                    "|creation=" + Number(state.RootCreation) +
                    "|cancelQpc=" + Number(state.CancelQpc)
            };
        }

        public static string[] ReceiveHostPermit(
            byte expectedKind, string expectedCaseId, string expectedRole,
            string runDirectory, string nonce, string sourceManifestSha256,
            string[] imageNames, string[] imageDigests, long componentDeadlineQpc)
        {
            string[] admittedNames = PermitImagesForRole(expectedKind, expectedRole, expectedCaseId);
            if (imageNames == null || imageDigests == null ||
                imageNames.Length != admittedNames.Length ||
                imageDigests.Length != admittedNames.Length ||
                !IsLowerHexOfLength(nonce, 32) ||
                !IsLowerHexOfLength(sourceManifestSha256, 64))
            {
                throw new InvalidDataException("The private permit inputs are not a closed role/image contract.");
            }
            for (int index = 0; index < admittedNames.Length; index++)
            {
                if (!string.Equals(imageNames[index], admittedNames[index],
                    StringComparison.Ordinal) || !IsLowerHexOfLength(imageDigests[index], 64))
                {
                    throw new InvalidDataException("The retained image binding has the wrong role, order or digest.");
                }
            }
            RequirePermitDirectory(runDirectory);
            string[] rawArguments = RequireHostPermitArguments(
                expectedKind, expectedCaseId, expectedRole, runDirectory, nonce);
            string executable = Process.GetCurrentProcess().MainModule.FileName;
            string executableLeaf = Path.GetFileName(executable);
            if (!string.Equals(executableLeaf, "powershell.exe", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(executableLeaf, "pwsh.exe", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The private permit reader is not in an admitted PowerShell image.");
            }
            if (!string.Equals(Path.GetFullPath(rawArguments[0]), Path.GetFullPath(executable),
                StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The raw executable argument does not identify this host image.");
            }
            RequirePipeSlots();
            RequireCurrentEnvironment();
            string environmentEvidence = CaptureHostEnvironment(
                Environment.GetEnvironmentVariables(), runDirectory, executable);
            uint actualPid = GetCurrentProcessId();
            long actualCreation = CurrentCreationTime();
            long frequency = Stopwatch.Frequency;
            long start = Stopwatch.GetTimestamp();
            long deadline;
            if (expectedKind == 1 || expectedKind == 2)
            {
                if (componentDeadlineQpc != 0)
                {
                    throw new InvalidDataException("A live permit cannot claim a component deadline.");
                }
                deadline = start + (long)(8.0 * frequency);
            }
            else
            {
                if (componentDeadlineQpc <= start || frequency <= 0 ||
                    ((double)componentDeadlineQpc - start) * 1000 / frequency >
                    MaximumPermitMilliseconds)
                {
                    throw new InvalidDataException("The private permit component deadline is invalid.");
                }
                deadline = componentDeadlineQpc;
            }
            byte[] frame = ReceiveExactPermitFrame(deadline);
            if (frame[0] != expectedKind)
            {
                throw new InvalidDataException("The private permit frame has the wrong role kind.");
            }
            for (int index = 0; index < 16; index++)
            {
                if (frame[index + 1] != byte.Parse(nonce.Substring(index * 2, 2),
                    NumberStyles.HexNumber, CultureInfo.InvariantCulture))
                {
                    throw new InvalidDataException("The private permit nonce differs from the admitted host.");
                }
            }
            byte[] observation = ReadPinnedPermitObservation(runDirectory);
            using (SHA256 algorithm = SHA256.Create())
            {
                byte[] digest = algorithm.ComputeHash(observation);
                for (int index = 0; index < digest.Length; index++)
                {
                    if (frame[index + 17] != digest[index])
                    {
                        throw new InvalidDataException("The private frame does not bind the exact observation bytes.");
                    }
                }
            }
            string text = s_utf8.GetString(observation);
            for (int index = 0; index < text.Length; index++)
            {
                if (text[index] > 127)
                {
                    throw new InvalidDataException("The canonical permit observation is not ASCII.");
                }
            }
            PermitReader reader = new PermitReader(text);
            reader.Require("{\"version\":1,\"caseId\":");
            reader.RequireQuotedExact(expectedCaseId);
            reader.Require(",\"role\":");
            reader.RequireQuotedExact(expectedRole);
            reader.Require(",\"nonce\":");
            reader.RequireQuotedExact(nonce);
            reader.Require(",\"hostPid\":");
            uint hostPid = reader.ReadUInt32(false);
            reader.Require(",\"hostCreation\":");
            long hostCreation = reader.ReadInt64(false);
            reader.Require(",\"helperPid\":");
            uint helperPid = reader.ReadUInt32(true);
            reader.Require(",\"helperCreation\":");
            long helperCreation = reader.ReadInt64(true);
            reader.Require(",\"outerTotal\":");
            uint outerTotal = reader.ReadUInt32(false);
            reader.Require(",\"outerActive\":");
            uint outerActive = reader.ReadUInt32(false);
            reader.Require(",\"outerPids\":");
            uint[] outerPids = reader.ReadPids(6);
            reader.Require(",\"blockerPids\":");
            uint[] blockerPids = reader.ReadPids(1);
            reader.Require(",\"sourceManifestSha256\":");
            reader.RequireQuotedExact(sourceManifestSha256);
            reader.Require(",\"componentDeadlineQpc\":");
            long observedDeadline = reader.ReadInt64(true);
            reader.Require(",\"imageBindings\":[");
            for (int index = 0; index < imageNames.Length; index++)
            {
                if (index != 0) { reader.Require(","); }
                reader.Require("{\"name\":");
                reader.RequireQuotedExact(imageNames[index]);
                reader.Require(",\"sha256\":");
                reader.RequireQuotedExact(imageDigests[index]);
                reader.Require("}");
            }
            reader.Require("]}");
            reader.RequireEnd();
            if (hostPid != actualPid || hostCreation != actualCreation ||
                (helperPid == 0) != (helperCreation == 0) ||
                (helperPid != 0 && (helperPid == actualPid || helperCreation <= 0)) ||
                outerTotal < outerActive || outerTotal > 6 ||
                outerActive != outerPids.Length ||
                Array.BinarySearch(outerPids, actualPid) < 0 ||
                (helperPid != 0 && Array.BinarySearch(outerPids, helperPid) < 0) ||
                observedDeadline != componentDeadlineQpc)
            {
                throw new InvalidDataException("The bound permit generation, census or deadline contradicts this host.");
            }
            if (expectedKind <= 2)
            {
                if (blockerPids.Length != 0)
                {
                    throw new InvalidDataException("A live permit includes an unapproved component blocker.");
                }
            }
            else if (blockerPids.Length != 1 || blockerPids[0] != actualPid)
            {
                throw new InvalidDataException("The component permit does not bind the held host-only blocker.");
            }
            JobObservation immediate = null;
            string immediateEvidence;
            if (expectedKind >= 3)
            {
                immediate = ObserveImmediateJob(true, componentDeadlineQpc);
                if (immediate.Active != 1 || immediate.Total != 1 || immediate.Limit != 1 ||
                    immediate.Flags != (JobActiveLimit | JobKillOnClose) ||
                    immediate.Members.Length != 1 || immediate.Members[0] != actualPid)
                {
                    throw new InvalidDataException("The current immediate job is not the exact host-only blocker.");
                }
                immediateEvidence = "ImmediateBlockerSelfObserved|active=" + Number(immediate.Active) +
                    "|total=" + Number(immediate.Total) + "|limit=" + Number(immediate.Limit) +
                    "|flags=" + Number(immediate.Flags) + "|pids=" + JoinPids(immediate.Members);
            }
            else
            {
                bool anyJob;
                if (!IsProcessInJob(GetCurrentProcess(), IntPtr.Zero, out anyJob) || !anyJob)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(),
                        "The live host cannot confirm its own job membership.");
                }
                immediateEvidence = "ImmediateJobSelfMembershipObserved|notEquatedToOuterCensus";
            }
            if (Stopwatch.GetTimestamp() >= deadline)
            {
                throw new TimeoutException("The shared permit deadline expired during observation admission.");
            }
            string selfHash = HashCurrentExecutable(executable);
            if (Stopwatch.GetTimestamp() >= deadline)
            {
                throw new TimeoutException("The shared permit deadline expired during self-image verification.");
            }
            return new string[]
            {
                "PermitFrameVerified|kind=" + Number((uint)expectedKind) + "|nonce=" + nonce,
                "SelfGenerationObserved|pid=" + Number(actualPid) +
                    "|creation=" + Number(actualCreation),
                "SelfImageObserved|path=" + executable + "|sha256=" + selfHash,
                "HostPipeSlotsObserved|stdoutSlot=" +
                    Number(unchecked((ulong)GetStdHandle(-11).ToInt64())) +
                    "|stderrSlot=" + Number(unchecked((ulong)GetStdHandle(-12).ToInt64())),
                environmentEvidence,
                "OuterCensusWatchdogAttested|active=" + Number(outerActive) +
                    "|total=" + Number(outerTotal) + "|pids=" + JoinPids(outerPids) +
                    "|helperPid=" + Number(helperPid) + "|helperCreation=" + Number(helperCreation),
                immediateEvidence,
                "ImageDigestsHostBootstrapAttested|sourceManifest=" + sourceManifestSha256 +
                    "|count=" + Number((uint)imageNames.Length)
            };
        }

        private static string[] PermitImagesForRole(byte kind, string role, string caseId)
        {
            if (kind == 1 && string.Equals(role, "ProductionHost", StringComparison.Ordinal) &&
                IsProductionPermitCase(caseId))
            {
                return new string[] { "fixture-support.dll", "production.dll" };
            }
            if (kind == 2 && string.Equals(role, "ControlHost", StringComparison.Ordinal) &&
                (string.Equals(caseId, "Control.SetupFailure", StringComparison.Ordinal) ||
                 string.Equals(caseId, "Control.CloseCalibration", StringComparison.Ordinal) ||
                 string.Equals(caseId, "Control.ParentLossEnabled", StringComparison.Ordinal) ||
                 string.Equals(caseId, "Control.ParentLossDisabled", StringComparison.Ordinal)))
            {
                return new string[] { "control-fixture.dll", "fixture-support.dll" };
            }
            if (kind == 3 && string.Equals(role, "ShippingRunComponent", StringComparison.Ordinal) &&
                (string.Equals(caseId, "Admission.ScriptPinMismatchReject", StringComparison.Ordinal) ||
                 string.Equals(caseId, "Admission.ExecutableFileIdMismatchReject", StringComparison.Ordinal) ||
                 string.Equals(caseId, "Admission.ReparseReject", StringComparison.Ordinal) ||
                 string.Equals(caseId, "Admission.SingleOwnerGuard", StringComparison.Ordinal)))
            {
                return new string[] { "fixture-support.dll", "production.dll", "shipping-run-driver.dll" };
            }
            if (kind == 6 && string.Equals(role, "BootstrapScriptComponent", StringComparison.Ordinal) &&
                (string.Equals(caseId, "Bootstrap.AmbientTypeCollisionReject", StringComparison.Ordinal) ||
                 string.Equals(caseId, "Bootstrap.ExtraPublicExportReject", StringComparison.Ordinal) ||
                 string.Equals(caseId, "Bootstrap.RetainedImageDigestBinding", StringComparison.Ordinal)))
            {
                return new string[] { "component.dll", "fixture-support.dll" };
            }
            throw new InvalidDataException("The fixed fixture-support gateway rejects this kind, role or case.");
        }

        private static bool IsProductionPermitCase(string caseId)
        {
            return IsLiveEnteredCase(caseId) && caseId.StartsWith("PowerShell.", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.PackageRejected", StringComparison.Ordinal);
        }

        private static string[] ReadNativeCommandLineArguments()
        {
            IntPtr rawCommand = GetCommandLineW();
            if (rawCommand == IntPtr.Zero)
            {
                throw new InvalidDataException("The native process command line is unavailable.");
            }
            int rawLength = 0;
            while (rawLength <= 32767 && Marshal.ReadInt16(rawCommand, rawLength * 2) != 0)
            {
                rawLength++;
            }
            if (rawLength == 0 || rawLength > 32767)
            {
                throw new InvalidDataException("The native process command line exceeds its bound.");
            }
            int count;
            IntPtr nativeArguments = CommandLineToArgvW(rawCommand, out count);
            if (nativeArguments == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(),
                    "The native command-line tokenization failed.");
            }
            Exception primaryFailure = null;
            try
            {
                if (count < 1 || count > 64)
                {
                    throw new InvalidDataException("The native command-line token count exceeds its bound.");
                }
                string[] arguments = new string[count];
                for (int index = 0; index < count; index++)
                {
                    IntPtr token = Marshal.ReadIntPtr(nativeArguments, index * IntPtr.Size);
                    if (token == IntPtr.Zero)
                    {
                        throw new InvalidDataException("A native command-line token pointer is missing.");
                    }
                    int length = 0;
                    while (length <= 8192 && Marshal.ReadInt16(token, length * 2) != 0)
                    {
                        length++;
                    }
                    if (length > 8192)
                    {
                        throw new InvalidDataException("A native command-line token exceeds its bound.");
                    }
                    arguments[index] = Marshal.PtrToStringUni(token, length);
                }
                return arguments;
            }
            catch (Exception exception)
            {
                primaryFailure = exception;
                throw;
            }
            finally
            {
                IntPtr unretired = LocalFree(nativeArguments);
                if (unretired != IntPtr.Zero)
                {
                    int error = Marshal.GetLastWin32Error();
                    lock (s_unretiredArgumentBlocks)
                    {
                        s_unretiredArgumentBlocks.Add(unretired);
                    }
                    Win32Exception cleanupFailure = new Win32Exception(error,
                        "The native command-line token buffer did not retire; its lease remains held.");
                    if (primaryFailure != null)
                    {
                        throw new AggregateException(
                            "Native command-line validation and token-buffer retirement both failed.",
                            primaryFailure, cleanupFailure);
                    }
                    throw cleanupFailure;
                }
            }
        }

        private static string[] RequireHostPermitArguments(
            byte kind, string caseId, string role, string directory, string nonce)
        {
            string[] arguments = ReadNativeCommandLineArguments();
            if (arguments.Length < 16 || arguments.Length > 64 ||
                !string.Equals(arguments[1], "-NoProfile", StringComparison.Ordinal) ||
                !string.Equals(arguments[2], "-NoLogo", StringComparison.Ordinal) ||
                !string.Equals(arguments[3], "-NonInteractive", StringComparison.Ordinal) ||
                !string.Equals(arguments[4], "-ExecutionPolicy", StringComparison.Ordinal) ||
                !string.Equals(arguments[5], "Bypass", StringComparison.Ordinal) ||
                !string.Equals(arguments[6], "-File", StringComparison.Ordinal))
            {
                throw new InvalidDataException("The permit host raw argv lacks its fixed profile-disabled prefix.");
            }
            string expectedScript = kind == 6 ? "Invoke-PspktContainmentBootstrapComponent.ps1" :
                "Invoke-PspktContainmentQualificationHost.ps1";
            if (!string.Equals(Path.GetFileName(arguments[7]), expectedScript,
                StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The private permit host script target differs.");
            }
            string[] names = new string[] { "-CaseId", "-Role", "-RunDirectory", "-Nonce" };
            string[] values = new string[] { caseId, role, directory, nonce };
            for (int nameIndex = 0; nameIndex < names.Length; nameIndex++)
            {
                int occurrences = 0;
                for (int argumentIndex = 8; argumentIndex < arguments.Length; argumentIndex++)
                {
                    if (string.Equals(arguments[argumentIndex], names[nameIndex],
                        StringComparison.OrdinalIgnoreCase))
                    {
                        if (!string.Equals(arguments[argumentIndex], names[nameIndex],
                            StringComparison.Ordinal) || argumentIndex + 1 == arguments.Length)
                        {
                            throw new InvalidDataException("A bound permit host argument is malformed.");
                        }
                        if (!string.Equals(arguments[argumentIndex + 1], values[nameIndex],
                            StringComparison.Ordinal))
                        {
                            throw new InvalidDataException("A bound permit host argument does not match the retained expectation.");
                        }
                        occurrences++;
                    }
                }
                if (occurrences != 1)
                {
                    throw new InvalidDataException("A fixed permit host argument is missing or repeated.");
                }
            }
            return arguments;
        }

        private static void RequirePermitDirectory(string directory)
        {
            if (string.IsNullOrEmpty(directory) || directory.Length > 1024 ||
                !Path.IsPathRooted(directory) || directory.StartsWith(@"\\", StringComparison.Ordinal) ||
                directory.StartsWith(@"\\?\", StringComparison.Ordinal) ||
                directory.IndexOf(':', 2) >= 0 ||
                !string.Equals(Path.GetFullPath(directory), directory,
                    StringComparison.OrdinalIgnoreCase) || !Directory.Exists(directory))
            {
                throw new InvalidDataException("The admitted permit directory is not an absolute plain owned path.");
            }
            string current = directory;
            while (!string.IsNullOrEmpty(current))
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                {
                    throw new InvalidDataException("A permit directory ancestor is a reparse point.");
                }
                string parent = Path.GetDirectoryName(current.TrimEnd('\\'));
                if (string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }
                current = parent;
            }
        }

        private static byte[] ReceiveExactPermitFrame(long deadline)
        {
            IntPtr stdin = GetStdHandle(-10);
            if (stdin == IntPtr.Zero || stdin == new IntPtr(-1) ||
                GetFileType(stdin) != FileTypePipe)
            {
                throw new InvalidDataException("The host permit input is not the private pipe.");
            }
            byte[] frame = new byte[49];
            int count = 0;
            bool eof = false;
            while (Stopwatch.GetTimestamp() < deadline)
            {
                uint available;
                if (!PeekNamedPipe(stdin, IntPtr.Zero, 0, IntPtr.Zero, out available,
                    IntPtr.Zero))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 109 && count == frame.Length)
                    {
                        eof = true;
                        break;
                    }
                    throw new Win32Exception(error, "The private permit pipe failed before exact frame and EOF.");
                }
                if (available > 0)
                {
                    if (count == frame.Length)
                    {
                        throw new InvalidDataException("The private permit contains trailing data.");
                    }
                    uint requested = Math.Min(available, (uint)(frame.Length - count));
                    byte[] segment = new byte[requested];
                    uint read;
                    if (!ReadFile(stdin, segment, requested, out read, IntPtr.Zero) ||
                        read == 0 || read > requested)
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "The private permit frame is incomplete.");
                    }
                    Buffer.BlockCopy(segment, 0, frame, count, (int)read);
                    count += (int)read;
                }
                else
                {
                    Thread.Sleep(25);
                }
            }
            if (!eof || count != frame.Length)
            {
                throw new TimeoutException("The private permit did not deliver exactly forty-nine bytes and EOF before the shared deadline.");
            }
            return frame;
        }

        private static byte[] ReadPinnedPermitObservation(string directory)
        {
            string path = Path.Combine(directory, "permit-observation.v1.json");
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidDataException("The private permit observation is a reparse point.");
            }
            using (FileStream stream = new FileStream(path, FileMode.Open,
                FileAccess.Read, FileShare.Read))
            {
                if (stream.Length <= 0 || stream.Length > MaximumRecordBytes)
                {
                    throw new InvalidDataException("The private permit observation exceeds its fixed bound.");
                }
                byte[] original = new byte[(int)stream.Length];
                int totalRead = 0;
                while (totalRead < original.Length)
                {
                    int read = stream.Read(original, totalRead, original.Length - totalRead);
                    if (read == 0)
                    {
                        throw new EndOfStreamException("The pinned permit observation became incomplete.");
                    }
                    totalRead += read;
                }
                if (stream.ReadByte() != -1)
                {
                    throw new InvalidDataException("The pinned permit observation grew during admission.");
                }
                return original;
            }
        }

        private static byte[] ReadReadinessRecord(string directory, string nonce)
        {
            string path = Path.Combine(directory,
                "fixture-root-stimulus-ready.Root." + nonce + ".json");
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidDataException("The root readiness record is a reparse point.");
            }
            using (FileStream stream = new FileStream(path, FileMode.Open,
                FileAccess.Read, FileShare.Read))
            {
                if (stream.Length <= 0 || stream.Length > MaximumRecordBytes)
                {
                    throw new InvalidDataException("The root readiness record exceeds its admitted byte bound.");
                }
                byte[] original = new byte[(int)stream.Length];
                int received = 0;
                while (received < original.Length)
                {
                    int next = stream.Read(original, received, original.Length - received);
                    if (next == 0)
                    {
                        throw new EndOfStreamException("The root readiness record was incomplete.");
                    }
                    received += next;
                }
                if (stream.ReadByte() != -1)
                {
                    throw new InvalidDataException("The root readiness record grew during observation.");
                }
                return original;
            }
        }

        private static void ObserveReadinessAndCancel(CancellationWitnessState state)
        {
            try
            {
                string path = Path.Combine(state.RunDirectory,
                    "fixture-root-stimulus-ready.Root." + state.Nonce + ".json");
                while (Stopwatch.GetTimestamp() < state.DeadlineQpc)
                {
                    if (File.Exists(path))
                    {
                        byte[] bytes = ReadReadinessRecord(state.RunDirectory, state.Nonce);
                        string text = s_utf8.GetString(bytes);
                        for (int index = 0; index < text.Length; index++)
                        {
                            if (text[index] > 127)
                            {
                                throw new InvalidDataException(
                                    "The root readiness record is not canonical ASCII.");
                            }
                        }
                        PermitReader reader = new PermitReader(text);
                        reader.Require("{\"version\":1,\"caseId\":\"PowerShell.Cancellation\",\"role\":\"Root\",\"nonce\":");
                        reader.RequireQuotedExact(state.Nonce);
                        reader.Require(",\"pid\":");
                        uint rootPid = reader.ReadUInt32(false);
                        reader.Require(",\"creation\":");
                        long rootCreation = reader.ReadInt64(false);
                        reader.Require(",\"stdoutSlot\":");
                        reader.ReadUInt64(false);
                        reader.Require(",\"stderrSlot\":");
                        reader.ReadUInt64(false);
                        reader.Require(",\"parentPid\":");
                        reader.ReadUInt32(false);
                        reader.Require(",\"detail\":\"stimulus-ready\"}");
                        reader.RequireEnd();
                        string digest;
                        using (SHA256 algorithm = SHA256.Create())
                        {
                            digest = BitConverter.ToString(algorithm.ComputeHash(bytes))
                                .Replace("-", "").ToLowerInvariant();
                        }
                        long readyQpc = Stopwatch.GetTimestamp();
                        if (readyQpc >= state.DeadlineQpc ||
                            state.Cancellation.IsCancellationRequested)
                        {
                            throw new TimeoutException(
                                "The cancellation source was signaled or its deadline expired before held root readiness.");
                        }
                        state.RootPid = rootPid;
                        state.RootCreation = rootCreation;
                        state.RecordSha256 = digest;
                        state.ReadyQpc = readyQpc;
                        state.Cancellation.Cancel();
                        state.CancelQpc = Stopwatch.GetTimestamp();
                        return;
                    }
                    long remaining = state.DeadlineQpc - Stopwatch.GetTimestamp();
                    if (remaining > 0)
                    {
                        Thread.Sleep((int)Math.Min(25, Math.Max(1,
                            (double)remaining * 1000 / Stopwatch.Frequency)));
                    }
                }
                throw new TimeoutException(
                    "The held root did not publish its canonical readiness record before the shared cancellation deadline.");
            }
            catch (Exception exception)
            {
                state.Failure = exception;
            }
        }

        private static string HashCurrentExecutable(string path)
        {
            if (path.Length > 1024 ||
                (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidDataException("The current executable path is not a bounded plain file.");
            }
            using (FileStream stream = new FileStream(path, FileMode.Open,
                FileAccess.Read, FileShare.Read))
            using (SHA256 algorithm = SHA256.Create())
            {
                if (stream.Length <= 0 || stream.Length > MaximumSelfImageBytes)
                {
                    throw new InvalidDataException("The executable image exceeds its fixed observation bound.");
                }
                return BitConverter.ToString(algorithm.ComputeHash(stream))
                    .Replace("-", "").ToLowerInvariant();
            }
        }

        private static string CaptureHostEnvironment(IDictionary environment,
            string runDirectory, string executablePath)
        {
            bool core = string.Equals(Path.GetFileName(executablePath), "pwsh.exe",
                StringComparison.OrdinalIgnoreCase);
            if (!core && !string.Equals(Path.GetFileName(executablePath), "powershell.exe",
                StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The private host executable is not an admitted PowerShell image.");
            }
            string[] required = new string[] { "APPDATA", "LOCALAPPDATA", "ProgramData",
                "ProgramFiles", "SystemDrive", "SystemRoot", "TEMP", "TMP", "WINDIR" };
            if (environment.Count != required.Length + (core ? 4 : 3))
            {
                throw new InvalidDataException("The private host environment requires exactly twelve Desktop or thirteen Core keys.");
            }
            HashSet<string> allowed = new HashSet<string>(required, StringComparer.Ordinal);
            Dictionary<string, string> observed = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            List<string> keys = new List<string>(environment.Count);
            foreach (DictionaryEntry item in environment)
            {
                string key = item.Key as string;
                string value = item.Value as string;
                if (key == null || value == null || (!allowed.Contains(key) &&
                    !string.Equals(key, "PSModulePath", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(key, "PSExecutionPolicyPreference", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(key, "PATHEXT", StringComparison.OrdinalIgnoreCase) &&
                    !(core && string.Equals(key, "PATH", StringComparison.OrdinalIgnoreCase))))
                {
                    throw new InvalidDataException("An undeclared private host environment key was observed.");
                }
                if (observed.ContainsKey(key))
                {
                    throw new InvalidDataException("The private host environment contains duplicate names.");
                }
                observed.Add(key, value);
                keys.Add(key);
            }
            foreach (string key in required)
            {
                if (!observed.ContainsKey(key) || string.IsNullOrEmpty(observed[key]))
                {
                    throw new InvalidDataException("A private host environment input is missing.");
                }
            }
            if (!string.Equals(observed["TEMP"],
                Path.Combine(runDirectory, "temp"), StringComparison.Ordinal) ||
                !string.Equals(observed["TMP"],
                    Path.Combine(runDirectory, "temp"), StringComparison.Ordinal) ||
                !string.Equals(observed["APPDATA"],
                    Path.Combine(runDirectory, @"appdata\roaming"), StringComparison.Ordinal) ||
                !string.Equals(observed["LOCALAPPDATA"],
                    Path.Combine(runDirectory, @"appdata\local"), StringComparison.Ordinal))
            {
                throw new InvalidDataException("The private host environment uses the wrong owned directories.");
            }
            if (core && (!observed.ContainsKey("PATH") ||
                !string.Equals(observed["PATH"], Path.GetDirectoryName(executablePath) + ";",
                    StringComparison.Ordinal)))
            {
                throw new InvalidDataException("The private Core host PATH differs from its admitted executable directory.");
            }
            if (!observed.ContainsKey("PSExecutionPolicyPreference") ||
                !string.Equals(observed["PSExecutionPolicyPreference"], "Bypass",
                StringComparison.Ordinal))
            {
                throw new InvalidDataException("The private host process execution policy is not Bypass.");
            }
            if (!observed.ContainsKey("PATHEXT") ||
                !string.Equals(observed["PATHEXT"], ".CPL", StringComparison.Ordinal))
            {
                throw new InvalidDataException("The private host PATHEXT is not .CPL.");
            }
            if (!observed.ContainsKey("PSModulePath") || string.IsNullOrEmpty(observed["PSModulePath"]) ||
                observed["PSModulePath"].Length > 8192 || observed["PSModulePath"].IndexOf('\0') >= 0)
            {
                throw new InvalidDataException("The private host module path is missing or unsupported.");
            }
            keys.Sort(StringComparer.Ordinal);
            StringBuilder record = new StringBuilder("HostEnvironmentObserved|[");
            for (int index = 0; index < keys.Count; index++)
            {
                if (index != 0) { record.Append(','); }
                record.Append("{\"name\":").Append(QuoteJson(keys[index]))
                    .Append(",\"value\":").Append(QuoteJson((string)environment[keys[index]]))
                    .Append('}');
            }
            record.Append(']');
            if (s_utf8.GetByteCount(record.ToString()) > MaximumRecordBytes)
            {
                throw new InvalidDataException("The private host environment evidence exceeds its bound.");
            }
            return record.ToString();
        }

        private static bool IsLowerHexOfLength(string value, int length)
        {
            return value != null && value.Length == length && IsLowerHex(value);
        }

        private static string JoinPids(uint[] pids)
        {
            string[] values = new string[pids.Length];
            for (int index = 0; index < pids.Length; index++)
            {
                values[index] = Number(pids[index]);
            }
            return string.Join(",", values);
        }

        public static void RunFixture(
            string caseId, string role, string runDirectory, string nonce,
            string supportImagePath, string supportImageSha256, string namedValue,
            string quotedValue, string emptyValue, string trailingValue,
            string expiryEventName, string[] remainingArguments, string policy)
        {
            int fixtureReadinessMilliseconds = IsDescendantCase(caseId)
                ? DescendantReadinessMilliseconds : AcknowledgmentMilliseconds;
            long fixtureDeadlineQpc = Stopwatch.GetTimestamp() +
                (long)((double)fixtureReadinessMilliseconds * Stopwatch.Frequency / 1000);
            RequireBinding(caseId, role, runDirectory, nonce, supportImagePath,
                supportImageSha256, namedValue, quotedValue, emptyValue, trailingValue,
                expiryEventName, remainingArguments);
            if (string.Equals(role, "Preflight", StringComparison.Ordinal))
            {
                throw new InvalidDataException("A preflight role cannot enter the live fixture.");
            }
            if (!IsLiveEnteredCase(caseId) ||
                (!string.Equals(role, "Root", StringComparison.Ordinal) &&
                 !string.Equals(role, "Descendant", StringComparison.Ordinal)))
            {
                throw new InvalidDataException("The case or role is not admitted for a live fixture.");
            }
            RequireCurrentEnvironment();
            string scriptPath = RequireRawArguments(caseId, role, runDirectory, nonce,
                supportImagePath, supportImageSha256, namedValue, quotedValue,
                emptyValue, trailingValue, expiryEventName, false);
            string package = ObservePackage();
            RequirePipeSlots();
            bool needsExpiry = IsSilentCase(caseId) ||
                string.Equals(caseId, "PowerShell.Cancellation", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.Timeout", StringComparison.Ordinal);
            EventWaitHandle expiry = null;
            try
            {
                if (needsExpiry)
                {
                    bool createdNew;
                    expiry = new EventWaitHandle(false, EventResetMode.ManualReset,
                        expiryEventName, out createdNew);
                    if (!createdNew || expiry.WaitOne(0))
                    {
                        throw new InvalidDataException("The fixture expiry event was already present or signaled.");
                    }
                }
                RunFixtureBody(caseId, role, runDirectory, nonce, supportImagePath,
                    supportImageSha256, namedValue, quotedValue, emptyValue,
                    trailingValue, expiryEventName, scriptPath, expiry, policy, package,
                    fixtureDeadlineQpc);
            }
            finally
            {
                if (expiry != null)
                {
                    expiry.Dispose();
                }
                if (s_retainedDescendant != IntPtr.Zero)
                {
                    CloseChecked(s_retainedDescendant, "retained descendant process");
                    s_retainedDescendant = IntPtr.Zero;
                }
            }
        }

        private static void RunFixtureBody(
            string caseId, string role, string runDirectory, string nonce,
            string supportImagePath, string supportImageSha256, string namedValue,
            string quotedValue, string emptyValue, string trailingValue,
            string expiryEventName, string scriptPath, EventWaitHandle expiry,
            string policy, string package, long fixtureDeadlineQpc)
        {
            bool descendantCase = IsDescendantCase(caseId);
            bool silentCase = IsSilentCase(caseId);
            if (string.Equals(role, "Descendant", StringComparison.Ordinal) && !descendantCase)
            {
                throw new InvalidDataException("This case does not admit a descendant role.");
            }
            string readyKind = string.Equals(role, "Root", StringComparison.Ordinal)
                ? "fixture-root-ready" : "fixture-descendant-ready";
            PublishJobObservation("fixture-job-observation", caseId, role,
                runDirectory, nonce, "immediate-job", fixtureDeadlineQpc);
            PublishConfiguration("fixture-configuration", caseId, role,
                runDirectory, nonce, policy, package);
            ObserveCurrent(readyKind, caseId, role, runDirectory, nonce, "ready");
            long custodyDeadline = Stopwatch.GetTimestamp() +
                (long)((double)AcknowledgmentMilliseconds * Stopwatch.Frequency / 1000);
            WaitForRecordUntil("watchdog-" + role.ToLowerInvariant() + "-accepted",
                caseId, role, runDirectory, nonce, custodyDeadline);
            WaitForRecordUntil("orchestration-" + role.ToLowerInvariant() + "-accepted",
                caseId, role, runDirectory, nonce, custodyDeadline);

            if (descendantCase && string.Equals(role, "Root", StringComparison.Ordinal))
            {
                CreateAndResumeExpectedDescendant(caseId, runDirectory, nonce,
                    supportImagePath, supportImageSha256, namedValue, quotedValue,
                    emptyValue, trailingValue, expiryEventName, scriptPath,
                    fixtureDeadlineQpc);
            }
            PublishJobObservation("fixture-job-final", caseId, role,
                runDirectory, nonce, "immediate-job", fixtureDeadlineQpc);
            ObserveCurrent("fixture-" + role.ToLowerInvariant() + "-stimulus-ready",
                caseId, role, runDirectory, nonce, "stimulus-ready");

            if (silentCase || string.Equals(caseId, "PowerShell.Cancellation", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.Timeout", StringComparison.Ordinal))
            {
                WaitForUnsignaledExpiry(expiry);
            }
            if (string.Equals(caseId, "PowerShell.Basic", StringComparison.Ordinal))
            {
                WriteExactStandardOutput("ROOT:" + nonce + "\n");
                WriteExactStandardError("E:" + nonce + "\n");
            }
            else if (string.Equals(caseId, "PowerShell.StdoutOverflow", StringComparison.Ordinal))
            {
                WriteRepeatedStandardHandle(-11, 131072);
            }
            else if (string.Equals(caseId, "PowerShell.StderrOverflow", StringComparison.Ordinal))
            {
                WriteRepeatedStandardHandle(-12, 131072);
            }
            else if (string.Equals(caseId, "PowerShell.NonzeroExit", StringComparison.Ordinal))
            {
                Environment.Exit(7);
            }
            else if (string.Equals(caseId, "PowerShell.RetainedWriter", StringComparison.Ordinal) &&
                string.Equals(role, "Root", StringComparison.Ordinal))
            {
                WriteExactStandardOutput("ROOT:" + nonce + "\n");
                WaitForRecord("fixture-release", caseId, role, runDirectory, nonce,
                    AcknowledgmentMilliseconds);
            }
            else if (string.Equals(caseId, "PowerShell.RetainedWriter", StringComparison.Ordinal))
            {
                WaitForRecord("desc-after-root-request", caseId, role, runDirectory, nonce,
                    ExpiryMilliseconds);
                WriteExactStandardOutput("DESC-AFTER-ROOT:" + nonce + "\n");
                ObserveCurrent("fixture-marker-written", caseId, role, runDirectory,
                    nonce, "marker-written");
                WaitForRecord("fixture-release", caseId, role, runDirectory, nonce,
                    ExpiryMilliseconds);
            }
            else if (string.Equals(caseId, "PowerShell.DescendantCapacity", StringComparison.Ordinal))
            {
                WaitForRecord("fixture-release", caseId, role, runDirectory, nonce,
                    ExpiryMilliseconds);
            }
            else if (!string.Equals(caseId, "PowerShell.Basic", StringComparison.Ordinal))
            {
                throw new InvalidDataException("The live fixture case has no fixed stimulus.");
            }
            ObserveCurrent("fixture-complete", caseId, role, runDirectory, nonce, "complete");
        }

        public static void RunPreflight(
            string caseId, string role, string runDirectory, string nonce,
            string supportImagePath, string supportImageSha256, string namedValue,
            string quotedValue, string emptyValue, string trailingValue,
            string expiryEventName, string[] remainingArguments, string policy)
        {
            long preparationDeadline = Stopwatch.GetTimestamp() +
                (long)(30.0 * Stopwatch.Frequency);
            RequireBinding(caseId, role, runDirectory, nonce, supportImagePath,
                supportImageSha256, namedValue, quotedValue, emptyValue, trailingValue,
                expiryEventName, remainingArguments);
            if (!string.Equals(caseId, "Preflight.HostConfiguration", StringComparison.Ordinal) ||
                !string.Equals(role, "Preflight", StringComparison.Ordinal))
            {
                throw new InvalidDataException("The preflight pair is not admitted.");
            }
            RequireRawArguments(caseId, role, runDirectory, nonce, supportImagePath,
                supportImageSha256, namedValue, quotedValue, emptyValue,
                trailingValue, expiryEventName, true);
            RequireCurrentEnvironment();
            string package = ObservePackage();
            PublishConfiguration("preflight-configuration", caseId, role,
                runDirectory, nonce, policy, package);
            ObserveCurrent("preflight-bootstrap-ready", caseId, role, runDirectory,
                nonce, "bootstrap-ready");
            WaitForRecordUntil("preflight-observe-request", caseId, role,
                runDirectory, nonce, preparationDeadline);
            PublishJobObservation("preflight-observations", caseId, role, runDirectory,
                nonce, "immediate-job", preparationDeadline);
            WaitForRecordUntil("preflight-observe-accepted", caseId, role,
                runDirectory, nonce, preparationDeadline);
        }

        private static void ObserveCurrent(
            string recordKind, string caseId, string role, string runDirectory,
            string nonce, string detail)
        {
            WriteRecord(recordKind, caseId, role, runDirectory, nonce, detail, null);
        }

        private static void PublishJobObservation(
            string recordKind, string caseId, string role, string runDirectory,
            string nonce, string detail, long deadlineQpc)
        {
            JobObservation observation = ObserveImmediateJob(false, deadlineQpc);
            RequireJobPolicy(observation, caseId);
            WriteRecord(recordKind, caseId, role, runDirectory, nonce, detail, observation);
        }

        private static bool IsLiveEnteredCase(string caseId)
        {
            return string.Equals(caseId, "PowerShell.Basic", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.DescendantCapacity", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.RetainedWriter", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.StdoutOverflow", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.StderrOverflow", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.Cancellation", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.Timeout", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.NonzeroExit", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.ParentLossEnabled", StringComparison.Ordinal) ||
                string.Equals(caseId, "Control.CloseCalibration", StringComparison.Ordinal) ||
                string.Equals(caseId, "Control.ParentLossEnabled", StringComparison.Ordinal) ||
                string.Equals(caseId, "Control.ParentLossDisabled", StringComparison.Ordinal);
        }

        private static void RequireJobPolicy(JobObservation observation, string caseId)
        {
            uint required = string.Equals(caseId, "Control.ParentLossDisabled",
                StringComparison.Ordinal) ? JobActiveLimit : JobActiveLimit | JobKillOnClose;
            if (observation.Flags != required)
            {
                throw new InvalidDataException("The immediate job flags differ from the fixed case policy.");
            }
        }

        private static void PublishConfiguration(string kind, string caseId,
            string role, string directory, string nonce, string policy, string package)
        {
            if (string.IsNullOrEmpty(policy) || policy.Length > 512)
            {
                throw new InvalidDataException("The read-only execution-policy observation is missing.");
            }
            string[] arguments = ReadNativeCommandLineArguments();
            IDictionary environment = Environment.GetEnvironmentVariables();
            List<string> keys = new List<string>(environment.Count);
            foreach (DictionaryEntry item in environment)
            {
                keys.Add((string)item.Key);
            }
            keys.Sort(StringComparer.Ordinal);
            StringBuilder additional = new StringBuilder(",\"raw-argv\":[");
            for (int index = 0; index < arguments.Length; index++)
            {
                if (index != 0) { additional.Append(','); }
                additional.Append(QuoteJson(arguments[index]));
            }
            additional.Append("],\"environment\":[");
            for (int index = 0; index < keys.Count; index++)
            {
                if (index != 0) { additional.Append(','); }
                additional.Append("{\"name\":").Append(QuoteJson(keys[index]))
                    .Append(",\"value\":").Append(QuoteJson((string)environment[keys[index]]))
                    .Append('}');
            }
            additional.Append("],\"policy\":").Append(QuoteJson(policy))
                .Append(",\"package\":").Append(QuoteJson(package));
            WriteRecord(kind, caseId, role, directory, nonce, "configuration",
                null, null, null, null, additional.ToString());
        }

        private static bool IsDescendantCase(string caseId)
        {
            return string.Equals(caseId, "PowerShell.DescendantCapacity", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.RetainedWriter", StringComparison.Ordinal) ||
                string.Equals(caseId, "Control.CloseCalibration", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.ParentLossEnabled", StringComparison.Ordinal) ||
                string.Equals(caseId, "Control.ParentLossEnabled", StringComparison.Ordinal) ||
                string.Equals(caseId, "Control.ParentLossDisabled", StringComparison.Ordinal);
        }

        private static bool IsSilentCase(string caseId)
        {
            return string.Equals(caseId, "Control.CloseCalibration", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.ParentLossEnabled", StringComparison.Ordinal) ||
                string.Equals(caseId, "Control.ParentLossEnabled", StringComparison.Ordinal) ||
                string.Equals(caseId, "Control.ParentLossDisabled", StringComparison.Ordinal);
        }

        private static void RequireBinding(
            string caseId, string role, string runDirectory, string nonce,
            string supportImagePath, string supportImageSha256, string namedValue,
            string quotedValue, string emptyValue, string trailingValue,
            string expiryEventName, string[] remainingArguments)
        {
            if (caseId == null || role == null || runDirectory == null ||
                !Directory.Exists(runDirectory) || supportImagePath == null ||
                !File.Exists(supportImagePath) || nonce == null ||
                nonce.Length != 32 || !IsLowerHex(nonce) ||
                supportImageSha256 == null || supportImageSha256.Length != 64 ||
                !IsLowerHex(supportImageSha256) ||
                !string.Equals(namedValue, "alpha", StringComparison.Ordinal) ||
                !string.Equals(quotedValue, "in \"quote\" with \u03b1", StringComparison.Ordinal) ||
                !string.Equals(emptyValue, "", StringComparison.Ordinal) ||
                !string.Equals(trailingValue, "value with trailing space-path\\", StringComparison.Ordinal) ||
                remainingArguments == null || remainingArguments.Length != 1 ||
                !string.Equals(remainingArguments[0], "tail-\u03b1", StringComparison.Ordinal))
            {
                throw new InvalidDataException("The exact fixture binder values differ.");
            }
            string expectedEvent = IsSilentCase(caseId) ||
                string.Equals(caseId, "PowerShell.Cancellation", StringComparison.Ordinal) ||
                string.Equals(caseId, "PowerShell.Timeout", StringComparison.Ordinal)
                ? @"Local\PspktContainedExpiry-" + nonce + "-" + role : "None";
            if (!string.Equals(expiryEventName, expectedEvent, StringComparison.Ordinal))
            {
                throw new InvalidDataException("The fixed fixture expiry name differs.");
            }
            if (string.Equals(role, "Preflight", StringComparison.Ordinal) &&
                !string.Equals(caseId, "Preflight.HostConfiguration", StringComparison.Ordinal))
            {
                throw new InvalidDataException("A live case cannot enter the preflight role.");
            }
        }

        private static string RequireRawArguments(
            string caseId, string role, string runDirectory, string nonce,
            string supportImagePath, string supportImageSha256, string namedValue,
            string quotedValue, string emptyValue, string trailingValue,
            string expiryEventName, bool preflight)
        {
            string[] arguments = ReadNativeCommandLineArguments();
            string[] prefix = new string[] { "-NoProfile", "-NoLogo", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-File" };
            string[] values = new string[] { caseId, role, runDirectory, nonce,
                supportImagePath, supportImageSha256, namedValue, quotedValue,
                emptyValue, trailingValue, expiryEventName };
            if (arguments.Length != 1 + prefix.Length + 1 + 2 * values.Length + 1)
            {
                throw new InvalidDataException("The raw fixture argv token count differs.");
            }
            int position = 1;
            foreach (string token in prefix)
            {
                if (!string.Equals(arguments[position++], token, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("The raw fixture argv lacks the exact Bypass host prefix.");
                }
            }
            string scriptPath = arguments[position++];
            string expectedLeaf = preflight ? "Invoke-PspktContainmentHostPreflight.ps1" :
                "Invoke-PspktContainedPowerShellFixture.ps1";
            if (!string.Equals(Path.GetFileName(scriptPath), expectedLeaf,
                StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The raw fixture script target differs.");
            }
            for (int parameterIndex = 0; parameterIndex < values.Length; parameterIndex++)
            {
                if (!string.Equals(arguments[position++], s_parameterNames[parameterIndex],
                    StringComparison.Ordinal) ||
                    !string.Equals(arguments[position++], values[parameterIndex],
                        StringComparison.Ordinal))
                {
                    throw new InvalidDataException("The raw fixture named-token binding differs.");
                }
            }
            if (!string.Equals(arguments[position], "tail-\u03b1", StringComparison.Ordinal))
            {
                throw new InvalidDataException("The raw fixture remaining argument differs.");
            }
            return scriptPath;
        }

        private static void RequireCurrentEnvironment()
        {
            IDictionary environment = Environment.GetEnvironmentVariables();
            string[] required = new string[] { "SystemDrive", "SystemRoot", "WINDIR",
                "ProgramData", "ProgramFiles", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP" };
            foreach (string key in required)
            {
                string value = Environment.GetEnvironmentVariable(key);
                if (string.IsNullOrEmpty(value) || value.IndexOf('\0') >= 0)
                {
                    throw new InvalidDataException("The fixture environment is missing a required exact key: " + key);
                }
            }
            if (!string.Equals(Environment.GetEnvironmentVariable("TEMP"),
                Environment.GetEnvironmentVariable("TMP"), StringComparison.Ordinal))
            {
                throw new InvalidDataException("The fixture temporary directories differ.");
            }
            foreach (DictionaryEntry item in environment)
            {
                if (((string)item.Key).Length > 256 || ((string)item.Value).Length > 8192)
                {
                    throw new InvalidDataException("The observed environment exceeded its bound.");
                }
            }
        }

        private static string ObservePackage()
        {
            int length = 0;
            int status = GetCurrentPackageFullName(ref length, null);
            if (status != 15700 && status != 122 && status != 0)
            {
                throw new Win32Exception(status, "The fixture package observation failed.");
            }
            if (status != 15700)
            {
                if (length <= 0 || length > 512)
                {
                    throw new InvalidDataException("The fixture package name length is unsupported.");
                }
                StringBuilder name = new StringBuilder(length);
                status = GetCurrentPackageFullName(ref length, name);
                if (status != 0 || name.Length == 0)
                {
                    throw new Win32Exception(status, "The fixture package name could not be observed.");
                }
                return name.ToString();
            }
            return "NoPackage";
        }

        private static void RequirePipeSlots()
        {
            foreach (int slot in new int[] { -11, -12 })
            {
                IntPtr handle = GetStdHandle(slot);
                if (handle == IntPtr.Zero || handle == new IntPtr(-1) ||
                    GetFileType(handle) != FileTypePipe)
                {
                    throw new InvalidDataException("The original standard-output handle is not a pipe.");
                }
            }
        }

        private static void CreateAndResumeExpectedDescendant(
            string caseId, string runDirectory, string nonce,
            string supportImagePath, string supportImageSha256, string namedValue,
            string quotedValue, string emptyValue, string trailingValue,
            string expiryEventName, string scriptPath, long fixtureDeadlineQpc)
        {
            string executable = Process.GetCurrentProcess().MainModule.FileName;
            if (!string.Equals(Path.GetFileName(executable), "powershell.exe",
                StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(Path.GetFileName(executable), "pwsh.exe",
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The root executable is not a PowerShell host.");
            }
            IntPtr stdout = GetStdHandle(-11);
            IntPtr stderr = GetStdHandle(-12);
            uint stdoutFlags;
            uint stderrFlags;
            if (!GetHandleInformation(stdout, out stdoutFlags) ||
                !GetHandleInformation(stderr, out stderrFlags) ||
                (stdoutFlags & 1) == 0 || (stderrFlags & 1) == 0)
            {
                throw new InvalidDataException("The original writer slots cannot be inherited unchanged.");
            }
            string childExpiry = expiryEventName == "None" ? "None" :
                @"Local\PspktContainedExpiry-" + nonce + "-Descendant";
            string[] arguments = new string[]
            {
                executable, "-NoProfile", "-NoLogo", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-File", scriptPath,
                "-CaseId", caseId, "-Role", "Descendant", "-RunDirectory", runDirectory,
                "-Nonce", nonce, "-SupportImagePath", supportImagePath,
                "-SupportImageSha256", supportImageSha256, "-NamedValue", namedValue,
                "-QuotedValue", quotedValue, "-EmptyValue", emptyValue,
                "-TrailingValue", trailingValue, "-ExpiryEventName", childExpiry, "tail-\u03b1"
            };
            StringBuilder command = new StringBuilder();
            foreach (string argument in arguments)
            {
                if (command.Length != 0)
                {
                    command.Append(' ');
                }
                command.Append(QuoteCommandArgument(argument));
            }
            if (command.Length >= 32767)
            {
                throw new InvalidDataException("The fixed descendant command exceeds the Windows bound.");
            }
            IntPtr stdin = IntPtr.Zero;
            IntPtr security = IntPtr.Zero;
            IntPtr list = IntPtr.Zero;
            IntPtr listHandles = IntPtr.Zero;
            IntPtr desktopPolicy = IntPtr.Zero;
            IntPtr environment = IntPtr.Zero;
            bool initialized = false;
            ProcessInformation child = new ProcessInformation();
            bool created = false;
            bool resumed = false;
            try
            {
                SecurityAttributes attributes = new SecurityAttributes();
                attributes.Length = (uint)Marshal.SizeOf(typeof(SecurityAttributes));
                attributes.InheritHandle = 1;
                security = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecurityAttributes)));
                Marshal.StructureToPtr(attributes, security, false);
                stdin = CreateFileW("NUL", 0x80000000, 3, security, 3, 0, IntPtr.Zero);
                if (stdin == IntPtr.Zero || stdin == new IntPtr(-1))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "The descendant NUL input could not be opened.");
                }
                IntPtr size = IntPtr.Zero;
                if (InitializeProcThreadAttributeList(IntPtr.Zero, 2, 0, ref size) ||
                    size.ToInt64() <= 0 || size.ToInt64() > 65536)
                {
                    throw new InvalidDataException("The descendant attribute-list sizing is invalid.");
                }
                list = Marshal.AllocHGlobal(size);
                if (!InitializeProcThreadAttributeList(list, 2, 0, ref size))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "The descendant attribute list could not be initialized.");
                }
                initialized = true;
                listHandles = Marshal.AllocHGlobal(IntPtr.Size * 3);
                Marshal.WriteIntPtr(listHandles, 0, stdin);
                Marshal.WriteIntPtr(listHandles, IntPtr.Size, stdout);
                Marshal.WriteIntPtr(listHandles, IntPtr.Size * 2, stderr);
                if (!UpdateProcThreadAttribute(list, 0, new IntPtr(0x20002),
                    listHandles, new IntPtr(IntPtr.Size * 3), IntPtr.Zero, IntPtr.Zero))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "The descendant exact handle list was rejected.");
                }
                desktopPolicy = Marshal.AllocHGlobal(sizeof(int));
                Marshal.WriteInt32(desktopPolicy, 2);
                if (!UpdateProcThreadAttribute(list, 0, new IntPtr(0x20012),
                    desktopPolicy, new IntPtr(sizeof(int)), IntPtr.Zero, IntPtr.Zero))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "The descendant desktop-app policy was rejected.");
                }
                environment = Marshal.StringToHGlobalUni(BuildDescendantEnvironment());
                StartupInfoEx startup = new StartupInfoEx();
                startup.Startup.Size = (uint)Marshal.SizeOf(typeof(StartupInfoEx));
                startup.Startup.Flags = 0x100;
                startup.Startup.StandardInput = stdin;
                startup.Startup.StandardOutput = stdout;
                startup.Startup.StandardError = stderr;
                startup.AttributeList = list;
                if (!CreateProcessW(executable, command, IntPtr.Zero, IntPtr.Zero,
                    true, 4 | 0x08000000 | 0x400 | 0x80000, environment,
                    runDirectory, ref startup, out child))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "The single fixed descendant creation failed.");
                }
                created = true;
                long creation;
                long exit;
                long kernel;
                long user;
                if (!GetProcessTimes(child.Process, out creation, out exit, out kernel, out user) ||
                    creation <= 0 || child.ProcessId == 0 || child.Process == IntPtr.Zero ||
                    child.Thread == IntPtr.Zero)
                {
                    throw new InvalidDataException("The held suspended descendant has no valid generation.");
                }
                bool member;
                if (!IsProcessInJob(child.Process, IntPtr.Zero, out member) || !member)
                {
                    throw new InvalidDataException("The suspended descendant did not inherit the root's job.");
                }
                JobObservation job = ObserveImmediateJob(false, fixtureDeadlineQpc);
                RequireJobPolicy(job, caseId);
                if (Array.BinarySearch(job.Members, child.ProcessId) < 0 ||
                    job.Members.Length < 2)
                {
                    throw new InvalidDataException("The held descendant is absent from the expected immediate-job census or policy.");
                }
                WriteRecord("fixture-descendant-suspended", caseId, "Descendant",
                    runDirectory, nonce, "suspended", job, child.ProcessId,
                    creation, GetCurrentProcessId());
                long custodyDeadline = Stopwatch.GetTimestamp() +
                    (long)((double)AcknowledgmentMilliseconds * Stopwatch.Frequency / 1000);
                WaitForRecordUntil("watchdog-descendant-accepted", caseId,
                    "Descendant", runDirectory, nonce, custodyDeadline,
                    child.ProcessId, creation);
                WaitForRecordUntil("orchestration-descendant-accepted", caseId,
                    "Descendant", runDirectory, nonce, custodyDeadline,
                    child.ProcessId, creation);
                if (ResumeThread(child.Thread) != 1)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "The descendant's one resume returned an unexpected count.");
                }
                resumed = true;
                CloseChecked(child.Thread, "descendant primary thread");
                child.Thread = IntPtr.Zero;
                WaitForRecordForGeneration("fixture-descendant-ready", caseId,
                    "Descendant", runDirectory, nonce, AcknowledgmentMilliseconds,
                    child.ProcessId, creation);
                if (s_retainedDescendant != IntPtr.Zero)
                {
                    throw new InvalidOperationException("The root already retains a descendant handle.");
                }
                s_retainedDescendant = child.Process;
                child.Process = IntPtr.Zero;
            }
            catch
            {
                if (created)
                {
                    if (!TerminateProcess(child.Process, ExpiryStatus) &&
                        WaitForSingleObject(child.Process, 0) != 0)
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "The failed descendant retained live custody.");
                    }
                    if (WaitForSingleObject(child.Process, AcknowledgmentMilliseconds) != 0)
                    {
                        throw new TimeoutException("The failed descendant did not retire before the root's bounded wait.");
                    }
                }
                throw;
            }
            finally
            {
                if (created && !resumed && child.Thread != IntPtr.Zero)
                {
                    CloseChecked(child.Thread, "suspended descendant thread");
                }
                if (created && child.Process != IntPtr.Zero)
                {
                    CloseChecked(child.Process, "held descendant process");
                }
                if (initialized)
                {
                    DeleteProcThreadAttributeList(list);
                }
                if (list != IntPtr.Zero) { Marshal.FreeHGlobal(list); }
                if (listHandles != IntPtr.Zero) { Marshal.FreeHGlobal(listHandles); }
                if (desktopPolicy != IntPtr.Zero) { Marshal.FreeHGlobal(desktopPolicy); }
                if (environment != IntPtr.Zero) { Marshal.FreeHGlobal(environment); }
                if (security != IntPtr.Zero) { Marshal.FreeHGlobal(security); }
                if (stdin != IntPtr.Zero && stdin != new IntPtr(-1))
                {
                    CloseChecked(stdin, "descendant NUL input");
                }
            }
        }

        private static string BuildDescendantEnvironment()
        {
            string[] keys = new string[] { "SystemDrive", "SystemRoot", "WINDIR",
                "ProgramData", "ProgramFiles", "LOCALAPPDATA", "APPDATA",
                "TEMP", "TMP" };
            List<string> entries = new List<string>(keys.Length);
            Dictionary<string, string> captured = new Dictionary<string, string>(
                StringComparer.OrdinalIgnoreCase);
            foreach (string key in keys)
            {
                string value = Environment.GetEnvironmentVariable(key);
                if (string.IsNullOrEmpty(value) || value.Length > 8192 ||
                    value.IndexOf('\0') >= 0 || value.IndexOf('=') >= 0)
                {
                    throw new InvalidDataException("A required descendant environment input is missing or unsupported.");
                }
                captured.Add(key, value);
                entries.Add(key + "=" + value);
            }
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (string.IsNullOrEmpty(windows) || windows.Length < 3 ||
                !string.Equals(captured["SystemRoot"], windows, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(captured["WINDIR"], windows, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(captured["SystemDrive"], Path.GetPathRoot(windows).Substring(0, 2),
                    StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(captured["ProgramData"],
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(captured["ProgramFiles"],
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The descendant system values differ from the production environment rules.");
            }
            string ownedRoot = Path.GetDirectoryName(captured["TEMP"]);
            string scratchLeaf = string.IsNullOrEmpty(ownedRoot) ? null : Path.GetFileName(ownedRoot);
            if (string.IsNullOrEmpty(ownedRoot) || string.IsNullOrEmpty(scratchLeaf) ||
                !scratchLeaf.StartsWith("pspkt-contained-", StringComparison.Ordinal) ||
                scratchLeaf.Length != "pspkt-contained-".Length + 32 ||
                !IsLowerHex(scratchLeaf.Substring("pspkt-contained-".Length)) ||
                !string.Equals(captured["TEMP"], Path.Combine(ownedRoot, "temp"), StringComparison.Ordinal) ||
                !string.Equals(captured["TMP"], captured["TEMP"], StringComparison.Ordinal) ||
                !string.Equals(captured["APPDATA"],
                    Path.Combine(ownedRoot, @"appdata\roaming"), StringComparison.Ordinal) ||
                !string.Equals(captured["LOCALAPPDATA"],
                    Path.Combine(ownedRoot, @"appdata\local"), StringComparison.Ordinal))
            {
                throw new InvalidDataException("The descendant writable paths differ from the owned production scratch formula.");
            }
            entries.Sort(StringComparer.OrdinalIgnoreCase);
            string block = string.Join("\0", entries.ToArray()) + "\0\0";
            if (block.Length > 32767)
            {
                throw new InvalidDataException("The nine-key descendant environment exceeds its bounded size.");
            }
            return block;
        }

        private static string QuoteCommandArgument(string argument)
        {
            StringBuilder quoted = new StringBuilder("\"");
            int backslashes = 0;
            foreach (char character in argument)
            {
                if (character == '\\')
                {
                    backslashes++;
                }
                else if (character == '"')
                {
                    quoted.Append('\\', backslashes * 2 + 1);
                    quoted.Append('"');
                    backslashes = 0;
                }
                else
                {
                    quoted.Append('\\', backslashes);
                    backslashes = 0;
                    quoted.Append(character);
                }
            }
            quoted.Append('\\', backslashes * 2);
            return quoted.Append('"').ToString();
        }

        private static void CloseChecked(IntPtr handle, string label)
        {
            if (!CloseHandle(handle))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "The " + label + " handle could not be closed.");
            }
        }

        private static JobObservation ObserveImmediateJob(bool hostOnlyBlocker, long deadlineQpc)
        {
            int processLimit = hostOnlyBlocker ? 1 : 4;
            JobExtendedLimit limits = QueryJobStructure<JobExtendedLimit>(JobExtendedLimitInformation);
            uint requiredFlags = JobActiveLimit | JobKillOnClose;
            if (limits.Basic.ActiveProcessLimit != processLimit ||
                (hostOnlyBlocker && limits.Basic.LimitFlags != requiredFlags) ||
                (!hostOnlyBlocker && limits.Basic.LimitFlags != JobActiveLimit &&
                 limits.Basic.LimitFlags != requiredFlags))
            {
                throw new InvalidDataException("The immediate job has unsupported fixed limits or flags.");
            }
            while (Stopwatch.GetTimestamp() < deadlineQpc)
            {
                uint[] before = ReadImmediateJobPids(processLimit);
                JobBasicAccounting accounting = QueryJobStructure<JobBasicAccounting>(
                    JobBasicAccountingInformation);
                uint[] after = ReadImmediateJobPids(processLimit);
                if (accounting.TotalProcesses > processLimit)
                {
                    throw new InvalidDataException("The immediate job exceeded its cumulative generation limit.");
                }
                bool equal = before.Length == after.Length;
                for (int index = 0; equal && index < before.Length; index++)
                {
                    equal = before[index] == after[index];
                }
                if (equal && accounting.ActiveProcesses == before.Length &&
                    accounting.TotalProcesses >= accounting.ActiveProcesses)
                {
                    return new JobObservation(accounting.ActiveProcesses,
                        accounting.TotalProcesses, limits.Basic.ActiveProcessLimit,
                        limits.Basic.LimitFlags, after);
                }
                long remaining = deadlineQpc - Stopwatch.GetTimestamp();
                if (remaining > 0)
                {
                    Thread.Sleep((int)Math.Min(25, Math.Max(1,
                        (double)remaining * 1000 / Stopwatch.Frequency)));
                }
            }
            throw new TimeoutException("The immediate job PID/accounting census did not stabilize before the shared deadline.");
        }

        private static uint[] ReadImmediateJobPids(int processLimit)
        {
            int listSize = 8 + processLimit * IntPtr.Size;
            IntPtr processList = Marshal.AllocHGlobal(listSize);
            try
            {
                int returned;
                if (!QueryInformationJobObject(IntPtr.Zero, JobBasicProcessIdList,
                    processList, listSize, out returned) || returned < 8 || returned > listSize)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "The immediate job PID list is incomplete.");
                }
                uint assigned = unchecked((uint)Marshal.ReadInt32(processList, 0));
                uint listed = unchecked((uint)Marshal.ReadInt32(processList, 4));
                if (assigned == 0 || assigned > processLimit || listed != assigned ||
                    returned < 8 + (int)listed * IntPtr.Size)
                {
                    throw new InvalidDataException("The immediate job PID census is partial or unsupported.");
                }
                uint[] members = new uint[listed];
                for (int index = 0; index < members.Length; index++)
                {
                    long pid = Marshal.ReadIntPtr(processList, 8 + index * IntPtr.Size).ToInt64();
                    if (pid <= 0 || pid > uint.MaxValue)
                    {
                        throw new InvalidDataException("An immediate-job member PID is invalid.");
                    }
                    members[index] = (uint)pid;
                }
                Array.Sort(members);
                for (int index = 1; index < members.Length; index++)
                {
                    if (members[index] == members[index - 1])
                    {
                        throw new InvalidDataException("The immediate job contains a duplicate PID.");
                    }
                }
                if (Array.BinarySearch(members, GetCurrentProcessId()) < 0)
                {
                    throw new InvalidDataException("The current fixture PID is absent from its immediate job.");
                }
                return members;
            }
            finally
            {
                Marshal.FreeHGlobal(processList);
            }
        }

        private static T QueryJobStructure<T>(int informationClass) where T : struct
        {
            int size = Marshal.SizeOf(typeof(T));
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                int returned;
                if (!QueryInformationJobObject(IntPtr.Zero, informationClass, buffer,
                    size, out returned) || returned != size)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "The immediate job accounting or limits query failed.");
                }
                return (T)Marshal.PtrToStructure(buffer, typeof(T));
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        private static void WriteRecord(
            string kind, string caseId, string role, string directory,
            string nonce, string detail, JobObservation job,
            uint? reportedPid = null, long? reportedCreation = null,
            uint? reportedParent = null, string additional = null)
        {
            if (!IsRecordKind(kind) || !Directory.Exists(directory) ||
                nonce == null || nonce.Length != 32 || !IsLowerHex(nonce) ||
                !IsRecordDetail(detail))
            {
                throw new InvalidDataException("The fixture record name, directory or detail is invalid.");
            }
            long creation = reportedCreation ?? CurrentCreationTime();
            uint pid = reportedPid ?? GetCurrentProcessId();
            uint parentPid = reportedParent ?? (string.Equals(role, "Preflight",
                StringComparison.Ordinal) ? 0 : ReadCurrentParentPid());
            string content = "{\"version\":1,\"caseId\":" + QuoteJson(caseId) +
                ",\"role\":" + QuoteJson(role) + ",\"nonce\":" + QuoteJson(nonce) +
                ",\"pid\":" + Number(pid) + ",\"creation\":" + Number(creation) +
                ",\"stdoutSlot\":" + Number(string.Equals(role, "Preflight", StringComparison.Ordinal)
                    ? 0UL : unchecked((ulong)GetStdHandle(-11).ToInt64())) +
                ",\"stderrSlot\":" + Number(string.Equals(role, "Preflight", StringComparison.Ordinal)
                    ? 0UL : unchecked((ulong)GetStdHandle(-12).ToInt64())) +
                ",\"parentPid\":" + Number(parentPid) + ",\"detail\":" + QuoteJson(detail);
            if (job != null)
            {
                string[] pids = new string[job.Members.Length];
                for (int index = 0; index < pids.Length; index++)
                {
                    pids[index] = Number(job.Members[index]);
                }
                content += ",\"job-active\":" + Number(job.Active) +
                    ",\"job-total\":" + Number(job.Total) +
                    ",\"job-limit\":" + Number(job.Limit) +
                    ",\"job-flags\":" + Number(job.Flags) +
                    ",\"job-pids\":" + QuoteJson(string.Join(",", pids));
            }
            if (additional != null) { content += additional; }
            content += "}";
            byte[] bytes = s_utf8.GetBytes(content);
            if (bytes.Length > MaximumRecordBytes)
            {
                throw new InvalidDataException("The fixture record exceeds its admitted byte bound.");
            }
            string destination = Path.Combine(directory, kind + "." + role + "." + nonce + ".json");
            string pending = destination + ".pending";
            using (FileStream stream = new FileStream(pending, FileMode.CreateNew,
                FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(true);
            }
            File.Move(pending, destination);
        }

        private static void WaitForRecord(string kind, string caseId, string role,
            string directory, string nonce, int milliseconds)
        {
            WaitForRecordForGeneration(kind, caseId, role, directory, nonce,
                milliseconds, GetCurrentProcessId(), CurrentCreationTime());
        }

        private static void WaitForRecordForGeneration(string kind, string caseId, string role,
            string directory, string nonce, int milliseconds, uint expectedPid,
            long expectedCreation)
        {
            long deadline = Stopwatch.GetTimestamp() +
                (long)((double)milliseconds * Stopwatch.Frequency / 1000);
            WaitForRecordUntil(kind, caseId, role, directory, nonce, deadline,
                expectedPid, expectedCreation);
        }

        private static void WaitForRecordUntil(string kind, string caseId, string role,
            string directory, string nonce, long deadline)
        {
            WaitForRecordUntil(kind, caseId, role, directory, nonce, deadline,
                GetCurrentProcessId(), CurrentCreationTime());
        }

        private static void WaitForRecordUntil(string kind, string caseId, string role,
            string directory, string nonce, long deadline, uint expectedPid,
            long expectedCreation)
        {
            string path = Path.Combine(directory, kind + "." + role + "." + nonce + ".json");
            string required = "\"caseId\":" + QuoteJson(caseId) +
                ",\"role\":" + QuoteJson(role) + ",\"nonce\":" + QuoteJson(nonce) +
                ",\"pid\":" + Number(expectedPid) +
                ",\"creation\":" + Number(expectedCreation);
            while (Stopwatch.GetTimestamp() < deadline)
            {
                if (File.Exists(path))
                {
                    byte[] bytes;
                    using (FileStream stream = new FileStream(path, FileMode.Open,
                        FileAccess.Read, FileShare.Read))
                    {
                        if (stream.Length <= 0 || stream.Length > MaximumRecordBytes)
                        {
                            throw new InvalidDataException("An acknowledgment exceeds the record bound.");
                        }
                        bytes = new byte[(int)stream.Length];
                        int read = 0;
                        while (read < bytes.Length)
                        {
                            int next = stream.Read(bytes, read, bytes.Length - read);
                            if (next == 0)
                            {
                                throw new EndOfStreamException("An acknowledgment was incomplete.");
                            }
                            read += next;
                        }
                    }
                    string record = s_utf8.GetString(bytes);
                    if (!record.StartsWith("{\"version\":1," + required +
                        ",\"stdoutSlot\":", StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("An acknowledgment does not bind to this generation.");
                    }
                    return;
                }
                Thread.Sleep(25);
            }
            throw new TimeoutException("The fixture's bounded generation acknowledgment did not arrive.");
        }

        private static void WaitForUnsignaledExpiry(EventWaitHandle expiry)
        {
            if (expiry == null)
            {
                throw new InvalidOperationException("The silent fixture has no retained expiry event.");
            }
            if (expiry.WaitOne(ExpiryMilliseconds))
            {
                throw new InvalidDataException("The fixture expiry event was unexpectedly signaled.");
            }
            Environment.Exit(unchecked((int)ExpiryStatus));
        }

        private static void WriteExactStandardOutput(string text)
        {
            WriteExactStandardHandle(-11, s_utf8.GetBytes(text));
        }

        private static void WriteExactStandardError(string text)
        {
            WriteExactStandardHandle(-12, s_utf8.GetBytes(text));
        }

        private static void WriteRepeatedStandardHandle(int slot, int length)
        {
            byte[] block = new byte[4096];
            for (int index = 0; index < block.Length; index++)
            {
                block[index] = (byte)'X';
            }
            for (int sent = 0; sent < length; sent += block.Length)
            {
                WriteExactStandardHandle(slot, block);
            }
        }

        private static void WriteExactStandardHandle(int slot, byte[] bytes)
        {
            IntPtr handle = GetStdHandle(slot);
            int written;
            if (!WriteFile(handle, bytes, bytes.Length, out written, IntPtr.Zero) ||
                written != bytes.Length)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "The fixture standard pipe write failed.");
            }
        }

        private static string QuoteJson(string value)
        {
            if (value == null || value.Length > 8192)
            {
                throw new InvalidDataException("A fixture record string is missing or oversized.");
            }
            StringBuilder result = new StringBuilder("\"");
            foreach (char character in value)
            {
                if (character == '"' || character == '\\')
                {
                    result.Append('\\').Append(character);
                }
                else if (character < 32)
                {
                    result.Append("\\u").Append(((int)character).ToString("x4",
                        CultureInfo.InvariantCulture));
                }
                else
                {
                    result.Append(character);
                }
            }
            return result.Append('"').ToString();
        }

        private static string Number(long value)
        {
            return value.ToString(CultureInfo.InvariantCulture);
        }

        private static string Number(ulong value)
        {
            return value.ToString(CultureInfo.InvariantCulture);
        }

        private static string Number(uint value)
        {
            return value.ToString(CultureInfo.InvariantCulture);
        }

        private static bool IsLowerHex(string value)
        {
            foreach (char character in value)
            {
                if (!(character >= '0' && character <= '9') &&
                    !(character >= 'a' && character <= 'f'))
                {
                    return false;
                }
            }
            return true;
        }

        private static bool IsRecordKind(string value)
        {
            switch (value)
            {
                case "fixture-root-ready":
                case "fixture-descendant-suspended":
                case "fixture-descendant-ready":
                case "fixture-root-stimulus-ready":
                case "fixture-descendant-stimulus-ready":
                case "fixture-job-observation":
                case "fixture-job-final":
                case "fixture-configuration":
                case "fixture-marker-written":
                case "fixture-complete":
                case "preflight-bootstrap-ready":
                case "preflight-observations":
                case "preflight-configuration":
                    return true;
                default:
                    return false;
            }
        }

        private static bool IsRecordDetail(string detail)
        {
            return detail == "ready" || detail == "stimulus-ready" ||
                detail == "immediate-job" || detail == "marker-written" ||
                detail == "complete" || detail == "bootstrap-ready" ||
                detail == "suspended" || detail == "configuration";
        }

        private static long CurrentCreationTime()
        {
            long created;
            long exited;
            long kernel;
            long user;
            if (!GetProcessTimes(GetCurrentProcess(), out created, out exited, out kernel, out user) ||
                created <= 0)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "The fixture creation time was unavailable.");
            }
            return created;
        }

        private static uint ReadCurrentParentPid()
        {
            uint ownProcessId = GetCurrentProcessId();
            long ownCreation = CurrentCreationTime();
            IntPtr snapshot = IntPtr.Zero;
            IntPtr information = IntPtr.Zero;
            Exception failure = null;
            uint parentProcessId = 0;
            try
            {
                uint captureError = PssCaptureSnapshot(GetCurrentProcess(), 0, 0,
                    out snapshot);
                if (captureError != 0 || snapshot == IntPtr.Zero)
                {
                    throw new Win32Exception((int)captureError,
                        "The current-process PSS_CAPTURE_NONE snapshot failed.");
                }
                information = Marshal.AllocHGlobal(SnapshotProcessInformationBytes);
                for (int offset = 0; offset < SnapshotProcessInformationBytes; offset += 4)
                {
                    Marshal.WriteInt32(information, offset, 0);
                }
                uint queryError = PssQuerySnapshot(snapshot, 0, information,
                    SnapshotProcessInformationBytes);
                if (queryError != 0)
                {
                    throw new Win32Exception((int)queryError,
                        "The current-process PSS_QUERY_PROCESS_INFORMATION query failed.");
                }
                parentProcessId = unchecked((uint)Marshal.ReadInt32(information,
                    SnapshotParentProcessIdOffset));
                if (parentProcessId == 0 || parentProcessId == 4 || parentProcessId == ownProcessId ||
                    ownProcessId != GetCurrentProcessId() ||
                    ownCreation != CurrentCreationTime())
                {
                    throw new InvalidDataException(
                        "The current-process PSS parent observation does not bind to a stable generation.");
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
                        lock (s_unretiredSnapshots)
                        {
                            s_unretiredSnapshots.Add(snapshot);
                        }
                        Win32Exception cleanupFailure = new Win32Exception((int)freeError,
                            "The PSS snapshot did not retire; its native lease remains held.");
                        failure = failure == null ? (Exception)cleanupFailure :
                            new AggregateException("The PSS parent observation and snapshot retirement both failed.",
                                failure, cleanupFailure);
                    }
                }
            }
            if (failure != null)
            {
                throw failure;
            }
            return parentProcessId;
        }

        private sealed class JobObservation
        {
            internal readonly uint Active;
            internal readonly uint Total;
            internal readonly uint Limit;
            internal readonly uint Flags;
            internal readonly uint[] Members;

            internal JobObservation(uint active, uint total, uint limit, uint flags, uint[] members)
            {
                Active = active;
                Total = total;
                Limit = limit;
                Flags = flags;
                Members = members;
            }
        }

        private sealed class CancellationWitnessState
        {
            internal readonly CancellationTokenSource Cancellation;
            internal readonly string RunDirectory;
            internal readonly string Nonce;
            internal readonly long DeadlineQpc;
            internal readonly Thread Worker;
            internal Exception Failure;
            internal long ReadyQpc;
            internal long CancelQpc;
            internal uint RootPid;
            internal long RootCreation;
            internal string RecordSha256;
            internal int CompletionAttempted;

            internal CancellationWitnessState(CancellationTokenSource cancellation,
                string runDirectory, string nonce, long deadlineQpc)
            {
                Cancellation = cancellation;
                RunDirectory = runDirectory;
                Nonce = nonce;
                DeadlineQpc = deadlineQpc;
                Worker = new Thread(delegate() { ObserveReadinessAndCancel(this); });
                Worker.IsBackground = true;
            }
        }

        private sealed class PermitReader
        {
            private readonly string _text;
            private int _position;

            internal PermitReader(string text)
            {
                _text = text;
            }

            internal void Require(string literal)
            {
                if (_position + literal.Length > _text.Length ||
                    string.CompareOrdinal(_text, _position, literal, 0,
                        literal.Length) != 0)
                {
                    throw new InvalidDataException("A canonical permit field, order or delimiter differs.");
                }
                _position += literal.Length;
            }

            internal void RequireQuotedExact(string value)
            {
                Require("\"" + value + "\"");
            }

            internal uint ReadUInt32(bool zeroAllowed)
            {
                ulong number = ReadUnsignedNumber(zeroAllowed);
                if (number > uint.MaxValue)
                {
                    throw new InvalidDataException("A canonical permit PID or count overflowed.");
                }
                return (uint)number;
            }

            internal long ReadInt64(bool zeroAllowed)
            {
                ulong number = ReadUnsignedNumber(zeroAllowed);
                if (number > long.MaxValue)
                {
                    throw new InvalidDataException("A canonical permit creation time or deadline overflowed.");
                }
                return (long)number;
            }

            internal ulong ReadUInt64(bool zeroAllowed)
            {
                return ReadUnsignedNumber(zeroAllowed);
            }

            internal uint[] ReadPids(int maximum)
            {
                Require("[");
                List<uint> pids = new List<uint>(maximum);
                if (_position < _text.Length && _text[_position] != ']')
                {
                    for (;;)
                    {
                        uint pid = ReadUInt32(false);
                        if (pids.Count >= maximum ||
                            (pids.Count != 0 && pid <= pids[pids.Count - 1]))
                        {
                            throw new InvalidDataException("The canonical permit PID set is unsorted or oversized.");
                        }
                        pids.Add(pid);
                        if (_position >= _text.Length || _text[_position] != ',')
                        {
                            break;
                        }
                        _position++;
                    }
                }
                Require("]");
                return pids.ToArray();
            }

            internal void RequireEnd()
            {
                if (_position != _text.Length)
                {
                    throw new InvalidDataException("The canonical permit observation contains trailing fields or bytes.");
                }
            }

            private ulong ReadUnsignedNumber(bool zeroAllowed)
            {
                if (_position >= _text.Length)
                {
                    throw new InvalidDataException("The canonical permit number is absent.");
                }
                int first = _position;
                if (_text[_position] == '0')
                {
                    _position++;
                    if (_position < _text.Length && _text[_position] >= '0' &&
                        _text[_position] <= '9')
                    {
                        throw new InvalidDataException("A canonical permit number has leading zeros.");
                    }
                    if (!zeroAllowed)
                    {
                        throw new InvalidDataException("A required positive permit number is zero.");
                    }
                    return 0;
                }
                if (_text[_position] < '1' || _text[_position] > '9')
                {
                    throw new InvalidDataException("The canonical permit number is not decimal.");
                }
                do
                {
                    _position++;
                }
                while (_position < _text.Length && _text[_position] >= '0' &&
                    _text[_position] <= '9');
                ulong number;
                if (!ulong.TryParse(_text.Substring(first, _position - first),
                    NumberStyles.None, CultureInfo.InvariantCulture, out number))
                {
                    throw new InvalidDataException("A canonical permit decimal value overflowed.");
                }
                return number;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JobBasicLimit
        {
            internal long PerProcessUserTimeLimit;
            internal long PerJobUserTimeLimit;
            internal uint LimitFlags;
            internal UIntPtr MinimumWorkingSetSize;
            internal UIntPtr MaximumWorkingSetSize;
            internal uint ActiveProcessLimit;
            internal UIntPtr Affinity;
            internal uint PriorityClass;
            internal uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JobIoCounters
        {
            internal ulong ReadOperationCount;
            internal ulong WriteOperationCount;
            internal ulong OtherOperationCount;
            internal ulong ReadTransferCount;
            internal ulong WriteTransferCount;
            internal ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JobExtendedLimit
        {
            internal JobBasicLimit Basic;
            internal JobIoCounters IoCounters;
            internal UIntPtr ProcessMemoryLimit;
            internal UIntPtr JobMemoryLimit;
            internal UIntPtr PeakProcessMemoryUsed;
            internal UIntPtr PeakJobMemoryUsed;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JobBasicAccounting
        {
            internal long TotalUserTime;
            internal long TotalKernelTime;
            internal long ThisPeriodTotalUserTime;
            internal long ThisPeriodTotalKernelTime;
            internal uint TotalPageFaultCount;
            internal uint TotalProcesses;
            internal uint ActiveProcesses;
            internal uint TotalTerminatedProcesses;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            internal uint Length;
            internal IntPtr SecurityDescriptor;
            internal int InheritHandle;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInfo
        {
            internal uint Size;
            internal IntPtr Reserved;
            internal IntPtr Desktop;
            internal IntPtr Title;
            internal uint X;
            internal uint Y;
            internal uint XSize;
            internal uint YSize;
            internal uint XCountChars;
            internal uint YCountChars;
            internal uint FillAttribute;
            internal uint Flags;
            internal ushort ShowWindow;
            internal ushort Reserved2;
            internal IntPtr Reserved2Pointer;
            internal IntPtr StandardInput;
            internal IntPtr StandardOutput;
            internal IntPtr StandardError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInfoEx
        {
            internal StartupInfo Startup;
            internal IntPtr AttributeList;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInformation
        {
            internal IntPtr Process;
            internal IntPtr Thread;
            internal uint ProcessId;
            internal uint ThreadId;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(string path, uint access, uint sharing,
            IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessW(string application, StringBuilder command,
            IntPtr processAttributes, IntPtr threadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint creationFlags,
            IntPtr environment, string workingDirectory, ref StartupInfoEx startup,
            out ProcessInformation information);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll")]
        private static extern void DeleteProcThreadAttributeList(IntPtr list);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetHandleInformation(IntPtr handle, out uint flags);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool InitializeProcThreadAttributeList(IntPtr list,
            int attributes, int flags, ref IntPtr size);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsProcessInJob(IntPtr process, IntPtr job,
            [MarshalAs(UnmanagedType.Bool)] out bool member);

        [DllImport("kernel32.dll")]
        private static extern uint ResumeThread(IntPtr thread);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateProcess(IntPtr process, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags,
            IntPtr attribute, IntPtr value, IntPtr size, IntPtr previous, IntPtr returned);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentProcessId();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr process, out long creation,
            out long exit, out long kernel, out long user);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int standardHandle);

        [DllImport("kernel32.dll", EntryPoint = "GetCommandLineW", ExactSpelling = true)]
        private static extern IntPtr GetCommandLineW();

        [DllImport("shell32.dll", EntryPoint = "CommandLineToArgvW",
            ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CommandLineToArgvW(IntPtr commandLine, out int argumentCount);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr memory);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetFileType(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool PeekNamedPipe(IntPtr pipe, IntPtr buffer,
            uint bufferLength, IntPtr bytesRead, out uint bytesAvailable,
            IntPtr bytesRemaining);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReadFile(IntPtr handle, [Out] byte[] bytes,
            uint requested, out uint read, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool WriteFile(IntPtr handle, byte[] buffer,
            int length, out int written, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(IntPtr job, int informationClass,
            IntPtr buffer, int bufferLength, out int returnedLength);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetCurrentPackageFullName(ref int length, StringBuilder fullName);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint PssCaptureSnapshot(IntPtr process, uint captureFlags,
            uint threadContextFlags, out IntPtr snapshot);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint PssQuerySnapshot(IntPtr snapshot, int informationClass,
            IntPtr buffer, uint bufferLength);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint PssFreeSnapshot(IntPtr process, IntPtr snapshot);
    }
}

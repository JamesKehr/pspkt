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
using Pspkt.Certification.ProcessContainment.Launch;
using Pspkt.Certification.ProcessContainment.Streams;

namespace Pspkt.Certification.ProcessContainment.Qualification
{
    public static class ComponentControls
    {
        private static readonly List<ContainedOutputPipe> s_unretiredPipes = new List<ContainedOutputPipe>();
        private static readonly List<IntPtr> s_unretiredArgumentBlocks = new List<IntPtr>();
        private static readonly UTF8Encoding s_permitUtf8 = new UTF8Encoding(false, true);

        public static string[] ReceiveHostPermit(byte expectedKind, string expectedCaseId,
            string expectedRole, string runDirectory, string nonce, string sourceManifestSha256,
            string[] imageNames, string[] imageDigests, long componentDeadlineQpc)
        {
            if (expectedKind != 4 ||
                !string.Equals(expectedRole, "PureComponent", StringComparison.Ordinal) ||
                !IsPureComponentCase(expectedCaseId) ||
                !IsLowerHex(nonce, 32) || !IsLowerHex(sourceManifestSha256, 64) ||
                imageNames == null || imageDigests == null || imageNames.Length != 1 ||
                imageDigests.Length != 1 ||
                !string.Equals(imageNames[0], "component.dll", StringComparison.Ordinal) ||
                !IsLowerHex(imageDigests[0], 64))
            {
                throw new InvalidDataException("The private component permit has an unapproved kind, case or image.");
            }
            RequirePermitDirectory(runDirectory);
            string executable = RequireHostArguments(expectedCaseId, expectedRole, runDirectory, nonce);
            RequireClosedHostEnvironment(Environment.GetEnvironmentVariables(), runDirectory, executable);
            uint hostPid = GetCurrentProcessId();
            long hostCreation = CurrentCreationTime();
            long now = Stopwatch.GetTimestamp();
            if (componentDeadlineQpc <= now || Stopwatch.Frequency <= 0 ||
                ((double)componentDeadlineQpc - now) * 1000 / Stopwatch.Frequency > 20000)
            {
                throw new InvalidDataException("The shared component deadline is invalid.");
            }
            byte[] frame = ReceivePermitFrame(componentDeadlineQpc);
            if (frame[0] != expectedKind)
            {
                throw new InvalidDataException("The private permit frame is not a pure component frame.");
            }
            for (int index = 0; index < 16; index++)
            {
                if (frame[index + 1] != byte.Parse(nonce.Substring(index * 2, 2),
                    NumberStyles.HexNumber, CultureInfo.InvariantCulture))
                {
                    throw new InvalidDataException("The private component permit nonce differs.");
                }
            }
            byte[] observation = ReadPermitObservation(runDirectory);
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
            string text = s_permitUtf8.GetString(observation);
            for (int index = 0; index < text.Length; index++)
            {
                if (text[index] > 127)
                {
                    throw new InvalidDataException("The component permit observation is not canonical ASCII.");
                }
            }
            ComponentPermitReader reader = new ComponentPermitReader(text);
            reader.Require("{\"version\":1,\"caseId\":");
            reader.RequireQuotedExact(expectedCaseId);
            reader.Require(",\"role\":\"PureComponent\",\"nonce\":");
            reader.RequireQuotedExact(nonce);
            reader.Require(",\"hostPid\":");
            uint observedHostPid = reader.ReadUInt32(false);
            reader.Require(",\"hostCreation\":");
            long observedCreation = reader.ReadInt64(false);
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
            long observedDeadline = reader.ReadInt64(false);
            reader.Require(",\"imageBindings\":[{\"name\":\"component.dll\",\"sha256\":");
            reader.RequireQuotedExact(imageDigests[0]);
            reader.Require("}]}");
            reader.RequireEnd();
            if (observedHostPid != hostPid || observedCreation != hostCreation ||
                (helperPid == 0) != (helperCreation == 0) ||
                (helperPid != 0 && (helperPid == hostPid || helperCreation <= 0)) ||
                outerTotal < outerActive || outerTotal > 6 ||
                outerActive != outerPids.Length ||
                Array.BinarySearch(outerPids, hostPid) < 0 ||
                (helperPid != 0 && Array.BinarySearch(outerPids, helperPid) < 0) ||
                blockerPids.Length != 1 || blockerPids[0] != hostPid ||
                observedDeadline != componentDeadlineQpc)
            {
                throw new InvalidDataException("The component permit host, outer attestation or blocker census differs.");
            }
            RequireHostOnlyBlocker(hostPid, componentDeadlineQpc);
            if (Stopwatch.GetTimestamp() >= componentDeadlineQpc)
            {
                throw new TimeoutException("The shared component deadline expired during private permit admission.");
            }
            return new string[]
            {
                "PureComponentPermit|" + expectedCaseId + "|Accepted|PrivateFrameBound",
                "SelfGenerationObserved|pid=" + hostPid.ToString(CultureInfo.InvariantCulture) +
                    "|creation=" + hostCreation.ToString(CultureInfo.InvariantCulture),
                "OuterCensusWatchdogAttested|active=" + outerActive.ToString(CultureInfo.InvariantCulture) +
                    "|total=" + outerTotal.ToString(CultureInfo.InvariantCulture) +
                    "|helperPid=" + helperPid.ToString(CultureInfo.InvariantCulture)
            };
        }

        private static bool IsPureComponentCase(string componentId)
        {
            switch (componentId)
            {
                case "Request.RequiredFieldsReject":
                case "Request.HashCanonicalityReject":
                case "Request.ExecutableLeafReject":
                case "Request.ArgumentBoundsReject":
                case "Request.TimeoutBoundsReject":
                case "Command.MissingExecutableTokenReject":
                case "Command.MissingNoProfileReject":
                case "Command.LiteralQuoteBackslashCorpus":
                case "Environment.ExactKeysAndRunPaths":
                case "Mapping.ZeroMatchesReject":
                case "Mapping.MultipleMatchesReject":
                case "Mapping.TruncatedNameReject":
                case "Mapping.QueryExhaustionReject":
                case "Mapping.DeviceOpenErrorReject":
                case "Package.CapturedMismatchReject":
                case "Stream.RetentionOverflowBound":
                case "Stream.BrokenPipeVsIoFailure":
                case "Outcome.PrimaryAndCleanupIncomplete":
                case "Job.CumulativeGenerationCeiling":
                case "Scratch.OwnedPathAndSharingRefusal":
                    return true;
                default:
                    return false;
            }
        }

        private static void RequirePermitDirectory(string directory)
        {
            if (string.IsNullOrEmpty(directory) || directory.Length > 1024 ||
                !Path.IsPathRooted(directory) || directory.StartsWith(@"\\", StringComparison.Ordinal) ||
                directory.IndexOf(':', 2) >= 0 ||
                !string.Equals(Path.GetFullPath(directory), directory,
                    StringComparison.OrdinalIgnoreCase) || !Directory.Exists(directory))
            {
                throw new InvalidDataException("The component permit directory is not an absolute plain owned path.");
            }
            string current = directory;
            while (!string.IsNullOrEmpty(current))
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                {
                    throw new InvalidDataException("A component permit directory ancestor is a reparse point.");
                }
                string parent = Path.GetDirectoryName(current.TrimEnd('\\'));
                if (string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }
                current = parent;
            }
        }

        private static string[] ReadNativeCommandLineArguments()
        {
            IntPtr rawCommand = GetCommandLineW();
            if (rawCommand == IntPtr.Zero)
            {
                throw new InvalidDataException("The native component command line is unavailable.");
            }
            int rawLength = 0;
            while (rawLength <= 32767 && Marshal.ReadInt16(rawCommand, rawLength * 2) != 0)
            {
                rawLength++;
            }
            if (rawLength == 0 || rawLength > 32767)
            {
                throw new InvalidDataException("The native component command line exceeds its bound.");
            }
            int count;
            IntPtr nativeArguments = CommandLineToArgvW(rawCommand, out count);
            if (nativeArguments == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(),
                    "The native component command-line tokenization failed.");
            }
            Exception primaryFailure = null;
            try
            {
                if (count < 1 || count > 64)
                {
                    throw new InvalidDataException("The native component token count exceeds its bound.");
                }
                string[] arguments = new string[count];
                for (int index = 0; index < count; index++)
                {
                    IntPtr token = Marshal.ReadIntPtr(nativeArguments, index * IntPtr.Size);
                    if (token == IntPtr.Zero)
                    {
                        throw new InvalidDataException("A native component token pointer is missing.");
                    }
                    int length = 0;
                    while (length <= 8192 && Marshal.ReadInt16(token, length * 2) != 0)
                    {
                        length++;
                    }
                    if (length > 8192)
                    {
                        throw new InvalidDataException("A native component token exceeds its bound.");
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
                        "The native component token buffer did not retire; its lease remains held.");
                    if (primaryFailure != null)
                    {
                        throw new AggregateException(
                            "Native component argument validation and token-buffer retirement both failed.",
                            primaryFailure, cleanupFailure);
                    }
                    throw cleanupFailure;
                }
            }
        }

        private static string RequireHostArguments(string caseId, string role,
            string directory, string nonce)
        {
            string[] arguments = ReadNativeCommandLineArguments();
            if (arguments.Length < 16 || arguments.Length > 64 ||
                !string.Equals(arguments[1], "-NoProfile", StringComparison.Ordinal) ||
                !string.Equals(arguments[2], "-NoLogo", StringComparison.Ordinal) ||
                !string.Equals(arguments[3], "-NonInteractive", StringComparison.Ordinal) ||
                !string.Equals(arguments[4], "-ExecutionPolicy", StringComparison.Ordinal) ||
                !string.Equals(arguments[5], "Bypass", StringComparison.Ordinal) ||
                !string.Equals(arguments[6], "-File", StringComparison.Ordinal) ||
                !string.Equals(Path.GetFileName(arguments[7]),
                    "Invoke-PspktContainmentQualificationHost.ps1",
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The component host raw argv differs from the fixed profile-disabled prefix.");
            }
            string executable = Process.GetCurrentProcess().MainModule.FileName;
            if ((!string.Equals(Path.GetFileName(executable), "powershell.exe",
                    StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(Path.GetFileName(executable), "pwsh.exe",
                    StringComparison.OrdinalIgnoreCase)) ||
                !string.Equals(Path.GetFullPath(arguments[0]), Path.GetFullPath(executable),
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The component host executable differs from its raw argv0.");
            }
            string[] names = { "-CaseId", "-Role", "-RunDirectory", "-Nonce" };
            string[] expected = { caseId, role, directory, nonce };
            for (int nameIndex = 0; nameIndex < names.Length; nameIndex++)
            {
                int occurrences = 0;
                for (int index = 8; index < arguments.Length; index++)
                {
                    if (string.Equals(arguments[index], names[nameIndex],
                        StringComparison.OrdinalIgnoreCase))
                    {
                        if (!string.Equals(arguments[index], names[nameIndex], StringComparison.Ordinal) ||
                            index + 1 >= arguments.Length ||
                            !string.Equals(arguments[index + 1], expected[nameIndex],
                                StringComparison.Ordinal))
                        {
                            throw new InvalidDataException("The component host bound argv token differs.");
                        }
                        occurrences++;
                    }
                }
                if (occurrences != 1)
                {
                    throw new InvalidDataException("The component host bound argv token is missing or repeated.");
                }
            }
            IntPtr stdout = GetStdHandle(-11);
            IntPtr stderr = GetStdHandle(-12);
            if (stdout == IntPtr.Zero || stdout == new IntPtr(-1) ||
                stderr == IntPtr.Zero || stderr == new IntPtr(-1) ||
                GetFileType(stdout) != 3 || GetFileType(stderr) != 3)
            {
                throw new InvalidDataException("The component host original output handles are not pipes.");
            }
            return executable;
        }

        private static void RequireClosedHostEnvironment(IDictionary variables,
            string runDirectory, string executablePath)
        {
            bool core = string.Equals(Path.GetFileName(executablePath), "pwsh.exe",
                StringComparison.OrdinalIgnoreCase);
            if (!core && !string.Equals(Path.GetFileName(executablePath), "powershell.exe",
                StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The component host executable is not an admitted PowerShell image.");
            }
            string[] required = { "APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles",
                "SystemDrive", "SystemRoot", "TEMP", "TMP", "WINDIR" };
            if (variables.Count != required.Length + (core ? 4 : 3))
            {
                throw new InvalidDataException("The component host environment key count differs.");
            }
            HashSet<string> allowed = new HashSet<string>(required, StringComparer.Ordinal);
            Dictionary<string, string> observed = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry item in variables)
            {
                string key = item.Key as string;
                string value = item.Value as string;
                if (key == null || value == null || (!allowed.Contains(key) &&
                    !string.Equals(key, "PSModulePath", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(key, "PSExecutionPolicyPreference", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(key, "PATHEXT", StringComparison.OrdinalIgnoreCase) &&
                    !(core && string.Equals(key, "PATH", StringComparison.OrdinalIgnoreCase))))
                {
                    throw new InvalidDataException("The component host environment contains an unapproved key.");
                }
                if (observed.ContainsKey(key))
                {
                    throw new InvalidDataException("The component host environment contains duplicate names.");
                }
                observed.Add(key, value);
            }
            foreach (string key in required)
            {
                if (!observed.ContainsKey(key) || string.IsNullOrEmpty(observed[key]))
                {
                    throw new InvalidDataException("A component host environment input is missing.");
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
                throw new InvalidDataException("The component host environment differs from its owned paths.");
            }
            if (core && (!observed.ContainsKey("PATH") ||
                !string.Equals(observed["PATH"], Path.GetDirectoryName(executablePath) + ";",
                    StringComparison.Ordinal)))
            {
                throw new InvalidDataException("The component Core host PATH differs from its admitted executable directory.");
            }
            if (!observed.ContainsKey("PSExecutionPolicyPreference") ||
                !string.Equals(observed["PSExecutionPolicyPreference"], "Bypass",
                StringComparison.Ordinal))
            {
                throw new InvalidDataException("The component host process execution policy is not Bypass.");
            }
            if (!observed.ContainsKey("PATHEXT") ||
                !string.Equals(observed["PATHEXT"], ".CPL", StringComparison.Ordinal))
            {
                throw new InvalidDataException("The component host PATHEXT is not .CPL.");
            }
            if (!observed.ContainsKey("PSModulePath") || string.IsNullOrEmpty(observed["PSModulePath"]) ||
                observed["PSModulePath"].Length > 8192 || observed["PSModulePath"].IndexOf('\0') >= 0)
            {
                throw new InvalidDataException("The component host module path is missing or unsupported.");
            }
        }

        private static byte[] ReceivePermitFrame(long deadline)
        {
            IntPtr stdin = GetStdHandle(-10);
            if (stdin == IntPtr.Zero || stdin == new IntPtr(-1) || GetFileType(stdin) != 3)
            {
                throw new InvalidDataException("The component host stdin is not the private permit pipe.");
            }
            byte[] frame = new byte[49];
            int offset = 0;
            bool eof = false;
            while (Stopwatch.GetTimestamp() < deadline)
            {
                uint available;
                if (!PeekNamedPipe(stdin, IntPtr.Zero, 0, IntPtr.Zero, out available,
                    IntPtr.Zero))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 109 && offset == frame.Length)
                    {
                        eof = true;
                        break;
                    }
                    throw new Win32Exception(error, "The component permit pipe failed before exact frame and EOF.");
                }
                if (available > 0)
                {
                    if (offset >= frame.Length || available > frame.Length - offset)
                    {
                        throw new InvalidDataException("The component private permit contains extra bytes.");
                    }
                    byte[] segment = new byte[(int)available];
                    uint read;
                    if (!ReadFile(stdin, segment, available, out read, IntPtr.Zero) ||
                        read == 0 || read > available)
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error(),
                            "The component private permit read was incomplete.");
                    }
                    Buffer.BlockCopy(segment, 0, frame, offset, (int)read);
                    offset += (int)read;
                }
                else
                {
                    long remaining = deadline - Stopwatch.GetTimestamp();
                    if (remaining > 0)
                    {
                        Thread.Sleep((int)Math.Min(25, Math.Max(1,
                            (double)remaining * 1000 / Stopwatch.Frequency)));
                    }
                }
            }
            if (!eof || offset != frame.Length)
            {
                throw new TimeoutException("The component private permit did not supply exactly forty-nine bytes and EOF.");
            }
            return frame;
        }

        private static byte[] ReadPermitObservation(string directory)
        {
            string path = Path.Combine(directory, "permit-observation.v1.json");
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidDataException("The component permit observation path is a reparse point.");
            }
            using (FileStream stream = new FileStream(path, FileMode.Open,
                FileAccess.Read, FileShare.Read))
            {
                if (stream.Length <= 0 || stream.Length > 4096)
                {
                    throw new InvalidDataException("The component permit observation exceeds its fixed bound.");
                }
                byte[] original = new byte[(int)stream.Length];
                int total = 0;
                while (total < original.Length)
                {
                    int read = stream.Read(original, total, original.Length - total);
                    if (read == 0)
                    {
                        throw new EndOfStreamException("The component permit observation became incomplete.");
                    }
                    total += read;
                }
                if (stream.ReadByte() != -1)
                {
                    throw new InvalidDataException("The component permit observation changed during admission.");
                }
                return original;
            }
        }

        private static bool IsLowerHex(string value, int length)
        {
            if (value == null || value.Length != length)
            {
                return false;
            }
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


        public static string[] RunFixedComponent(string componentId, string ownedDirectory)
        {
            if (componentId == "Stream.RetentionOverflowBound" || componentId == "Stream.BrokenPipeVsIoFailure")
            {
                return RunStreamComponent(componentId);
            }
            if (componentId == "Environment.ExactKeysAndRunPaths")
            {
                return RunEnvironmentComponent(ownedDirectory);
            }
            if (componentId == "Scratch.OwnedPathAndSharingRefusal")
            {
                return RunScratchComponent(ownedDirectory);
            }
            if (componentId == "Job.CumulativeGenerationCeiling")
            {
                ContainedLaunchOwner.RequireJobCounts(4, 4);
                ContainedLaunchOwner.RequireJobAccounting(4, 4);
                try
                {
                    ContainedLaunchOwner.RequireJobAccounting(1, 5);
                }
                catch (InvalidDataException)
                {
                    return new string[] { "CapturedDecision|Job.CumulativeGenerationCeiling|BoundaryAccepted|CumulativeRejected" };
                }
                throw new InvalidOperationException("The production job decision accepted a fifth cumulative birth.");
            }
            if (componentId == "Outcome.PrimaryAndCleanupIncomplete")
            {
                ContainedPowerShellFailure first = new ContainedPowerShellFailure("ExecutionTimeout", null, "Captured timeout.");
                ContainedPowerShellFailure later = new ContainedPowerShellFailure("CleanupFailure", 5, "Captured cleanup failure.");
                if (!object.ReferenceEquals(ContainedLaunchOwner.KeepFirstFailure(first, later), first) ||
                    ContainedLaunchOwner.ProjectOutcome(false, 1, first, ContainedPowerShellOutcome.TimedOut,
                        true, 0, true, true, true) != ContainedPowerShellOutcome.CleanupIncomplete ||
                    ContainedLaunchOwner.ProjectOutcome(true, 0, first, ContainedPowerShellOutcome.TimedOut,
                        true, 0, true, true, true) != ContainedPowerShellOutcome.TimedOut ||
                    ContainedLaunchOwner.ProjectOutcome(true, 0, null, ContainedPowerShellOutcome.Succeeded,
                        true, 0, true, true, true) != ContainedPowerShellOutcome.Succeeded)
                {
                    throw new InvalidOperationException("The production outcome decision lost a primary failure or cleanup precedence.");
                }
                return new string[] { "CapturedDecision|Outcome.PrimaryAndCleanupIncomplete|PrimaryPreserved|CleanupIncomplete|TimedOut|Succeeded" };
            }
            if (componentId == "Request.RequiredFieldsReject" ||
                componentId == "Request.HashCanonicalityReject" ||
                componentId == "Request.ExecutableLeafReject" ||
                componentId == "Request.ArgumentBoundsReject" ||
                componentId == "Request.TimeoutBoundsReject")
            {
                return RunRequestRejection(componentId, ownedDirectory);
            }
            if (componentId == "Mapping.ZeroMatchesReject" ||
                componentId == "Mapping.MultipleMatchesReject" ||
                componentId == "Mapping.TruncatedNameReject" ||
                componentId == "Mapping.QueryExhaustionReject" ||
                componentId == "Mapping.DeviceOpenErrorReject" ||
                componentId == "Package.CapturedMismatchReject")
            {
                return RunCapturedIdentityRejection(componentId);
            }
            if (componentId != "Command.LiteralQuoteBackslashCorpus" &&
                componentId != "Command.MissingExecutableTokenReject" &&
                componentId != "Command.MissingNoProfileReject")
            {
                throw new ArgumentException("The component ID is not implemented by this development image.", "componentId");
            }
            string executablePath = Path.Combine(Path.GetPathRoot(ownedDirectory), "pwsh.exe");
            string scriptPath = Path.Combine(ownedDirectory, "fixture.ps1");
            ContainedPowerShellRequest request = new ContainedPowerShellRequest(
                executablePath, new string('a', 64), "1:" + new string('0', 31) + "1",
                "NoPackage", scriptPath, new string('b', 64),
                new string[] { "", "in \"quote\"", "tail\\" },
                ownedDirectory, ownedDirectory, 10000);
            string command = ContainedCommandLine.Build(request);
            if (componentId == "Command.LiteralQuoteBackslashCorpus")
            {
                return new string[] { "CapturedDecision|Command.LiteralQuoteBackslashCorpus|Serialized|" + command };
            }
            string changedCommand;
            if (componentId == "Command.MissingExecutableTokenReject")
            {
                int prefixIndex = command.IndexOf(" \"-NoProfile\"", StringComparison.Ordinal);
                if (prefixIndex < 0)
                {
                    throw new InvalidOperationException("The fixed command stimulus lacks its required host prefix.");
                }
                changedCommand = command.Substring(prefixIndex + 1);
            }
            else
            {
                changedCommand = command.Replace("\"-NoProfile\" ", "");
                if (changedCommand == command)
                {
                    throw new InvalidOperationException("The fixed command stimulus did not remove the required switch.");
                }
            }
            try
            {
                ContainedCommandLine.RequireExact(request, changedCommand);
            }
            catch (ArgumentException exception)
            {
                if (exception.ParamName != "command")
                {
                    throw;
                }
                return new string[] { "CapturedDecision|" + componentId + "|ArgumentException|command" };
            }
            throw new InvalidOperationException("The production command decision accepted a fixed rejection stimulus.");
        }

        private static string[] RunStreamComponent(string componentId)
        {
            ContainedOutputPipe pipe = ContainedOutputPipe.Create();
            try
            {
                if (componentId == "Stream.RetentionOverflowBound")
                {
                    byte[] input = new byte[65537];
                    for (int index = 0; index < input.Length; index++) { input[index] = (byte)(index % 251); }
                    pipe.Retain(input, 65536);
                    if (pipe.Overflowed || pipe.ObservedBytes != 65536 || pipe.Snapshot().Length != 65536)
                    {
                        throw new InvalidOperationException("The production stream rejected its exact retention boundary.");
                    }
                    pipe.Retain(new byte[] { input[65536] }, 1);
                    byte[] retained = pipe.Snapshot();
                    if (!pipe.Overflowed || pipe.ObservedBytes != 65537 || retained.Length != 65536)
                    {
                        throw new InvalidOperationException("The production stream lost its overflow or observed-byte boundary.");
                    }
                    for (int index = 0; index < retained.Length; index++)
                    {
                        if (retained[index] != input[index]) { throw new InvalidOperationException("The retained stream prefix differs."); }
                    }
                    return new string[] { "Stream.RetentionOverflowBound|65536|65537|PrefixPreserved" };
                }
                if (pipe.PumpOnce() || pipe.Eof || ContainedOutputPipe.IsBrokenPipeError(6) ||
                    !ContainedOutputPipe.IsBrokenPipeError(109))
                {
                    throw new InvalidOperationException("The production stream classified pending data or another error as EOF.");
                }
                int error;
                if (!pipe.Writer.CloseChecked(out error)) { throw new Win32Exception(error, "The stream vector writer did not close."); }
                if (!pipe.PumpOnce() || !pipe.Eof)
                {
                    throw new InvalidOperationException("The production stream did not observe actual broken-pipe EOF.");
                }
                return new string[] { "Stream.BrokenPipeVsIoFailure|PendingObserved|BrokenPipeEof|OtherErrorRejected" };
            }
            finally
            {
                int readerError;
                int writerError;
                bool readerClosed = pipe.Reader.CloseChecked(out readerError);
                bool writerClosed = pipe.Writer.CloseChecked(out writerError);
                if (!readerClosed || !writerClosed)
                {
                    s_unretiredPipes.Add(pipe);
                    throw new Win32Exception(!readerClosed ? readerError : writerError, "A stream vector handle did not retire.");
                }
            }
        }

        private static string[] RunEnvironmentComponent(string ownedDirectory)
        {
            ContainedPowerShellRequest request = new ContainedPowerShellRequest(
                Path.Combine(Path.GetPathRoot(ownedDirectory), "pwsh.exe"), new string('a', 64),
                "1:00000000000000000000000000000001", "NoPackage", Path.Combine(ownedDirectory, "fixture.ps1"),
                new string('b', 64), new string[0], ownedDirectory, ownedDirectory, 10000);
            ContainedEnvironment environment = ContainedEnvironment.Reserve(request);
            ContainedLaunchOwner.RequireOwnedScratchPath(ownedDirectory, environment.ScratchDirectory);
            try
            {
                environment.Create();
                SortedDictionary<string, string> expected = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                expected.Add("APPDATA", Path.Combine(environment.ScratchDirectory, @"appdata\roaming"));
                expected.Add("LOCALAPPDATA", Path.Combine(environment.ScratchDirectory, @"appdata\local"));
                expected.Add("ProgramData", Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
                expected.Add("ProgramFiles", Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
                expected.Add("SystemDrive", Path.GetPathRoot(windows).Substring(0, 2));
                expected.Add("SystemRoot", windows);
                expected.Add("TEMP", Path.Combine(environment.ScratchDirectory, "temp"));
                expected.Add("TMP", Path.Combine(environment.ScratchDirectory, "temp"));
                expected.Add("WINDIR", windows);
                string expectedBlock = "";
                foreach (KeyValuePair<string, string> entry in expected) { expectedBlock += entry.Key + "=" + entry.Value + "\0"; }
                expectedBlock += "\0";
                if (!string.Equals(environment.Block, expectedBlock, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("The production environment differs from the exact declared nine-key formula.");
                }
                return new string[] { "Environment.ExactKeysAndRunPaths|NineKeys|ExactSystemValues|OwnedAppData|DoubleNul" };
            }
            finally
            {
                foreach (string relative in new string[] { @"appdata\roaming", @"appdata\local", "appdata", "temp", "" })
                {
                    string path = relative.Length == 0 ? environment.ScratchDirectory : Path.Combine(environment.ScratchDirectory, relative);
                    if (Directory.Exists(path)) { Directory.Delete(path, false); }
                }
            }
        }

        private static string[] RunScratchComponent(string ownedDirectory)
        {
            string scratch = Path.Combine(ownedDirectory, "pspkt-contained-" + Guid.NewGuid().ToString("N"));
            ContainedLaunchOwner.RequireOwnedScratchPath(ownedDirectory, scratch);
            bool parentRejected = false;
            try { ContainedLaunchOwner.RequireOwnedScratchPath(ownedDirectory, ownedDirectory); }
            catch (InvalidDataException) { parentRejected = true; }
            if (!parentRejected) { throw new InvalidOperationException("The production scratch decision admitted the caller's parent."); }
            Directory.CreateDirectory(scratch);
            string file = Path.Combine(scratch, "sharing-control");
            try
            {
                bool sharingObserved = false;
                using (FileStream held = new FileStream(file, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read))
                {
                    try { File.Delete(file); }
                    catch (IOException exception) { sharingObserved = ContainedLaunchOwner.IsRetryableScratchSharing(exception); }
                }
                if (!sharingObserved || ContainedLaunchOwner.IsRetryableScratchSharing(
                    new IOException("Captured access refusal.", unchecked((int)0x80070005))))
                {
                    throw new InvalidOperationException("The production scratch decision did not distinguish an actual sharing refusal.");
                }
                File.Delete(file);
                return new string[] { "Scratch.OwnedPathAndSharingRefusal|ParentRejected|SharingObserved|OtherErrorRejected|FileRetired" };
            }
            finally
            {
                if (File.Exists(file)) { File.Delete(file); }
                Directory.Delete(scratch, false);
            }
        }

        private static string[] RunRequestRejection(string componentId, string ownedDirectory)
        {
            string executablePath = Path.Combine(Path.GetPathRoot(ownedDirectory), "pwsh.exe");
            string executableDigest = new string('a', 64);
            string[] arguments = new string[] { "literal" };
            int timeout = 10000;
            string expectedParameter;
            switch (componentId)
            {
                case "Request.RequiredFieldsReject":
                    executablePath = null;
                    expectedParameter = "executablePath";
                    break;
                case "Request.HashCanonicalityReject":
                    executableDigest = new string('A', 64);
                    expectedParameter = "expectedExecutableSha256";
                    break;
                case "Request.ExecutableLeafReject":
                    executablePath = Path.Combine(Path.GetPathRoot(ownedDirectory), "not-powershell.exe");
                    expectedParameter = "executablePath";
                    break;
                case "Request.ArgumentBoundsReject":
                    arguments = new string[ContainedPowerShellRequest.MaximumArgumentCount + 1];
                    for (int index = 0; index < arguments.Length; index++)
                    {
                        arguments[index] = "literal";
                    }
                    expectedParameter = "scriptArgumentTokens";
                    break;
                case "Request.TimeoutBoundsReject":
                    timeout = ContainedPowerShellRequest.MaximumExecutionMilliseconds + 1;
                    expectedParameter = "executionTimeoutMilliseconds";
                    break;
                default:
                    throw new ArgumentException("The request component ID is not admitted.", "componentId");
            }
            try
            {
                new ContainedPowerShellRequest(executablePath, executableDigest,
                    "1:00000000000000000000000000000001", "NoPackage",
                    Path.Combine(ownedDirectory, "fixture.ps1"), new string('b', 64),
                    arguments, ownedDirectory, ownedDirectory, timeout);
            }
            catch (ArgumentException exception)
            {
                if (exception.ParamName != expectedParameter)
                {
                    throw;
                }
                return new string[] { "CapturedDecision|" + componentId + "|ArgumentException|" + expectedParameter };
            }
            throw new InvalidOperationException("The production request constructor accepted a fixed rejection stimulus.");
        }

        private static string[] RunCapturedIdentityRejection(string componentId)
        {
            const string expectedIdentity = "1:00000000000000000000000000000001";
            try
            {
                switch (componentId)
                {
                    case "Mapping.ZeroMatchesReject":
                        ContainedImageAdmission.RequireUniqueMappedIdentity(expectedIdentity,
                            new string[] { "1:00000000000000000000000000000002" }, true);
                        break;
                    case "Mapping.MultipleMatchesReject":
                        ContainedImageAdmission.RequireUniqueMappedIdentity(expectedIdentity,
                            new string[] { expectedIdentity, expectedIdentity }, true);
                        break;
                    case "Mapping.TruncatedNameReject":
                        ContainedImageAdmission.RequireMappedName(@"\Device\Volume\image.exe", 24, 24, 0);
                        break;
                    case "Mapping.QueryExhaustionReject":
                        ContainedImageAdmission.RequireUniqueMappedIdentity(expectedIdentity,
                            new string[] { expectedIdentity }, false);
                        break;
                    case "Mapping.DeviceOpenErrorReject":
                        ContainedImageAdmission.RequireMappedFileOpen(new IntPtr(-1), 5);
                        break;
                    case "Package.CapturedMismatchReject":
                        ContainedImageAdmission.RequireExpectedPackage("NoPackage", "Captured.Unexpected.Package");
                        break;
                    default:
                        throw new ArgumentException("The captured identity component ID is not admitted.", "componentId");
                }
            }
            catch (InvalidDataException)
            {
                if (componentId == "Mapping.DeviceOpenErrorReject")
                {
                    throw;
                }
                return new string[] { "CapturedDecision|" + componentId + "|InvalidDataException" };
            }
            catch (Win32Exception exception)
            {
                if (componentId != "Mapping.DeviceOpenErrorReject" || exception.NativeErrorCode != 5)
                {
                    throw;
                }
                return new string[] { "CapturedDecision|" + componentId + "|Win32Exception|5" };
            }
            throw new InvalidOperationException("The production identity decision accepted a fixed rejection stimulus.");
        }

        private static long CurrentCreationTime()
        {
            long creation;
            long exit;
            long kernel;
            long user;
            if (!GetProcessTimes(GetCurrentProcess(), out creation, out exit, out kernel, out user) ||
                creation <= 0)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(),
                    "The component host native creation time is unavailable.");
            }
            return creation;
        }

        private static void RequireHostOnlyBlocker(uint currentPid, long deadlineQpc)
        {
            ComponentJobLimits limits = ReadCurrentJobStructure<ComponentJobLimits>(9);
            if (limits.Basic.LimitFlags != (0x8 | 0x2000) ||
                limits.Basic.ActiveProcessLimit != 1)
            {
                throw new InvalidDataException("The immediate component blocker limits differ.");
            }
            while (Stopwatch.GetTimestamp() < deadlineQpc)
            {
                uint before = ReadBlockerPid();
                ComponentJobAccounting accounting = ReadCurrentJobStructure<ComponentJobAccounting>(1);
                uint after = ReadBlockerPid();
                if (accounting.TotalProcesses > 1)
                {
                    throw new InvalidDataException("The component blocker exceeded its cumulative generation ceiling.");
                }
                if (before == currentPid && after == currentPid &&
                    accounting.ActiveProcesses == 1 && accounting.TotalProcesses == 1)
                {
                    return;
                }
                long remaining = deadlineQpc - Stopwatch.GetTimestamp();
                if (remaining > 0)
                {
                    Thread.Sleep((int)Math.Min(25, Math.Max(1,
                        (double)remaining * 1000 / Stopwatch.Frequency)));
                }
            }
            throw new TimeoutException("The component blocker PID/accounting census did not stabilize before the shared deadline.");
        }

        private static uint ReadBlockerPid()
        {
            IntPtr processIds = Marshal.AllocHGlobal(8 + IntPtr.Size);
            try
            {
                int returned;
                if (!QueryInformationJobObject(IntPtr.Zero, 3, processIds,
                    8 + IntPtr.Size, out returned) || returned != 8 + IntPtr.Size ||
                    Marshal.ReadInt32(processIds, 0) != 1 ||
                    Marshal.ReadInt32(processIds, 4) != 1)
                {
                    throw new InvalidDataException("The immediate component blocker PID list is incomplete.");
                }
                long value = Marshal.ReadIntPtr(processIds, 8).ToInt64();
                if (value <= 0 || value > uint.MaxValue)
                {
                    throw new InvalidDataException("The immediate blocker PID is invalid.");
                }
                return (uint)value;
            }
            finally
            {
                Marshal.FreeHGlobal(processIds);
            }
        }

        private static T ReadCurrentJobStructure<T>(int informationClass) where T : struct
        {
            int size = Marshal.SizeOf(typeof(T));
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                int returned;
                if (!QueryInformationJobObject(IntPtr.Zero, informationClass, buffer,
                    size, out returned) || returned != size)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(),
                        "The immediate component blocker query failed.");
                }
                return (T)Marshal.PtrToStructure(buffer, typeof(T));
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        private sealed class ComponentPermitReader
        {
            private readonly string _text;
            private int _position;

            internal ComponentPermitReader(string text)
            {
                _text = text;
            }

            internal void Require(string literal)
            {
                if (_position + literal.Length > _text.Length ||
                    string.CompareOrdinal(_text, _position, literal, 0,
                        literal.Length) != 0)
                {
                    throw new InvalidDataException("The component permit canonical field order differs.");
                }
                _position += literal.Length;
            }

            internal void RequireQuotedExact(string value)
            {
                Require("\"" + value + "\"");
            }

            internal uint ReadUInt32(bool zeroAllowed)
            {
                ulong value = ReadUnsigned(zeroAllowed);
                if (value > uint.MaxValue)
                {
                    throw new InvalidDataException("The component permit PID or count overflowed.");
                }
                return (uint)value;
            }

            internal long ReadInt64(bool zeroAllowed)
            {
                ulong value = ReadUnsigned(zeroAllowed);
                if (value > long.MaxValue)
                {
                    throw new InvalidDataException("The component permit timestamp overflowed.");
                }
                return (long)value;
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
                            throw new InvalidDataException("The component permit PID list is unsorted or oversized.");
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
                    throw new InvalidDataException("The component permit contains extra fields or trailing bytes.");
                }
            }

            private ulong ReadUnsigned(bool zeroAllowed)
            {
                if (_position >= _text.Length)
                {
                    throw new InvalidDataException("A component permit number is absent.");
                }
                int first = _position;
                if (_text[_position] == '0')
                {
                    _position++;
                    if (_position < _text.Length && _text[_position] >= '0' &&
                        _text[_position] <= '9')
                    {
                        throw new InvalidDataException("A component permit number has leading zeros.");
                    }
                    if (!zeroAllowed)
                    {
                        throw new InvalidDataException("A required component permit number is zero.");
                    }
                    return 0;
                }
                if (_text[_position] < '1' || _text[_position] > '9')
                {
                    throw new InvalidDataException("The component permit number is not decimal.");
                }
                do
                {
                    _position++;
                }
                while (_position < _text.Length && _text[_position] >= '0' &&
                    _text[_position] <= '9');
                ulong value;
                if (!ulong.TryParse(_text.Substring(first, _position - first),
                    NumberStyles.None, CultureInfo.InvariantCulture, out value))
                {
                    throw new InvalidDataException("The component permit decimal number overflowed.");
                }
                return value;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ComponentJobLimitBasic
        {
            internal long ProcessTimeLimit;
            internal long JobTimeLimit;
            internal uint LimitFlags;
            internal UIntPtr MinimumWorkingSet;
            internal UIntPtr MaximumWorkingSet;
            internal uint ActiveProcessLimit;
            internal UIntPtr Affinity;
            internal uint PriorityClass;
            internal uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ComponentJobIoCounters
        {
            internal ulong ReadOperations;
            internal ulong WriteOperations;
            internal ulong OtherOperations;
            internal ulong ReadTransfers;
            internal ulong WriteTransfers;
            internal ulong OtherTransfers;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ComponentJobLimits
        {
            internal ComponentJobLimitBasic Basic;
            internal ComponentJobIoCounters IoCounters;
            internal UIntPtr ProcessMemoryLimit;
            internal UIntPtr JobMemoryLimit;
            internal UIntPtr PeakProcessMemory;
            internal UIntPtr PeakJobMemory;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ComponentJobAccounting
        {
            internal long TotalUserTime;
            internal long TotalKernelTime;
            internal long PeriodUserTime;
            internal long PeriodKernelTime;
            internal uint TotalPageFaultCount;
            internal uint TotalProcesses;
            internal uint ActiveProcesses;
            internal uint TotalTerminated;
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentProcessId();

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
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
            uint bufferLength, IntPtr bytesRead, out uint available, IntPtr remaining);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReadFile(IntPtr handle, [Out] byte[] buffer,
            uint requested, out uint read, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryInformationJobObject(IntPtr job, int informationClass,
            IntPtr buffer, int bufferLength, out int returnedLength);
    }
}

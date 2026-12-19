using System;
using System.Collections.Generic;
using System.Collections;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace Pspkt.Certification.ProcessContainment.Qualification
{
    public static class ContainmentQualificationLabNative
    {
        private const uint ProcessQueryInformation = 0x400;
        private const uint ProcessDuplicateHandle = 0x40;
        private const uint Synchronize = 0x100000;
        private const uint GenericRead = 0x80000000;
        private const uint FileShareRead = 1;
        private const uint OpenExisting = 3;
        private const uint JobLimitActive = 8;
        private const uint JobLimitKillOnClose = 0x2000;
        private const uint SuspendedNoWindowUnicodeExtended = 0x00000004 | 0x08000000 | 0x00000400 | 0x00080000;
        private const uint UseStandardHandles = 0x100;
        private const uint AttributeJobList = 0x0002000d;
        private const uint AttributeHandleList = 0x00020002;
        private const uint AttributeDesktopPolicy = 0x00020012;
        private const uint DuplicateSameAccess = 2;
        private const uint FileTypePipe = 3;
        private const uint WaitTimeout = 258;
        private const int JobBasicAccountingClass = 1;
        private const int JobBasicProcessListClass = 3;
        private const int JobExtendedLimitClass = 9;
        private const int FileIdInformationClass = 18;
        private static readonly IntPtr InvalidHandle = new IntPtr(-1);
        private static readonly List<object> s_unretiredCustody = new List<object>();
        public static int UnretiredCustodyCount
        {
            get { lock (s_unretiredCustody) { return s_unretiredCustody.Count; } }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public uint Length;
            public IntPtr SecurityDescriptor;
            [MarshalAs(UnmanagedType.Bool)]
            public bool InheritHandle;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct StartupInfo
        {
            public uint Size;
            public IntPtr Reserved;
            public IntPtr Desktop;
            public IntPtr Title;
            public uint X;
            public uint Y;
            public uint XSize;
            public uint YSize;
            public uint XCountChars;
            public uint YCountChars;
            public uint FillAttribute;
            public uint Flags;
            public ushort ShowWindow;
            public ushort Reserved2;
            public IntPtr Reserved2Pointer;
            public IntPtr StandardInput;
            public IntPtr StandardOutput;
            public IntPtr StandardError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInfoEx
        {
            public StartupInfo Startup;
            public IntPtr Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInformation
        {
            public IntPtr Process;
            public IntPtr Thread;
            public uint ProcessId;
            public uint ThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileTime
        {
            public uint Low;
            public uint High;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JobBasicLimit
        {
            public long PerProcessUserTime;
            public long PerJobUserTime;
            public uint Flags;
            public UIntPtr MinimumWorkingSet;
            public UIntPtr MaximumWorkingSet;
            public uint ActiveLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JobIoCounters
        {
            public ulong ReadOperations;
            public ulong WriteOperations;
            public ulong OtherOperations;
            public ulong ReadBytes;
            public ulong WriteBytes;
            public ulong OtherBytes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JobExtendedLimit
        {
            public JobBasicLimit Basic;
            public JobIoCounters Io;
            public UIntPtr ProcessMemory;
            public UIntPtr JobMemory;
            public UIntPtr PeakProcessMemory;
            public UIntPtr PeakJobMemory;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileIdInformation
        {
            public ulong VolumeSerial;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] FileId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MemoryRegion
        {
            public IntPtr BaseAddress;
            public IntPtr AllocationBase;
            public uint AllocationProtect;
            public UIntPtr RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
        }

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern IntPtr CreateJobObjectW(IntPtr attributes, IntPtr name);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetInformationJobObject(IntPtr job, int informationClass, ref JobExtendedLimit data, uint length);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryInformationJobObject(IntPtr job, int informationClass, IntPtr data,
            uint length, out uint returnedLength);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsProcessInJob(IntPtr process, IntPtr job, [MarshalAs(UnmanagedType.Bool)] out bool member);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateJobObject(IntPtr job, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateProcess(IntPtr process, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreatePipe(out IntPtr read, out IntPtr write, ref SecurityAttributes attributes, uint size);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetHandleInformation(IntPtr handle, uint mask, uint flags);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateFileW(string path, uint access, uint share, ref SecurityAttributes attributes,
            uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool InitializeProcThreadAttributeList(IntPtr attributes, int count, int flags, ref IntPtr bytes);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern void DeleteProcThreadAttributeList(IntPtr attributes);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool UpdateProcThreadAttribute(IntPtr attributes, uint flags, uint attribute,
            IntPtr value, IntPtr bytes, IntPtr previous, IntPtr returnLength);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessW(string application, StringBuilder command, IntPtr processAttributes,
            IntPtr threadAttributes, [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint creationFlags,
            IntPtr environment, string workingDirectory, ref StartupInfoEx startup, out ProcessInformation process);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern uint ResumeThread(IntPtr thread);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessTimes(IntPtr process, out FileTime created, out FileTime exited,
            out FileTime kernel, out FileTime user);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inherit,
            uint processId);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DuplicateHandle(IntPtr sourceProcess, IntPtr sourceHandle, IntPtr targetProcess,
            out IntPtr targetHandle, uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint options);

        [DllImport("kernelbase.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CompareObjectHandles(IntPtr first, IntPtr second);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern uint GetFileType(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(IntPtr handle, int informationClass,
            out FileIdInformation information, uint bytes);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint GetCurrentProcessId();

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr GetCommandLineW();

        [DllImport("shell32.dll", SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CommandLineToArgvW(IntPtr commandLine, out int argumentCount);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern IntPtr LocalFree(IntPtr allocation);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern IntPtr GetStdHandle(int standardHandle);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WriteFile(IntPtr handle, byte[] bytes, uint length, out uint written, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReadFile(IntPtr handle, byte[] bytes, uint length, out uint read, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool PeekNamedPipe(IntPtr pipe, IntPtr buffer, uint size,
            IntPtr bytesRead, out uint available, IntPtr bytesRemaining);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetExitCodeProcess(IntPtr process, out uint code);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags,
            StringBuilder buffer, ref uint capacity);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int GetPackageFullName(IntPtr process, ref uint nameLength, StringBuilder fullName);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern UIntPtr VirtualQueryEx(IntPtr process, IntPtr address,
            out MemoryRegion region, UIntPtr regionSize);

        [DllImport("psapi.dll", SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint GetMappedFileNameW(IntPtr process, IntPtr address,
            StringBuilder buffer, uint capacity);

        public static string BuildLabEnvironment(string systemDrive, string systemRoot, string windowsDirectory,
            string programData, string programFiles, string runDirectory)
        {
            if (string.IsNullOrEmpty(runDirectory) || !Path.IsPathRooted(runDirectory) ||
                !string.Equals(Path.GetFullPath(runDirectory), runDirectory, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Environment.InvalidOwnedDirectory");
            }
            ContainmentQualificationLab.RequirePlainOwnedPath(runDirectory, false);
            string[] keys = { "APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles",
                "SystemDrive", "SystemRoot", "TEMP", "TMP", "WINDIR" };
            string[] values = { Path.Combine(runDirectory, @"appdata\roaming"),
                Path.Combine(runDirectory, @"appdata\local"), programData, programFiles,
                systemDrive, systemRoot, Path.Combine(runDirectory, "temp"),
                Path.Combine(runDirectory, "temp"), windowsDirectory };
            StringBuilder environment = new StringBuilder();
            for (int index = 0; index < keys.Length; index++)
            {
                string value = values[index];
                if (string.IsNullOrEmpty(value) || value.IndexOfAny(new char[] { '\0', '\r', '\n', '=' }) >= 0 ||
                    !Path.IsPathRooted(value))
                {
                    throw new InvalidDataException("Environment.InvalidFixedValue");
                }
                environment.Append(keys[index]).Append('=').Append(value).Append('\0');
            }
            environment.Append('\0');
            if (environment.Length > 32767)
            {
                throw new InvalidDataException("Environment.BlockTooLong");
            }
            return environment.ToString();
        }

        public static LabHost StartHost(LabJob outerJob, string executablePath, string scriptPath,
            string[] afterFileTokens, string workingDirectory, string environmentBlock,
            bool preflight, string expectedExecutableIdentity, string expectedExecutableSha256,
            string expectedScriptSha256)
        {
            return StartHost(outerJob, executablePath, scriptPath, afterFileTokens, workingDirectory,
                environmentBlock, preflight, expectedExecutableIdentity, expectedExecutableSha256,
                expectedScriptSha256, 0);
        }

        public static LabHost StartHost(LabJob outerJob, string executablePath, string scriptPath,
            string[] afterFileTokens, string workingDirectory, string environmentBlock,
            bool preflight, string expectedExecutableIdentity, string expectedExecutableSha256,
            string expectedScriptSha256, long deadlineQpc)
        {
            if (deadlineQpc != 0 && Stopwatch.GetTimestamp() >= deadlineQpc)
            {
                throw new TimeoutException("Host.StartDeadlineExpired");
            }
            if (outerJob == null || outerJob.Handle == IntPtr.Zero || afterFileTokens == null ||
                string.IsNullOrEmpty(executablePath) || string.IsNullOrEmpty(scriptPath) ||
                string.IsNullOrEmpty(workingDirectory) || string.IsNullOrEmpty(environmentBlock) ||
                !Path.IsPathRooted(executablePath) || !Path.IsPathRooted(scriptPath) ||
                !Path.IsPathRooted(workingDirectory) || environmentBlock.Length > 32767 ||
                !environmentBlock.EndsWith("\0\0", StringComparison.Ordinal))
            {
                throw new InvalidDataException("Host.InvalidCreationInputs");
            }
            ContainmentQualificationLab.RequirePlainOwnedPath(workingDirectory, false);
            string leaf = Path.GetFileName(executablePath);
            if (!string.Equals(leaf, "powershell.exe", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(leaf, "pwsh.exe", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Host.InvalidExecutableLeaf");
            }
            StringBuilder command = new StringBuilder();
            string[] prefix = { executablePath, "-NoProfile", "-NoLogo", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-File", scriptPath };
            for (int index = 0; index < prefix.Length; index++)
            {
                AppendQuotedToken(command, prefix[index]);
            }
            for (int index = 0; index < afterFileTokens.Length; index++)
            {
                AppendQuotedToken(command, afterFileTokens[index]);
            }
            if (command.Length + 1 > 32767)
            {
                throw new InvalidDataException("Host.CommandLineTooLong");
            }
            if (!string.Equals(Path.GetExtension(scriptPath), ".ps1", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Host.ScriptLeafUnsupported");
            }
            FileStream executablePin = OpenAdmittedFile(executablePath,
                expectedExecutableIdentity, expectedExecutableSha256);
            FileStream scriptPin;
            try { scriptPin = OpenAdmittedFile(scriptPath, null, expectedScriptSha256); }
            catch { executablePin.Dispose(); throw; }
            IntPtr stdinRead = IntPtr.Zero;
            IntPtr stdinWrite = IntPtr.Zero;
            IntPtr stdoutRead = IntPtr.Zero;
            IntPtr stdoutWrite = IntPtr.Zero;
            IntPtr stderrRead = IntPtr.Zero;
            IntPtr stderrWrite = IntPtr.Zero;
            IntPtr list = IntPtr.Zero;
            IntPtr handles = IntPtr.Zero;
            IntPtr jobPointer = IntPtr.Zero;
            IntPtr desktopPolicy = IntPtr.Zero;
            IntPtr environment = IntPtr.Zero;
            bool initialized = false;
            ProcessInformation process = new ProcessInformation();
            bool created = false;
            SecurityAttributes inheritable = new SecurityAttributes();
            inheritable.Length = (uint)Marshal.SizeOf(typeof(SecurityAttributes));
            inheritable.InheritHandle = true;
            try
            {
                if (preflight)
                {
                    stdinRead = CreateFileW("NUL", GenericRead, FileShareRead, ref inheritable, OpenExisting, 0, IntPtr.Zero);
                    RequireHandle(stdinRead, "CreateFileW(read-only NUL)");
                }
                else
                {
                    if (!CreatePipe(out stdinRead, out stdinWrite, ref inheritable, 0) ||
                        !SetHandleInformation(stdinWrite, 1, 0))
                    {
                        throw LastError("CreatePipe(private permit)");
                    }
                }
                if (!CreatePipe(out stdoutRead, out stdoutWrite, ref inheritable, 0) ||
                    !SetHandleInformation(stdoutRead, 1, 0) ||
                    !CreatePipe(out stderrRead, out stderrWrite, ref inheritable, 0) ||
                    !SetHandleInformation(stderrRead, 1, 0))
                {
                    throw LastError("CreatePipe(owned output)");
                }
                IntPtr bytes = IntPtr.Zero;
                bool initial = InitializeProcThreadAttributeList(IntPtr.Zero, 3, 0, ref bytes);
                int sizeError = Marshal.GetLastWin32Error();
                if (initial || sizeError != 122 || bytes == IntPtr.Zero)
                {
                    throw new Win32Exception(sizeError, "InitializeProcThreadAttributeList size request failed.");
                }
                list = Marshal.AllocHGlobal(bytes);
                if (!InitializeProcThreadAttributeList(list, 3, 0, ref bytes))
                {
                    throw LastError("InitializeProcThreadAttributeList");
                }
                initialized = true;
                handles = Marshal.AllocHGlobal(IntPtr.Size * 3);
                Marshal.WriteIntPtr(handles, stdinRead);
                Marshal.WriteIntPtr(handles, IntPtr.Size, stdoutWrite);
                Marshal.WriteIntPtr(handles, IntPtr.Size * 2, stderrWrite);
                jobPointer = Marshal.AllocHGlobal(IntPtr.Size);
                Marshal.WriteIntPtr(jobPointer, outerJob.Handle);
                desktopPolicy = Marshal.AllocHGlobal(4);
                Marshal.WriteInt32(desktopPolicy, 2);
                if (!UpdateProcThreadAttribute(list, 0, AttributeJobList, jobPointer,
                    new IntPtr(IntPtr.Size), IntPtr.Zero, IntPtr.Zero) ||
                    !UpdateProcThreadAttribute(list, 0, AttributeHandleList, handles,
                        new IntPtr(IntPtr.Size * 3), IntPtr.Zero, IntPtr.Zero) ||
                    !UpdateProcThreadAttribute(list, 0, AttributeDesktopPolicy, desktopPolicy,
                        new IntPtr(4), IntPtr.Zero, IntPtr.Zero))
                {
                    throw LastError("UpdateProcThreadAttribute");
                }
                StartupInfoEx startup = new StartupInfoEx();
                startup.Startup.Size = (uint)Marshal.SizeOf(typeof(StartupInfoEx));
                startup.Startup.Flags = UseStandardHandles;
                startup.Startup.StandardInput = stdinRead;
                startup.Startup.StandardOutput = stdoutWrite;
                startup.Startup.StandardError = stderrWrite;
                startup.Attributes = list;
                if (deadlineQpc != 0 && Stopwatch.GetTimestamp() >= deadlineQpc)
                {
                    throw new TimeoutException("Host.CreateDeadlineExpired");
                }
                environment = Marshal.StringToHGlobalUni(environmentBlock);
                created = CreateProcessW(executablePath, command, IntPtr.Zero, IntPtr.Zero, true,
                    SuspendedNoWindowUnicodeExtended, environment, workingDirectory, ref startup, out process);
                if (!created)
                {
                    throw LastError("CreateProcessW(suspended in owned job)");
                }
                RequireHandle(process.Process, "CreateProcessW(original process)");
                RequireHandle(process.Thread, "CreateProcessW(original thread)");
                CloseChecked(stdinRead);
                stdinRead = IntPtr.Zero;
                CloseChecked(stdoutWrite);
                stdoutWrite = IntPtr.Zero;
                CloseChecked(stderrWrite);
                stderrWrite = IntPtr.Zero;
                long creation = GetCreation(process.Process);
                outerJob.RequireMember(process.ProcessId, process.Process, deadlineQpc);
                if (!string.Equals(GetFileIdentity(executablePin.SafeFileHandle.DangerousGetHandle()),
                    expectedExecutableIdentity, StringComparison.Ordinal) ||
                    !string.Equals(ComputeHeldSha256(executablePin), expectedExecutableSha256, StringComparison.Ordinal) ||
                    !string.Equals(ComputeHeldSha256(scriptPin), expectedScriptSha256, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Host.HeldInputChangedBeforeCreation");
                }
                RequireProcessImage(process.Process, executablePath,
                    expectedExecutableIdentity, expectedExecutableSha256);
                RequireUniqueMappedImage(process.Process, expectedExecutableIdentity);
                if (deadlineQpc != 0 && Stopwatch.GetTimestamp() >= deadlineQpc)
                {
                    throw new TimeoutException("Host.IdentityDeadlineExpired");
                }
                LabHost host = new LabHost(outerJob, process.Process, process.Thread,
                    process.ProcessId, creation, stdinWrite, stdoutRead, stderrRead,
                    executablePin, scriptPin, preflight);
                process.Process = IntPtr.Zero;
                process.Thread = IntPtr.Zero;
                stdinWrite = IntPtr.Zero;
                stdoutRead = IntPtr.Zero;
                stderrRead = IntPtr.Zero;
                executablePin = null;
                scriptPin = null;
                return host;
            }
            catch
            {
                if (created && process.Process != IntPtr.Zero)
                {
                    if (!TerminateProcess(process.Process, 0xE0530003))
                    {
                        lock (s_unretiredCustody)
                        {
                            s_unretiredCustody.Add(new object[] { process.Process, process.Thread,
                                stdinWrite, stdoutRead, stderrRead, executablePin, scriptPin });
                        }
                        process.Process = IntPtr.Zero;
                        process.Thread = IntPtr.Zero;
                        stdinWrite = IntPtr.Zero;
                        stdoutRead = IntPtr.Zero;
                        stderrRead = IntPtr.Zero;
                        executablePin = null;
                        scriptPin = null;
                    }
                    else
                    {
                        uint wait = WaitForSingleObject(process.Process, 0);
                        if (wait != 0)
                        {
                            lock (s_unretiredCustody)
                            {
                                s_unretiredCustody.Add(new object[] { process.Process, process.Thread,
                                    stdinWrite, stdoutRead, stderrRead, executablePin, scriptPin });
                            }
                            process.Process = IntPtr.Zero;
                            process.Thread = IntPtr.Zero;
                            stdinWrite = IntPtr.Zero;
                            stdoutRead = IntPtr.Zero;
                            stderrRead = IntPtr.Zero;
                            executablePin = null;
                            scriptPin = null;
                        }
                    }
                }
                throw;
            }
            finally
            {
                if (initialized) { DeleteProcThreadAttributeList(list); }
                if (list != IntPtr.Zero) { Marshal.FreeHGlobal(list); }
                if (handles != IntPtr.Zero) { Marshal.FreeHGlobal(handles); }
                if (jobPointer != IntPtr.Zero) { Marshal.FreeHGlobal(jobPointer); }
                if (desktopPolicy != IntPtr.Zero) { Marshal.FreeHGlobal(desktopPolicy); }
                if (environment != IntPtr.Zero) { Marshal.FreeHGlobal(environment); }
                if (executablePin != null) { executablePin.Dispose(); }
                if (scriptPin != null) { scriptPin.Dispose(); }
                Exception retirementFailure = null;
                IntPtr[] remaining = { stdinRead, stdoutWrite, stderrWrite, process.Thread,
                    process.Process, stdinWrite, stdoutRead, stderrRead };
                foreach (IntPtr handle in remaining)
                {
                    try { CloseChecked(handle); }
                    catch (Exception exception) { retirementFailure = exception; }
                }
                if (retirementFailure != null)
                {
                    throw new InvalidDataException("Host.CleanupIncomplete", retirementFailure);
                }
            }
        }

        private static void AppendQuotedToken(StringBuilder command, string token)
        {
            if (token == null || token.IndexOfAny(new char[] { '\0', '\r', '\n' }) >= 0 ||
                token.Length > 2048)
            {
                throw new InvalidDataException("Host.InvalidArgumentToken");
            }
            if (command.Length != 0) { command.Append(' '); }
            command.Append('"');
            int slashes = 0;
            foreach (char character in token)
            {
                if (character == '\\')
                {
                    slashes++;
                }
                else
                {
                    command.Append('\\', character == '"' ? slashes * 2 + 1 : slashes);
                    slashes = 0;
                    command.Append(character);
                }
            }
            command.Append('\\', slashes * 2).Append('"');
        }

        private static FileStream OpenAdmittedFile(string path, string expectedIdentity, string expectedDigest)
        {
            return OpenAdmittedFile(path, expectedIdentity, expectedDigest, int.MaxValue);
        }

        private static FileStream OpenAdmittedFile(string path, string expectedIdentity,
            string expectedDigest, int maximumBytes)
        {
            if (expectedDigest == null || expectedDigest.Length != 64)
            {
                throw new InvalidDataException("Host.MissingImagePin");
            }
            ContainmentQualificationLab.RequirePlainOwnedPath(path, true);
            FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            try
            {
                if (stream.Length <= 0 || stream.Length > maximumBytes)
                {
                    throw new InvalidDataException("Capture.PinnedFileLengthUnsupported");
                }
                string actualIdentity = GetFileIdentity(stream.SafeFileHandle.DangerousGetHandle());
                if (expectedIdentity != null &&
                    !string.Equals(actualIdentity, expectedIdentity, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Host.ImageFileIdMismatch");
                }
                if (!string.Equals(ComputeHeldSha256(stream), expectedDigest, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Host.ImageDigestMismatch");
                }
                return stream;
            }
            catch
            {
                stream.Dispose();
                throw;
            }
        }

        private static string ComputeHeldSha256(FileStream stream)
        {
            stream.Position = 0;
            using (SHA256 algorithm = SHA256.Create())
            {
                string hash = BitConverter.ToString(algorithm.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
                stream.Position = 0;
                return hash;
            }
        }

        private static void RequireProcessImage(IntPtr process, string expectedPath,
            string expectedIdentity, string expectedSha256)
        {
            using (FileStream held = OpenHeldProcessImage(process, expectedIdentity, expectedSha256))
            {
                if (!string.Equals(held.Name, expectedPath, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException("Host.ProcessImagePathMismatch");
                }
            }
        }

        private static FileStream OpenHeldProcessImage(IntPtr process, string expectedIdentity, string expectedSha256)
        {
            StringBuilder actualPath = new StringBuilder(2048);
            uint capacity = (uint)actualPath.Capacity;
            if (!QueryFullProcessImageNameW(process, 0, actualPath, ref capacity) ||
                capacity == 0 || capacity >= actualPath.Capacity)
            {
                throw new InvalidDataException("Actor.ProcessImagePathUnavailable");
            }
            FileStream held = new FileStream(actualPath.ToString(), FileMode.Open, FileAccess.Read, FileShare.Read);
            try
            {
                if (!string.Equals(GetFileIdentity(held.SafeFileHandle.DangerousGetHandle()),
                    expectedIdentity, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Actor.ImageFileIdMismatch");
                }
                using (SHA256 algorithm = SHA256.Create())
                {
                    string digest = BitConverter.ToString(algorithm.ComputeHash(held)).Replace("-", "").ToLowerInvariant();
                    if (!string.Equals(digest, expectedSha256, StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Actor.ImageSha256Mismatch");
                    }
                }
                return held;
            }
            catch
            {
                held.Dispose();
                throw;
            }
        }

            private static void RequireUniqueMappedImage(IntPtr process, string expectedIdentity)
            {
                if (IntPtr.Size != 8)
                {
                    throw new InvalidDataException("Host.MappingRequiresX64");
                }
                HashSet<ulong> visitedBases = new HashSet<ulong>();
                ulong next = 0;
                int matches = 0;
                bool completed = false;
                for (int query = 0; query < 4096; query++)
                {
                    MemoryRegion region;
                    UIntPtr received = VirtualQueryEx(process, new IntPtr(unchecked((long)next)),
                        out region, new UIntPtr((uint)Marshal.SizeOf(typeof(MemoryRegion))));
                    if (received == UIntPtr.Zero)
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error == 87) { completed = true; break; }
                        throw new Win32Exception(error, "VirtualQueryEx(held suspended host) failed.");
                    }
                    if (received.ToUInt64() < (ulong)Marshal.SizeOf(typeof(MemoryRegion)))
                    {
                        throw new InvalidDataException("Host.MappingRegionIncomplete");
                    }
                    ulong baseAddress = unchecked((ulong)region.BaseAddress.ToInt64());
                    ulong size = region.RegionSize.ToUInt64();
                    if (size == 0 || baseAddress < next || baseAddress > ulong.MaxValue - size)
                    {
                        throw new InvalidDataException("Host.MappingScanDidNotAdvance");
                    }
                    next = baseAddress + size;
                    if (region.Type != 0x1000000 || region.AllocationBase == IntPtr.Zero)
                    {
                        continue;
                    }
                    ulong allocationBase = unchecked((ulong)region.AllocationBase.ToInt64());
                    if (!visitedBases.Add(allocationBase))
                    {
                        continue;
                    }
                    StringBuilder deviceName = new StringBuilder(2048);
                    uint length = GetMappedFileNameW(process, region.AllocationBase, deviceName,
                        (uint)deviceName.Capacity);
                    if (length == 0 || length >= deviceName.Capacity ||
                        !deviceName.ToString().StartsWith(@"\Device\", StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Host.MappedFileDeviceNameUnavailable");
                    }
                    string path = @"\\?\GLOBALROOT" + deviceName.ToString();
                    using (FileStream mappedFile = new FileStream(path, FileMode.Open,
                        FileAccess.Read, FileShare.Read))
                    {
                        if (string.Equals(GetFileIdentity(mappedFile.SafeFileHandle.DangerousGetHandle()),
                            expectedIdentity, StringComparison.Ordinal))
                        {
                            matches++;
                        }
                    }
                }
                if (!completed || matches != 1)
                {
                    throw new InvalidDataException("Host.MappedImageIdentityNotUniqueOrIncomplete");
                }
            }
        private static string GetFileIdentity(IntPtr file)
        {
            FileIdInformation information;
            if (!GetFileInformationByHandleEx(file, FileIdInformationClass, out information,
                (uint)Marshal.SizeOf(typeof(FileIdInformation))) ||
                information.FileId == null || information.FileId.Length != 16)
            {
                throw LastError("GetFileInformationByHandleEx(FILE_ID_INFO)");
            }
            StringBuilder value = new StringBuilder(information.VolumeSerial.ToString(CultureInfo.InvariantCulture));
            value.Append(':');
            foreach (byte octet in information.FileId)
            {
                value.Append(octet.ToString("x2", CultureInfo.InvariantCulture));
            }
            return value.ToString();
        }

        public sealed class CurrentHostPreparationFacts
        {
            internal CurrentHostPreparationFacts(string hostExecutablePath,
                string hostExecutableSha256, string hostExecutableIdentity,
                string helperImagePath, string helperImageSha256,
                string helperImageIdentity, string observedCurrentHostPackageFullName)
            {
                HostExecutablePath = hostExecutablePath;
                HostExecutableSha256 = hostExecutableSha256;
                HostExecutableIdentity = hostExecutableIdentity;
                HelperImagePath = helperImagePath;
                HelperImageSha256 = helperImageSha256;
                HelperImageIdentity = helperImageIdentity;
                ObservedCurrentHostPackageFullName = observedCurrentHostPackageFullName;
            }

            public string HostExecutablePath { get; private set; }
            public string HostExecutableSha256 { get; private set; }
            public string HostExecutableIdentity { get; private set; }
            public string HelperImagePath { get; private set; }
            public string HelperImageSha256 { get; private set; }
            public string HelperImageIdentity { get; private set; }
            public string ObservedCurrentHostPackageFullName { get; private set; }
        }

        public static CurrentHostPreparationFacts CaptureCurrentHostPreparationFacts(
            string expectedHostPath, string expectedHostSha256,
            string approvedHelperPath, string expectedHelperSha256)
        {
            string leaf = Path.GetFileName(expectedHostPath);
            if (!string.Equals(leaf, "powershell.exe", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(leaf, "pwsh.exe", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Capture.CurrentHostLeafUnsupported");
            }
            using (FileStream hostPin = OpenAdmittedFile(expectedHostPath,
                null, expectedHostSha256, 16777216))
            using (FileStream helperPin = OpenAdmittedFile(approvedHelperPath,
                null, expectedHelperSha256, 16777216))
            {
                string hostIdentity = GetFileIdentity(hostPin.SafeFileHandle.DangerousGetHandle());
                string helperIdentity = GetFileIdentity(helperPin.SafeFileHandle.DangerousGetHandle());
                if (string.Equals(hostIdentity, helperIdentity, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Capture.HelperImageAliasesCurrentHost");
                }
                RequireProcessImage(GetCurrentProcess(), expectedHostPath,
                    hostIdentity, expectedHostSha256);
                string observedPackage = ReadProcessPackageFullName(GetCurrentProcess());
                return new CurrentHostPreparationFacts(expectedHostPath, expectedHostSha256,
                    hostIdentity, approvedHelperPath, expectedHelperSha256,
                    helperIdentity, observedPackage);
            }
        }

        public static LabJob CreateJob(int activeLimit)
        {
            if (activeLimit != 1 && activeLimit != 4 && activeLimit != 6)
            {
                throw new InvalidDataException("Job.UnsupportedLimit");
            }
            IntPtr job = CreateJobObjectW(IntPtr.Zero, IntPtr.Zero);
            RequireHandle(job, "CreateJobObjectW");
            JobExtendedLimit limits = new JobExtendedLimit();
            limits.Basic.Flags = JobLimitActive | JobLimitKillOnClose;
            limits.Basic.ActiveLimit = (uint)activeLimit;
            if (!SetInformationJobObject(job, JobExtendedLimitClass, ref limits,
                (uint)Marshal.SizeOf(typeof(JobExtendedLimit))))
            {
                int error = Marshal.GetLastWin32Error();
                CloseChecked(job);
                throw new Win32Exception(error, "SetInformationJobObject failed.");
            }
            return new LabJob(job, (uint)activeLimit);
        }

        public static LabActor OpenKnownActor(LabJob job, uint processId, long creationTime,
            string expectedFileIdentity, string expectedSha256, uint expectedParentId, bool allowDuplicate)
        {
            return OpenKnownActor(job, processId, creationTime, expectedFileIdentity,
                expectedSha256, expectedParentId, allowDuplicate, 0);
        }

        public static LabActor OpenKnownActor(LabJob job, uint processId, long creationTime,
            string expectedFileIdentity, string expectedSha256, uint expectedParentId,
            bool allowDuplicate, long deadlineQpc)
        {
            if (deadlineQpc != 0 && Stopwatch.GetTimestamp() >= deadlineQpc)
            {
                throw new TimeoutException("Actor.OpenDeadlineExpired");
            }
            if (job == null || processId == 0 || creationTime <= 0 ||
                string.IsNullOrEmpty(expectedFileIdentity) || string.IsNullOrEmpty(expectedSha256))
            {
                throw new InvalidDataException("Actor.MissingAdmission");
            }

            uint rights = ProcessQueryInformation | Synchronize;
            if (allowDuplicate)
            {
                rights |= ProcessDuplicateHandle;
            }
            IntPtr process = OpenProcess(rights, false, processId);
            RequireHandle(process, "OpenProcess(known job member)");
            FileStream image = null;
            try
            {
                RequireGeneration(process, processId, creationTime);
                job.RequireMember(processId, process, deadlineQpc);
                if (expectedParentId != 0)
                {
                    ContainmentSnapshotNative.RequireParentProcessId(process, processId, expectedParentId);
                }
                image = OpenHeldProcessImage(process, expectedFileIdentity, expectedSha256);
                RequireGeneration(process, processId, creationTime);
                return new LabActor(job, process, image, processId, creationTime, allowDuplicate);
            }
            catch
            {
                if (image != null) { image.Dispose(); }
                CloseChecked(process);
                throw;
            }
        }

        public static LabActor OpenCensusActor(LabJob job, uint processId,
            string expectedFileIdentity, string expectedSha256, bool allowDuplicate)
        {
            return OpenCensusActor(job, processId, expectedFileIdentity,
                expectedSha256, allowDuplicate, 0);
        }

        public static LabActor OpenCensusActor(LabJob job, uint processId,
            string expectedFileIdentity, string expectedSha256, bool allowDuplicate,
            long deadlineQpc)
        {
            if (job == null || processId == 0 ||
                Array.IndexOf(deadlineQpc == 0 ? job.CaptureJobObservation().ProcessIds :
                    job.CaptureJobObservation(deadlineQpc).ProcessIds, processId) < 0)
            {
                throw new InvalidDataException("Actor.NotInKnownCensus");
            }
            IntPtr preliminary = OpenProcess(ProcessQueryInformation | Synchronize, false, processId);
            RequireHandle(preliminary, "OpenProcess(census generation)");
            long creation;
            try
            {
                creation = GetCreation(preliminary);
                job.RequireMember(processId, preliminary, deadlineQpc);
            }
            finally
            {
                CloseChecked(preliminary);
            }
            return OpenKnownActor(job, processId, creation, expectedFileIdentity,
                expectedSha256, 0, allowDuplicate, deadlineQpc);
        }

        public static uint CurrentProcessId()
        {
            return GetCurrentProcessId();
        }

        public static string[] CaptureRawCommandLineTokens()
        {
            IntPtr commandLine = GetCommandLineW();
            if (commandLine == IntPtr.Zero)
            {
                throw new InvalidDataException("RawArgv.CommandLineUnavailable");
            }
            int commandLength = 0;
            while (commandLength < 32767 && Marshal.ReadInt16(commandLine, commandLength * 2) != 0)
            {
                commandLength++;
            }
            if (commandLength == 0 || commandLength >= 32767)
            {
                throw new InvalidDataException("RawArgv.CommandLineLengthUnsupported");
            }
            int count;
            IntPtr allocation = CommandLineToArgvW(commandLine, out count);
            RequireHandle(allocation, "CommandLineToArgvW");
            Exception failure = null;
            string[] arguments = null;
            try
            {
                if (count < 1 || count > 64)
                {
                    throw new InvalidDataException("RawArgv.ArgumentCountUnsupported");
                }
                arguments = new string[count];
                for (int index = 0; index < count; index++)
                {
                    IntPtr value = Marshal.ReadIntPtr(allocation, index * IntPtr.Size);
                    if (value == IntPtr.Zero)
                    {
                        throw new InvalidDataException("RawArgv.NullTokenPointer");
                    }
                    char[] characters = new char[2049];
                    int length = 0;
                    while (length < characters.Length)
                    {
                        char character = (char)Marshal.ReadInt16(value, length * 2);
                        if (character == '\0') { break; }
                        characters[length++] = character;
                    }
                    if (length == characters.Length)
                    {
                        throw new InvalidDataException("RawArgv.TokenTooLong");
                    }
                    arguments[index] = new string(characters, 0, length);
                }
            }
            catch (Exception exception)
            {
                failure = exception;
            }
            IntPtr remaining = LocalFree(allocation);
            if (remaining != IntPtr.Zero)
            {
                PreserveUnretiredCustody(remaining);
                Win32Exception releaseFailure = LastError("LocalFree(raw argv)");
                if (failure != null)
                {
                    throw new AggregateException("RawArgv.ParseAndRetirementFailed", failure, releaseFailure);
                }
                throw releaseFailure;
            }
            if (failure != null) { throw failure; }
            return arguments;
        }

        public static void PreserveUnretiredCustody(object custody)
        {
            if (custody != null)
            {
                lock (s_unretiredCustody)
                {
                    s_unretiredCustody.Add(custody);
                }
            }
        }

                public static string[] ReceiveLabComponentPermit(string caseId, string runDirectory,
                    string nonce, string sourceManifestSha256, string labImageSha256, long deadlineQpc)
                {
                    if (!IsLabComponentId(caseId) || !Regex.IsMatch(nonce ?? "", "^[0-9a-f]{32}$") ||
                        !Regex.IsMatch(sourceManifestSha256 ?? "", "^[0-9a-f]{64}$") ||
                        !Regex.IsMatch(labImageSha256 ?? "", "^[0-9a-f]{64}$") ||
                        deadlineQpc <= Stopwatch.GetTimestamp())
                    {
                        throw new InvalidDataException("Permit.LabRoleAdmissionIncomplete");
                    }
                    string executable = RequireCurrentLabHostArguments(caseId, runDirectory, nonce);
                    RequireCurrentLabHostEnvironment(Environment.GetEnvironmentVariables(), runDirectory, executable);
                    IntPtr stdin = GetStdHandle(-10);
                    RequireHandle(stdin, "GetStdHandle(private permit)");
                    if (GetFileType(stdin) != FileTypePipe)
                    {
                        throw new InvalidDataException("Permit.StdinNotOwnedPipe");
                    }
                    byte[] frame = new byte[49];
                    int offset = 0;
                    bool eof = false;
                    while (Stopwatch.GetTimestamp() < deadlineQpc)
                    {
                        uint available;
                        if (!PeekNamedPipe(stdin, IntPtr.Zero, 0, IntPtr.Zero, out available, IntPtr.Zero))
                        {
                            if (Marshal.GetLastWin32Error() == 109) { eof = true; break; }
                            throw LastError("PeekNamedPipe(private permit)");
                        }
                        if (available > 0)
                        {
                            if (offset >= frame.Length || available > frame.Length - offset)
                            {
                                throw new InvalidDataException("Permit.ExtraPrivateBytes");
                            }
                            byte[] partial = new byte[(int)available];
                            uint read;
                            if (!ReadFile(stdin, partial, available, out read, IntPtr.Zero) || read != available)
                            {
                                throw LastError("ReadFile(private permit)");
                            }
                            Buffer.BlockCopy(partial, 0, frame, offset, (int)read);
                            offset += (int)read;
                        }
                        else
                        {
                            Thread.Sleep((int)Math.Min(25, Math.Max(1,
                                (deadlineQpc - Stopwatch.GetTimestamp()) * 1000 / Stopwatch.Frequency)));
                        }
                    }
                    if (!eof || offset != frame.Length || frame[0] != 5)
                    {
                        throw new InvalidDataException("Permit.ShortOrUnclosedLabFrame");
                    }
                    for (int index = 0; index < 16; index++)
                    {
                        if (frame[index + 1] != byte.Parse(nonce.Substring(index * 2, 2),
                            NumberStyles.HexNumber, CultureInfo.InvariantCulture))
                        {
                            throw new InvalidDataException("Permit.NonceMismatch");
                        }
                    }
                    byte[] bytes = ContainmentQualificationLab.ReadImmutableReceipt(
                        Path.Combine(runDirectory, "permit-observation.v1.json"));
                    using (SHA256 algorithm = SHA256.Create())
                    {
                        byte[] digest = algorithm.ComputeHash(bytes);
                        for (int index = 0; index < digest.Length; index++)
                        {
                            if (frame[index + 17] != digest[index])
                            {
                                throw new InvalidDataException("Permit.ObservationDigestMismatch");
                            }
                        }
                    }
                    string pattern = "^\\{\"version\":1,\"caseId\":\"([A-Za-z0-9._-]+)\"," +
                        "\"role\":\"LabComponent\",\"nonce\":\"([0-9a-f]{32})\",\"hostPid\":([1-9][0-9]*)," +
                        "\"hostCreation\":([1-9][0-9]*),\"helperPid\":(0|[1-9][0-9]*)," +
                        "\"helperCreation\":(0|[1-9][0-9]*),\"outerTotal\":([1-9][0-9]*)," +
                        "\"outerActive\":([1-9][0-9]*),\"outerPids\":\\[([0-9,]+)\\]," +
                        "\"blockerPids\":\\[([1-9][0-9]*)\\],\"sourceManifestSha256\":\"([0-9a-f]{64})\"," +
                        "\"componentDeadlineQpc\":([1-9][0-9]*),\"imageBindings\":\\[\\{\"name\":\"lab.dll\"," +
                        "\"sha256\":\"([0-9a-f]{64})\"\\}\\]\\}\\z";
                    Match match = Regex.Match(new UTF8Encoding(false, true).GetString(bytes), pattern,
                        RegexOptions.CultureInvariant);
                    if (!match.Success || match.Groups[1].Value != caseId ||
                        match.Groups[2].Value != nonce ||
                        match.Groups[11].Value != sourceManifestSha256 ||
                        match.Groups[13].Value != labImageSha256)
                    {
                        throw new InvalidDataException("Permit.LabObservationMismatch");
                    }
                    uint hostId = ParseDecimalUint(match.Groups[3].Value);
                    long creation = ParseDecimalLong(match.Groups[4].Value);
                    if (hostId != GetCurrentProcessId() || creation != GetCreation(GetCurrentProcess()) ||
                        ParseDecimalUint(match.Groups[10].Value) != hostId)
                    {
                        throw new InvalidDataException("Permit.LabHostGenerationMismatch");
                    }
                    uint helperId = ParseDecimalUint(match.Groups[5].Value);
                    long helperCreation = ParseDecimalLong(match.Groups[6].Value);
                    uint outerTotal = ParseDecimalUint(match.Groups[7].Value);
                    uint outerActive = ParseDecimalUint(match.Groups[8].Value);
                    uint[] outerPids = ParseAscendingIds(match.Groups[9].Value, 6);
                    if (outerActive != outerPids.Length || outerTotal < outerActive || outerTotal > 6 ||
                        Array.IndexOf(outerPids, hostId) < 0 ||
                        ((helperId == 0) != (helperCreation == 0)) ||
                        (helperId != 0 && Array.IndexOf(outerPids, helperId) < 0))
                    {
                        throw new InvalidDataException("Permit.LabOuterAttestationMalformed");
                    }
                    long componentDeadline = ParseDecimalLong(match.Groups[12].Value);
                    long now = Stopwatch.GetTimestamp();
                    if (componentDeadline != deadlineQpc || componentDeadline <= now ||
                        componentDeadline - now > Stopwatch.Frequency * 20)
                    {
                        throw new InvalidDataException("Permit.LabDeadlineMismatch");
                    }
                    RequireImmediateBlocker(hostId, deadlineQpc);
                    return new string[] { "LabPermit|" + caseId + "|Accepted|PrivateFrameBound" };
                }

                private static bool IsLabComponentId(string caseId)
                {
                    return Array.IndexOf(new string[] { "Receipt.SharingOnlyPending",
                        "Snapshot.DocumentedAbiAndKnownPipeCompare", "Ledger.SkipDuplicateMissingReject",
                        "Environment.UnsupportedModuleInputsReject", "Policy.GroupPrecedenceReject" }, caseId) >= 0;
                }

                private static string RequireCurrentLabHostArguments(string caseId, string runDirectory, string nonce)
                {
                    string[] argv = CaptureRawCommandLineTokens();
                    string[] prefix = { "-NoProfile", "-NoLogo", "-NonInteractive",
                        "-ExecutionPolicy", "Bypass", "-File" };
                    if (argv.Length != 20 || string.IsNullOrEmpty(argv[0]) ||
                        !string.Equals(Path.GetFileName(argv[7]),
                            "Invoke-PspktContainmentQualificationHost.ps1", StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Permit.LabHostRawArgvIncomplete");
                    }
                    ContainmentQualificationLab.RequirePlainOwnedPath(argv[7], true);
                    string imagePath = Process.GetCurrentProcess().MainModule.FileName;
                    if (!string.Equals(argv[0], imagePath, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidDataException("Permit.LabRawExecutableTokenMismatch");
                    }
                    for (int index = 0; index < prefix.Length; index++)
                    {
                        if (!string.Equals(argv[index + 1], prefix[index], StringComparison.Ordinal))
                        {
                            throw new InvalidDataException("Permit.LabHostPrefixMismatch");
                        }
                    }
                    string[] keys = { "-CaseId", "-Role", "-RunDirectory", "-Nonce" };
                    string[] values = { caseId, "LabComponent", runDirectory, nonce };
                    for (int keyIndex = 0; keyIndex < keys.Length; keyIndex++)
                    {
                        if (!string.Equals(argv[8 + keyIndex * 2], keys[keyIndex],
                            StringComparison.Ordinal) ||
                            !string.Equals(argv[9 + keyIndex * 2], values[keyIndex],
                                StringComparison.Ordinal))
                        {
                            throw new InvalidDataException("Permit.LabHostArgumentOrderOrValueMismatch");
                        }
                    }
                    if (argv[16] != "-InstructionPath" ||
                        argv[18] != "-InstructionSha256")
                    {
                        throw new InvalidDataException("Permit.LabInstructionArgumentOrderMismatch");
                    }
                    ContainmentQualificationLab.RequirePlainOwnedPath(argv[17], true);
                    if (!Regex.IsMatch(argv[19], "^[0-9a-f]{64}$"))
                    {
                        throw new InvalidDataException("Permit.LabInstructionDigestMalformed");
                    }
                    return imagePath;
                }

                private static void RequireCurrentLabHostEnvironment(IDictionary variables,
                    string runDirectory, string executablePath)
                {
                    bool core = string.Equals(Path.GetFileName(executablePath), "pwsh.exe",
                        StringComparison.OrdinalIgnoreCase);
                    if (!core && !string.Equals(Path.GetFileName(executablePath), "powershell.exe",
                        StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidDataException("Permit.LabHostImageNotAdmitted");
                    }
                    string[] required = { "APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles",
                        "SystemDrive", "SystemRoot", "TEMP", "TMP", "WINDIR" };
                    if (variables.Count != required.Length + (core ? 4 : 3))
                    {
                        throw new InvalidDataException("Permit.LabEnvironmentKeyCount");
                    }
                    HashSet<string> allowed = new HashSet<string>(required, StringComparer.Ordinal);
                    Dictionary<string, string> observed = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (DictionaryEntry item in variables)
                    {
                        string name = item.Key as string;
                        string value = item.Value as string;
                        if (name == null || value == null || (!allowed.Contains(name) &&
                            !string.Equals(name, "PSModulePath", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(name, "PSExecutionPolicyPreference", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(name, "PATHEXT", StringComparison.OrdinalIgnoreCase) &&
                            !(core && string.Equals(name, "PATH", StringComparison.OrdinalIgnoreCase))))
                        {
                            throw new InvalidDataException("Permit.LabEnvironmentUnexpectedKey");
                        }
                        if (observed.ContainsKey(name))
                        {
                            throw new InvalidDataException("Permit.LabEnvironmentDuplicateName");
                        }
                        observed.Add(name, value);
                    }
                    if (!string.Equals(observed["TEMP"], Path.Combine(runDirectory, "temp"),
                        StringComparison.Ordinal) ||
                        !string.Equals(observed["TMP"], Path.Combine(runDirectory, "temp"),
                            StringComparison.Ordinal) ||
                        !string.Equals(observed["APPDATA"],
                            Path.Combine(runDirectory, @"appdata\roaming"), StringComparison.Ordinal) ||
                        !string.Equals(observed["LOCALAPPDATA"],
                            Path.Combine(runDirectory, @"appdata\local"), StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Permit.LabOwnedEnvironmentMismatch");
                    }
                    foreach (string key in required)
                    {
                        if (!observed.ContainsKey(key) || string.IsNullOrEmpty(observed[key]))
                        {
                            throw new InvalidDataException("Permit.LabEnvironmentMissingSystemValue");
                        }
                    }
                    if (core && (!observed.ContainsKey("PATH") ||
                        !string.Equals(observed["PATH"], Path.GetDirectoryName(executablePath) + ";",
                            StringComparison.Ordinal)))
                    {
                        throw new InvalidDataException("Permit.LabPathMismatch");
                    }
                    if (!observed.ContainsKey("PSExecutionPolicyPreference") ||
                        !string.Equals(observed["PSExecutionPolicyPreference"],
                            "Bypass", StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Permit.LabProcessPolicyNotBypass");
                    }
                    if (!observed.ContainsKey("PATHEXT") ||
                        !string.Equals(observed["PATHEXT"], ".CPL", StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Permit.LabPathExtMismatch");
                    }
                    if (!observed.ContainsKey("PSModulePath") ||
                        string.IsNullOrEmpty(observed["PSModulePath"]) ||
                        observed["PSModulePath"].Length > 8192 ||
                        observed["PSModulePath"].IndexOf('\0') >= 0)
                    {
                        throw new InvalidDataException("Permit.LabModulePathUnsupported");
                    }
                }

                private static uint ParseDecimalUint(string value)
                {
                    uint result;
                    if (!uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out result))
                    {
                        throw new InvalidDataException("Permit.InvalidDecimal");
                    }
                    return result;
                }

                private static long ParseDecimalLong(string value)
                {
                    long result;
                    if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out result))
                    {
                        throw new InvalidDataException("Permit.InvalidDecimal");
                    }
                    return result;
                }

                private static uint[] ParseAscendingIds(string value, int maximum)
                {
                    string[] parts = value.Split(',');
                    if (parts.Length < 1 || parts.Length > maximum)
                    {
                        throw new InvalidDataException("Permit.OuterCensusBoundExceeded");
                    }
                    uint[] ids = new uint[parts.Length];
                    for (int index = 0; index < parts.Length; index++)
                    {
                        if (!Regex.IsMatch(parts[index], "^[1-9][0-9]*$"))
                        {
                            throw new InvalidDataException("Permit.InvalidOuterPid");
                        }
                        ids[index] = ParseDecimalUint(parts[index]);
                        if (index > 0 && ids[index] <= ids[index - 1])
                        {
                            throw new InvalidDataException("Permit.UnsortedOuterCensus");
                        }
                    }
                    return ids;
                }

                private static void RequireImmediateBlocker(uint hostId, long deadlineQpc)
                {
                    IntPtr beforeIds = Marshal.AllocHGlobal(16);
                    IntPtr afterIds = Marshal.AllocHGlobal(16);
                    IntPtr extended = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(JobExtendedLimit)));
                    IntPtr accounting = Marshal.AllocHGlobal(48);
                    try
                    {
                        while (Stopwatch.GetTimestamp() < deadlineQpc)
                        {
                            uint returned;
                            if (!QueryInformationJobObject(IntPtr.Zero, JobExtendedLimitClass, extended,
                                (uint)Marshal.SizeOf(typeof(JobExtendedLimit)), out returned) ||
                                returned < Marshal.SizeOf(typeof(JobExtendedLimit)))
                            {
                                throw new InvalidDataException("Permit.LabImmediateBlockerLimitUnavailable");
                            }
                            JobExtendedLimit limits = (JobExtendedLimit)Marshal.PtrToStructure(extended,
                                typeof(JobExtendedLimit));
                            if (limits.Basic.Flags != (JobLimitActive | JobLimitKillOnClose) ||
                                limits.Basic.ActiveLimit != 1)
                            {
                                throw new InvalidDataException("Permit.LabImmediateBlockerPolicyMismatch");
                            }
                            if (!QueryInformationJobObject(IntPtr.Zero, JobBasicProcessListClass,
                                beforeIds, 16, out returned) || returned < 16 ||
                                !QueryInformationJobObject(IntPtr.Zero, JobBasicAccountingClass,
                                    accounting, 48, out returned) || returned < 48 ||
                                !QueryInformationJobObject(IntPtr.Zero, JobBasicProcessListClass,
                                    afterIds, 16, out returned) || returned < 16)
                            {
                                throw new InvalidDataException("Permit.LabImmediateBlockerCensusUnavailable");
                            }
                            uint total = unchecked((uint)Marshal.ReadInt32(accounting, 36));
                            uint active = unchecked((uint)Marshal.ReadInt32(accounting, 40));
                            if (total > 1)
                            {
                                throw new InvalidDataException("Permit.LabBlockerHadAnotherBirth");
                            }
                            if (Marshal.ReadInt32(beforeIds) == 1 &&
                                Marshal.ReadInt32(beforeIds, 4) == 1 &&
                                unchecked((ulong)Marshal.ReadInt64(beforeIds, 8)) == hostId &&
                                Marshal.ReadInt32(afterIds) == 1 &&
                                Marshal.ReadInt32(afterIds, 4) == 1 &&
                                unchecked((ulong)Marshal.ReadInt64(afterIds, 8)) == hostId &&
                                total == 1 && active == 1)
                            {
                                if (Stopwatch.GetTimestamp() >= deadlineQpc)
                                {
                                    throw new TimeoutException("Permit.LabBlockerExpiredBeforeAcceptance");
                                }
                                return;
                            }
                            Thread.Sleep((int)Math.Min(25, Math.Max(1,
                                (deadlineQpc - Stopwatch.GetTimestamp()) * 1000 / Stopwatch.Frequency)));
                        }
                        throw new TimeoutException("Permit.LabImmediateBlockerStableDeadline");
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(accounting);
                        Marshal.FreeHGlobal(extended);
                        Marshal.FreeHGlobal(afterIds);
                        Marshal.FreeHGlobal(beforeIds);
                    }
                }
        public static string CompareKnownWriters(LabActor root, ulong rootOutput, ulong rootError,
            LabActor descendant, ulong descendantOutput, ulong descendantError)
        {
            if (root == null || descendant == null || !root.CanDuplicate || !descendant.CanDuplicate)
            {
                throw new InvalidDataException("Pipe.UnheldKnownActors");
            }
            RequireSamePipe(root, rootOutput, descendant, descendantOutput);
            RequireSamePipe(root, rootError, descendant, descendantError);
            return "Pipe.SameKnownWriters";
        }

        public static string RequireKnownWriterSlots(LabActor actor, ulong stdoutSlot, ulong stderrSlot)
        {
            RequireKnownPipe(actor, stdoutSlot);
            RequireKnownPipe(actor, stderrSlot);
            return "Pipe.KnownSlotsCapturedAndReleased";
        }

        private static void RequireKnownPipe(LabActor actor, ulong slot)
        {
            if (actor == null || !actor.CanDuplicate || slot == 0 || slot > long.MaxValue)
            {
                throw new InvalidDataException("Pipe.UnheldKnownSlot");
            }
            actor.RequireStillHeld();
            IntPtr copy;
            if (!DuplicateHandle(actor.Process, new IntPtr((long)slot), GetCurrentProcess(),
                out copy, 0, false, DuplicateSameAccess))
            {
                throw LastError("DuplicateHandle(known writer)");
            }
            try
            {
                if (GetFileType(copy) != FileTypePipe)
                {
                    throw new InvalidDataException("Pipe.KnownSlotNotPipe");
                }
            }
            finally
            {
                CloseChecked(copy);
            }
        }

        public static string RunDocumentedSnapshotAndPipeComponent()
        {
            uint processId = GetCurrentProcessId();
            IntPtr process = OpenProcess(ProcessQueryInformation | ProcessDuplicateHandle | Synchronize,
                false, processId);
            RequireHandle(process, "OpenProcess(exact component rights)");
            IntPtr firstRead = IntPtr.Zero;
            IntPtr firstWrite = IntPtr.Zero;
            IntPtr secondRead = IntPtr.Zero;
            IntPtr secondWrite = IntPtr.Zero;
            IntPtr copy = IntPtr.Zero;
            SecurityAttributes attributes = new SecurityAttributes();
            attributes.Length = (uint)Marshal.SizeOf(typeof(SecurityAttributes));
            Exception failure = null;
            try
            {
                uint parent = ContainmentSnapshotNative.ReadParentProcessId(process, processId);
                if (parent == 0)
                {
                    throw new InvalidDataException("Snapshot.MissingParent");
                }
                if (!CreatePipe(out firstRead, out firstWrite, ref attributes, 0) ||
                    !CreatePipe(out secondRead, out secondWrite, ref attributes, 0) ||
                    !DuplicateHandle(process, firstWrite, GetCurrentProcess(), out copy, 0, false, DuplicateSameAccess))
                {
                    throw LastError("CreatePipe/DuplicateHandle(component known slot)");
                }
                if (GetFileType(copy) != FileTypePipe || !CompareObjectHandles(copy, firstWrite))
                {
                    throw new InvalidDataException("Pipe.ComponentSameObjectMissing");
                }
                if (CompareObjectHandles(copy, secondWrite) || Marshal.GetLastWin32Error() != 1656)
                {
                    throw new InvalidDataException("Pipe.ComponentDifferentObjectMissing");
                }
                RequireGeneration(process, processId, GetCreation(process));
            }
            catch (Exception exception)
            {
                failure = exception;
            }
            finally
            {
                IntPtr[] handles = { copy, firstRead, firstWrite, secondRead, secondWrite, process };
                for (int index = 0; index < handles.Length; index++)
                {
                    try { CloseChecked(handles[index]); }
                    catch (Exception exception) { failure = exception; }
                }
            }
            if (failure != null) { throw failure; }
            return "Snapshot.PssNoneParentAndPipeSameDifferent";
        }

        private static void RequireSamePipe(LabActor firstActor, ulong firstSlot, LabActor secondActor, ulong secondSlot)
        {
            IntPtr first = IntPtr.Zero;
            IntPtr second = IntPtr.Zero;
            Exception failure = null;
            try
            {
                if (firstSlot == 0 || secondSlot == 0 || firstSlot > long.MaxValue || secondSlot > long.MaxValue)
                {
                    throw new InvalidDataException("Pipe.InvalidKnownSlot");
                }
                firstActor.RequireStillHeld();
                secondActor.RequireStillHeld();
                if (!DuplicateHandle(firstActor.Process, new IntPtr((long)firstSlot), GetCurrentProcess(),
                    out first, 0, false, DuplicateSameAccess))
                {
                    throw LastError("DuplicateHandle(first known writer)");
                }
                if (!DuplicateHandle(secondActor.Process, new IntPtr((long)secondSlot), GetCurrentProcess(),
                    out second, 0, false, DuplicateSameAccess))
                {
                    throw LastError("DuplicateHandle(second known writer)");
                }
                if (GetFileType(first) != FileTypePipe || GetFileType(second) != FileTypePipe)
                {
                    throw new InvalidDataException("Pipe.KnownSlotNotPipe");
                }
                if (!CompareObjectHandles(first, second))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 1656)
                    {
                        throw new InvalidDataException("Pipe.KnownWritersDiffer");
                    }
                    throw new Win32Exception(error, "CompareObjectHandles failed.");
                }
            }
            catch (Exception exception)
            {
                failure = exception;
            }
            finally
            {
                try { CloseChecked(second); }
                catch (Exception exception) { failure = exception; }
                try { CloseChecked(first); }
                catch (Exception exception) { failure = exception; }
            }
            if (failure != null)
            {
                throw failure;
            }
        }

        private static void RequireHandle(IntPtr handle, string operation)
        {
            if (handle == IntPtr.Zero || handle == InvalidHandle)
            {
                throw LastError(operation);
            }
        }

        private static Win32Exception LastError(string operation)
        {
            return new Win32Exception(Marshal.GetLastWin32Error(), operation + " failed.");
        }

        private static void CloseChecked(IntPtr handle)
        {
            if (handle != IntPtr.Zero && handle != InvalidHandle && !CloseHandle(handle))
            {
                Win32Exception failure = LastError("CloseHandle");
                PreserveUnretiredCustody(handle);
                throw failure;
            }
        }

        private static long GetCreation(IntPtr process)
        {
            FileTime created;
            FileTime exited;
            FileTime kernel;
            FileTime user;
            if (!GetProcessTimes(process, out created, out exited, out kernel, out user))
            {
                throw LastError("GetProcessTimes");
            }
            return (long)(((ulong)created.High << 32) | created.Low);
        }

        private static void RequireGeneration(IntPtr process, uint processId, long creation)
        {
            if (GetCreation(process) != creation)
            {
                throw new InvalidDataException("Actor.GenerationChanged:" + processId.ToString(CultureInfo.InvariantCulture));
            }
        }

        private static void RequirePackageOnProcess(IntPtr process, string expectedPackage)
        {
            if (string.IsNullOrEmpty(expectedPackage) || process == IntPtr.Zero)
            {
                throw new InvalidDataException("Actor.PackageExpectationMissing");
            }
            uint length = 0;
            int firstError = GetPackageFullName(process, ref length, null);
            if (string.Equals(expectedPackage, "NoPackage", StringComparison.Ordinal))
            {
                if (firstError != 15700)
                {
                    throw new Win32Exception(firstError, "The held process was unexpectedly packaged.");
                }
                return;
            }
            if (firstError != 122 || length < 2 || length > 1024)
            {
                throw new Win32Exception(firstError, "GetPackageFullName size query failed.");
            }
            StringBuilder observed = new StringBuilder((int)length);
            int secondError = GetPackageFullName(process, ref length, observed);
            if (secondError != 0 ||
                !string.Equals(observed.ToString(), expectedPackage, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Actor.PackageFullNameMismatch");
            }
        }

        private static string ReadProcessPackageFullName(IntPtr process)
        {
            if (process == IntPtr.Zero)
            {
                throw new InvalidDataException("Capture.PackageProcessMissing");
            }
            uint length = 0;
            int firstError = GetPackageFullName(process, ref length, null);
            if (firstError == 15700)
            {
                return "NoPackage";
            }
            if (firstError != 122 || length < 2 || length > 4096)
            {
                throw new Win32Exception(firstError, "The process package size query failed or exceeded its bound.");
            }
            uint requiredLength = length;
            StringBuilder observed = new StringBuilder((int)length);
            int secondError = GetPackageFullName(process, ref length, observed);
            string fullName = observed.ToString();
            if (secondError != 0 || length < 2 || length > requiredLength ||
                fullName.Length == 0 || fullName.IndexOf('\0') >= 0)
            {
                throw new InvalidDataException("Capture.PackageFullNameUnavailableOrTruncated");
            }
            return fullName;
        }

        public sealed class LabActor
        {
            private readonly LabJob _job;
            private IntPtr _process;
            private FileStream _image;
            private readonly uint _processId;
            private readonly long _creation;
            private readonly bool _canDuplicate;

            internal LabActor(LabJob job, IntPtr process, FileStream image, uint processId,
                long creation, bool canDuplicate)
            {
                _job = job;
                _process = process;
                _image = image;
                _processId = processId;
                _creation = creation;
                _canDuplicate = canDuplicate;
            }

            internal IntPtr Process { get { return _process; } }
            internal bool CanDuplicate { get { return _canDuplicate; } }
            public uint ProcessId { get { return _processId; } }
            public long CreationTime { get { return _creation; } }
            public bool ResourcesRetired { get { return _process == IntPtr.Zero && _image == null; } }

            public void RequireStillHeld()
            {
                RequireStillHeld(0);
            }

            public void RequireStillHeld(long deadlineQpc)
            {
                if (_process == IntPtr.Zero)
                {
                    throw new InvalidDataException("Actor.Retired");
                }
                RequireGeneration(_process, _processId, _creation);
                _job.RequireMember(_processId, _process, deadlineQpc);
            }

            public bool HasExited()
            {
                if (_process == IntPtr.Zero)
                {
                    throw new InvalidDataException("Actor.Retired");
                }
                uint wait = WaitForSingleObject(_process, 0);
                if (wait != 0 && wait != WaitTimeout)
                {
                    throw LastError("WaitForSingleObject(held actor)");
                }
                return wait == 0;
            }

            public uint RequireExitCode()
            {
                if (!HasExited())
                {
                    throw new InvalidDataException("Actor.ExitNotObserved");
                }
                uint code;
                if (!GetExitCodeProcess(_process, out code))
                {
                    throw LastError("GetExitCodeProcess(held actor)");
                }
                return code;
            }

            public void RequirePackage(string expectedPackage)
            {
                RequireGeneration(_process, _processId, _creation);
                RequirePackageOnProcess(_process, expectedPackage);
                RequireGeneration(_process, _processId, _creation);
            }

            public void CloseAfterExit()
            {
                if (!HasExited())
                {
                    throw new InvalidDataException("Actor.StillRunning");
                }
                CloseChecked(_process);
                _process = IntPtr.Zero;
                _image.Dispose();
                _image = null;
            }
        }

        public sealed class LabHost
        {
            private readonly LabJob _outerJob;
            private IntPtr _process;
            private IntPtr _thread;
            private IntPtr _permitWriter;
            private IntPtr _stdoutReader;
            private IntPtr _stderrReader;
            private readonly uint _processId;
            private readonly long _creation;
            private readonly bool _preflight;
            private bool _resumed;
            private bool _stdoutEof;
            private bool _stderrEof;
            private long? _stdoutEofObservedQpc;
            private long? _stderrEofObservedQpc;
            private readonly MemoryStream _stdout = new MemoryStream();
            private readonly MemoryStream _stderr = new MemoryStream();
            private FileStream _executablePin;
            private FileStream _scriptPin;

            internal LabHost(LabJob outerJob, IntPtr process, IntPtr thread,
                uint processId, long creation, IntPtr permitWriter,
                IntPtr stdoutReader, IntPtr stderrReader,
                FileStream executablePin, FileStream scriptPin, bool preflight)
            {
                _outerJob = outerJob;
                _process = process;
                _thread = thread;
                _processId = processId;
                _creation = creation;
                _permitWriter = permitWriter;
                _stdoutReader = stdoutReader;
                _stderrReader = stderrReader;
                _executablePin = executablePin;
                _scriptPin = scriptPin;
                _preflight = preflight;
            }

            internal IntPtr Process { get { return _process; } }
            public uint ProcessId { get { return _processId; } }
            public long CreationTime { get { return _creation; } }
            public bool StdoutComplete { get { return _stdoutEof; } }
            public bool StderrComplete { get { return _stderrEof; } }
            public long? StdoutEofObservedQpc { get { return _stdoutEofObservedQpc; } }
            public long? StderrEofObservedQpc { get { return _stderrEofObservedQpc; } }
            public bool ResourcesRetired { get { return _process == IntPtr.Zero && _thread == IntPtr.Zero &&
                _permitWriter == IntPtr.Zero && _stdoutReader == IntPtr.Zero && _stderrReader == IntPtr.Zero &&
                _executablePin == null && _scriptPin == null; } }
            public byte[] StandardOutput { get { return _stdout.ToArray(); } }
            public byte[] StandardError { get { return _stderr.ToArray(); } }

            public void RequirePackage(string expectedPackage)
            {
                RequireGeneration(_process, _processId, _creation);
                RequirePackageOnProcess(_process, expectedPackage);
                RequireGeneration(_process, _processId, _creation);
            }

            public void ResumeOnce()
            {
                ResumeOnce(0);
            }

            public void ResumeOnce(long deadlineQpc)
            {
                if (_thread == IntPtr.Zero || _resumed)
                {
                    throw new InvalidDataException("Host.ResumeAlreadyAttempted");
                }
                RequireGeneration(_process, _processId, _creation);
                _outerJob.RequireMember(_processId, _process, deadlineQpc);
                if (deadlineQpc != 0 && Stopwatch.GetTimestamp() >= deadlineQpc)
                {
                    throw new TimeoutException("Host.ResumeDeadlineExpired");
                }
                _resumed = true;
                uint previous = ResumeThread(_thread);
                if (previous != 1)
                {
                    throw new InvalidDataException("Host.ResumeCountMismatch:" +
                        previous.ToString(CultureInfo.InvariantCulture));
                }
                CloseChecked(_thread);
                _thread = IntPtr.Zero;
            }

            public void SendPermit(byte[] frame)
            {
                if (_preflight || !_resumed || _permitWriter == IntPtr.Zero || frame == null ||
                    frame.Length != 49)
                {
                    throw new InvalidDataException("Permit.InvalidHostOrFrame");
                }
                uint written;
                if (!WriteFile(_permitWriter, frame, 49, out written, IntPtr.Zero) || written != 49)
                {
                    throw LastError("WriteFile(single private permit)");
                }
                CloseChecked(_permitWriter);
                _permitWriter = IntPtr.Zero;
            }

            public bool HasExited()
            {
                if (_process == IntPtr.Zero)
                {
                    throw new InvalidDataException("Host.Retired");
                }
                uint wait = WaitForSingleObject(_process, 0);
                if (wait != 0 && wait != WaitTimeout)
                {
                    throw LastError("WaitForSingleObject(held host)");
                }
                return wait == 0;
            }

            public uint RequireExitCode()
            {
                if (!HasExited())
                {
                    throw new InvalidDataException("Host.ExitNotObserved");
                }
                uint code;
                if (!GetExitCodeProcess(_process, out code) || code == 259)
                {
                    throw LastError("GetExitCodeProcess(held host)");
                }
                return code;
            }

            public void DrainAvailablePipes()
            {
                DrainOne(_stdoutReader, _stdout, ref _stdoutEof, ref _stdoutEofObservedQpc);
                DrainOne(_stderrReader, _stderr, ref _stderrEof, ref _stderrEofObservedQpc);
            }

            private static void DrainOne(IntPtr pipe, MemoryStream retained, ref bool eof, ref long? eofQpc)
            {
                if (pipe == IntPtr.Zero || eof) { return; }
                uint available;
                if (!PeekNamedPipe(pipe, IntPtr.Zero, 0, IntPtr.Zero, out available, IntPtr.Zero))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 109) { eofQpc = Stopwatch.GetTimestamp(); eof = true; return; }
                    throw new Win32Exception(error, "PeekNamedPipe(owned host output) failed.");
                }
                if (available == 0) { return; }
                byte[] buffer = new byte[(int)Math.Min(available, 4096u)];
                uint read;
                if (!ReadFile(pipe, buffer, (uint)buffer.Length, out read, IntPtr.Zero))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 109) { eofQpc = Stopwatch.GetTimestamp(); eof = true; return; }
                    throw new Win32Exception(error, "ReadFile(owned host output) failed.");
                }
                if (read == 0)
                {
                    throw new InvalidDataException("Host.PipeReturnedZeroWithoutEof");
                }
                if (retained.Length + read > 65536)
                {
                    throw new InvalidDataException("Host.OutputRetentionExceeded");
                }
                retained.Write(buffer, 0, (int)read);
            }

            public void AwaitExitAndEof(long deadlineQpc)
            {
                if (deadlineQpc <= Stopwatch.GetTimestamp())
                {
                    throw new TimeoutException("Host.ExecutionDeadlineExpired");
                }
                while (Stopwatch.GetTimestamp() < deadlineQpc)
                {
                    DrainAvailablePipes();
                    if (HasExited() && _stdoutEof && _stderrEof)
                    {
                        return;
                    }
                    int remaining = (int)Math.Min(25, Math.Max(1,
                        (deadlineQpc - Stopwatch.GetTimestamp()) * 1000 / Stopwatch.Frequency));
                    Thread.Sleep(remaining);
                }
                throw new TimeoutException("Host.ExitOrPipeEofDeadline");
            }

            public void RequireStillHeld()
            {
                RequireStillHeld(0);
            }

            public void RequireStillHeld(long deadlineQpc)
            {
                if (_process == IntPtr.Zero || HasExited())
                {
                    throw new InvalidDataException("Host.GenerationNoLongerLive");
                }
                RequireGeneration(_process, _processId, _creation);
                _outerJob.RequireMember(_processId, _process, deadlineQpc);
            }

            public void TerminateHeldHost(uint exitCode)
            {
                if (_process == IntPtr.Zero || !TerminateProcess(_process, exitCode))
                {
                    throw LastError("TerminateProcess(original held host)");
                }
            }

            public void RetireAfterExitAndEof()
            {
                if (!HasExited() || !_stdoutEof || !_stderrEof)
                {
                    throw new InvalidDataException("Host.RetirementPredicateMissing");
                }
                List<string> failures = new List<string>();
                CloseOwnedField(ref _permitWriter, failures);
                CloseOwnedField(ref _thread, failures);
                CloseOwnedField(ref _stdoutReader, failures);
                CloseOwnedField(ref _stderrReader, failures);
                CloseOwnedField(ref _process, failures);
                if (failures.Count == 0)
                {
                    try { _scriptPin.Dispose(); _scriptPin = null; }
                    catch (Exception exception) { failures.Add("ScriptPin:" + exception.Message); }
                    try { _executablePin.Dispose(); _executablePin = null; }
                    catch (Exception exception) { failures.Add("ExecutablePin:" + exception.Message); }
                }
                if (failures.Count != 0)
                {
                    PreserveUnretiredCustody(this);
                    throw new InvalidDataException("Host.CleanupIncomplete:" + string.Join("|", failures.ToArray()));
                }
            }
        }

        private static void CloseOwnedField(ref IntPtr handle, List<string> failures)
        {
            if (handle == IntPtr.Zero) { return; }
            try { CloseChecked(handle); handle = IntPtr.Zero; }
            catch (Exception exception) { failures.Add(exception.Message); }
        }

        public sealed class LabJob
        {
            private IntPtr _job;
            private readonly uint _limit;

            internal LabJob(IntPtr job, uint limit)
            {
                _job = job;
                _limit = limit;
            }

            internal IntPtr Handle { get { return _job; } }
            public uint ActiveLimit { get { return _limit; } }
            public bool IsRetired { get { return _job == IntPtr.Zero; } }

            public uint[] GetProcessIds()
            {
                if (_job == IntPtr.Zero)
                {
                    throw new InvalidDataException("Job.Retired");
                }
                IntPtr buffer = Marshal.AllocHGlobal(8 + 8 * 8);
                try
                {
                    uint returned;
                    if (!QueryInformationJobObject(_job, JobBasicProcessListClass, buffer, 8 + 8 * 8, out returned))
                    {
                        throw LastError("QueryInformationJobObject(ProcessIdList)");
                    }
                    int assigned = Marshal.ReadInt32(buffer);
                    int listed = Marshal.ReadInt32(buffer, 4);
                    if (assigned < 0 || assigned > 8 || listed != assigned || returned < 8 + listed * 8)
                    {
                        throw new InvalidDataException("Job.IncompleteProcessList");
                    }
                    uint[] ids = new uint[listed];
                    for (int index = 0; index < listed; index++)
                    {
                        ulong value = unchecked((ulong)Marshal.ReadInt64(buffer, 8 + index * 8));
                        if (value == 0 || value > uint.MaxValue)
                        {
                            throw new InvalidDataException("Job.InvalidProcessId");
                        }
                        ids[index] = (uint)value;
                    }
                    Array.Sort(ids);
                    for (int index = 1; index < ids.Length; index++)
                    {
                        if (ids[index] == ids[index - 1])
                        {
                            throw new InvalidDataException("Job.DuplicateProcessId");
                        }
                    }
                    return ids;
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }

            public string RequirePolicyAndCensus(uint[] expectedIds, uint expectedTotal)
            {
                return RequirePolicyAndCensus(expectedIds, expectedTotal, 0);
            }

            public string RequirePolicyAndCensus(uint[] expectedIds, uint expectedTotal, long deadlineQpc)
            {
                if (expectedIds == null || expectedIds.Length > 8)
                {
                    throw new InvalidDataException("Job.MissingExpectedCensus");
                }
                LabJobObservation observation = deadlineQpc == 0 ?
                    CaptureJobObservationOnce() : CaptureJobObservation(deadlineQpc);
                uint[] actual = observation.ProcessIds;
                uint[] ordered = (uint[])expectedIds.Clone();
                Array.Sort(ordered);
                if (actual.Length != ordered.Length)
                {
                    throw new InvalidDataException("Job.CensusChanged");
                }
                for (int index = 0; index < actual.Length; index++)
                {
                    if (actual[index] != ordered[index])
                    {
                        throw new InvalidDataException("Job.CensusChanged");
                    }
                }
                if (observation.Total != expectedTotal || observation.Active != actual.Length)
                {
                    throw new InvalidDataException("Job.PolicyOrAccountingMismatch");
                }
                return observation.Total.ToString(CultureInfo.InvariantCulture) + "|" +
                    observation.Active.ToString(CultureInfo.InvariantCulture) + "|" + string.Join(",",
                        Array.ConvertAll(actual, delegate(uint id) { return id.ToString(CultureInfo.InvariantCulture); }));
            }

            public LabJobObservation CaptureJobObservation()
            {
                return CaptureJobObservationOnce();
            }

            public LabJobObservation CaptureJobObservation(long deadlineQpc)
            {
                while (Stopwatch.GetTimestamp() < deadlineQpc)
                {
                    try
                    {
                        LabJobObservation observation = CaptureJobObservationOnce();
                        if (Stopwatch.GetTimestamp() >= deadlineQpc)
                        {
                            throw new TimeoutException("Job.ObservationExpiredBeforeAcceptance");
                        }
                        return observation;
                    }
                    catch (InvalidDataException exception)
                    {
                        if (exception.Message != "Job.TransientCensusMismatch" &&
                            exception.Message != "Job.IncompleteProcessList")
                        {
                            throw;
                        }
                        if (Stopwatch.GetTimestamp() >= deadlineQpc)
                        {
                            throw new TimeoutException("Job.StableCensusDeadlineExpired", exception);
                        }
                        int milliseconds = (int)Math.Min(25, Math.Max(1,
                            (deadlineQpc - Stopwatch.GetTimestamp()) * 1000 / Stopwatch.Frequency));
                        Thread.Sleep(milliseconds);
                    }
                }
                throw new TimeoutException("Job.ObservationDeadlineExpired");
            }

            private LabJobObservation CaptureJobObservationOnce()
            {
                IntPtr accounting = Marshal.AllocHGlobal(48);
                IntPtr extended = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(JobExtendedLimit)));
                try
                {
                    uint returned;
                    if (!QueryInformationJobObject(_job, JobExtendedLimitClass, extended,
                        (uint)Marshal.SizeOf(typeof(JobExtendedLimit)), out returned) ||
                        returned < Marshal.SizeOf(typeof(JobExtendedLimit)))
                    {
                        throw LastError("QueryInformationJobObject(ExtendedLimit)");
                    }
                    JobExtendedLimit limits = (JobExtendedLimit)Marshal.PtrToStructure(extended, typeof(JobExtendedLimit));
                    if (limits.Basic.Flags != (JobLimitActive | JobLimitKillOnClose) ||
                        limits.Basic.ActiveLimit != _limit)
                    {
                        throw new InvalidDataException("Job.PolicyOrAccountingMismatch");
                    }
                    uint[] before = GetProcessIds();
                    if (!QueryInformationJobObject(_job, JobBasicAccountingClass, accounting, 48, out returned) ||
                        returned < 48)
                    {
                        throw LastError("QueryInformationJobObject(Accounting)");
                    }
                    uint total = unchecked((uint)Marshal.ReadInt32(accounting, 36));
                    uint active = unchecked((uint)Marshal.ReadInt32(accounting, 40));
                    if (total < active || total > 6)
                    {
                        throw new InvalidDataException("Job.CumulativeGenerationCeilingExceeded");
                    }
                    uint[] after = GetProcessIds();
                    if (active != before.Length || before.Length != after.Length)
                    {
                        throw new InvalidDataException("Job.TransientCensusMismatch");
                    }
                    for (int index = 0; index < before.Length; index++)
                    {
                        if (before[index] != after[index])
                        {
                            throw new InvalidDataException("Job.TransientCensusMismatch");
                        }
                    }
                    return new LabJobObservation(active, total, limits.Basic.ActiveLimit,
                        limits.Basic.Flags, before);
                }
                finally
                {
                    Marshal.FreeHGlobal(extended);
                    Marshal.FreeHGlobal(accounting);
                }
            }

            public void RequireMember(uint processId, IntPtr process)
            {
                RequireMember(processId, process, 0);
            }

            public void RequireMember(uint processId, IntPtr process, long deadlineQpc)
            {
                bool member;
                if (!IsProcessInJob(process, _job, out member) || !member)
                {
                    throw new InvalidDataException("Job.ActorNotMember:" + processId.ToString(CultureInfo.InvariantCulture));
                }
                LabJobObservation observation = deadlineQpc == 0 ?
                    CaptureJobObservationOnce() : CaptureJobObservation(deadlineQpc);
                if (Array.IndexOf(observation.ProcessIds, processId) < 0)
                {
                    throw new InvalidDataException("Job.ActorMissingFromCensus");
                }
            }

            public void AssignHeldHost(LabHost host)
            {
                AssignHeldHost(host, 0);
            }

            public void AssignHeldHost(LabHost host, long deadlineQpc)
            {
                if (deadlineQpc != 0 && Stopwatch.GetTimestamp() >= deadlineQpc)
                {
                    throw new TimeoutException("Job.AssignmentDeadlineExpired");
                }
                if (host == null || host.Process == IntPtr.Zero ||
                    !AssignProcessToJobObject(_job, host.Process))
                {
                    throw LastError("AssignProcessToJobObject(held host)");
                }
                RequireMember(host.ProcessId, host.Process, deadlineQpc);
            }

            public void TerminateOwned(uint exitCode)
            {
                if (_job == IntPtr.Zero || !TerminateJobObject(_job, exitCode))
                {
                    throw LastError("TerminateJobObject(owned job)");
                }
            }

            public void CloseWhenEmpty()
            {
                CloseWhenEmpty(0);
            }

            public void CloseWhenEmpty(long deadlineQpc)
            {
                LabJobObservation observation = deadlineQpc == 0 ?
                    CaptureJobObservationOnce() : CaptureJobObservation(deadlineQpc);
                if (observation.Active != 0 || observation.ProcessIds.Length != 0)
                {
                    throw new InvalidDataException("Job.NotEmpty");
                }
                if (deadlineQpc != 0 && Stopwatch.GetTimestamp() >= deadlineQpc)
                {
                    throw new TimeoutException("Job.CloseAfterCleanupDeadline");
                }
                CloseChecked(_job);
                _job = IntPtr.Zero;
            }
        }

        public sealed class LabJobObservation
        {
            private readonly uint[] _processIds;
            internal LabJobObservation(uint active, uint total, uint limit, uint flags, uint[] processIds)
            {
                Active = active;
                Total = total;
                Limit = limit;
                Flags = flags;
                _processIds = (uint[])processIds.Clone();
            }
            public uint Active { get; private set; }
            public uint Total { get; private set; }
            public uint Limit { get; private set; }
            public uint Flags { get; private set; }
            public uint[] ProcessIds { get { return (uint[])_processIds.Clone(); } }
        }
    }
}

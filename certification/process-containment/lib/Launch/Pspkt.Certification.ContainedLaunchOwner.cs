using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Pspkt.Certification.ProcessContainment.Interop;
using Pspkt.Certification.ProcessContainment.Streams;

namespace Pspkt.Certification.ProcessContainment.Launch
{
    internal sealed class ContainedLaunchOwner
    {
        private const int CleanupMilliseconds = 5000;
        private const int PollMilliseconds = 25;
        private const int MaximumJobProcesses = 4;
        private const int MaximumGatewaySamples = 128;
        private const int MaximumScratchEntries = 8192;
        private const uint NonmemberRootTerminationStatus = 0xE0530002;
        private const uint ControlledJobTerminationStatus = 0xE0530005;
        private const string CalibrationRecordPattern =
            @"\A\{""version"":1,""caseId"":""Control\.CloseCalibration"",""role"":""(?<role>Root|Descendant)"",""nonce"":""(?<nonce>[0-9a-f]{32})"",""pid"":(?<pid>[1-9][0-9]*),""creation"":(?<creation>[1-9][0-9]*),""stdoutSlot"":(?<stdout>0|[1-9][0-9]*),""stderrSlot"":(?<stderr>0|[1-9][0-9]*),""parentPid"":(?<parent>0|[1-9][0-9]*),""detail"":""(?<detail>ready|immediate-job|stimulus-ready|custody-release)""(?<job>,""job-active"":(?<active>0|[1-9][0-9]*),""job-total"":(?<total>0|[1-9][0-9]*),""job-limit"":(?<limit>0|[1-9][0-9]*),""job-flags"":(?<flags>0|[1-9][0-9]*),""job-pids"":""(?<pids>(?:[1-9][0-9]*(?:,[1-9][0-9]*)*)?)"")?\}\z";
        private static readonly List<ContainedLaunchOwner> s_quarantinedOwners = new List<ContainedLaunchOwner>();

        private readonly ContainedPowerShellRequest _request;
        private readonly CancellationToken _cancellationToken;
        private readonly long _runStartQpc;
        private readonly ContainedOwnerPurpose _purpose;
        private readonly List<ContainedPowerShellFailure> _cleanupFailures = new List<ContainedPowerShellFailure>();
        private readonly List<string> _gatewaySamples = new List<string>();
        private readonly List<ContainedKernelHandle> _retainedHandles = new List<ContainedKernelHandle>();
        private readonly Dictionary<string, string> _jobObservations = new Dictionary<string, string>();
        private readonly Dictionary<string, CalibrationRecord> _calibrationRecords = new Dictionary<string, CalibrationRecord>(StringComparer.Ordinal);
        private ContainedPowerShellFailure _primaryFailure;
        private ContainedPowerShellOutcome _failureOutcome = ContainedPowerShellOutcome.RejectedBeforeCreate;
        private string _identityFailureReason = "SuspendedRootIdentityFailed";
        private ContainedPowerShellOutcome _primaryOutcome;
        private ContainedKernelHandle _job;
        private ContainedKernelHandle _process;
        private ContainedKernelHandle _thread;
        private ContainedKernelHandle _stdin;
        private ContainedOutputPipe _stdout;
        private ContainedOutputPipe _stderr;
        private ContainedImageAdmission _executable;
        private ContainedImageAdmission _script;
        private ContainedEnvironment _environment;
        private bool _memberConfirmed;
        private bool _jobTerminated;
        private bool _rootTerminated;
        private bool _jobQuiescent;
        private bool _rootExited;
        private bool _scratchRetired = true;
        private uint? _rootExitCode;
        private uint? _rootProcessId;
        private long? _rootCreationTime;
        private long? _rootExitQpc;
        private string _executableIdentity;
        private string _executableSha256;
        private int _createCalls;
        private int _resumeCalls;
        private int _cleanupEpisodes;
        private int _managedOwnerThreadId;
        private uint _nativeOwnerThreadId;
        private bool _resourcesRetired;
        private bool _stdoutFirst;
        private bool _calibrationCloseAttempted;
        private bool _calibrationJobClosed;
        private ulong[] _lastJobPids = new ulong[0];
        private uint _lastJobActive;
        private uint _lastJobTotal;
        private long _executionDeadline;

        internal ContainedLaunchOwner(ContainedPowerShellRequest request, CancellationToken cancellationToken, long runStartQpc, ContainedOwnerPurpose purpose)
        {
            _request = request;
            _cancellationToken = cancellationToken;
            _runStartQpc = runStartQpc;
            _purpose = purpose;
        }

        internal static ContainedPowerShellResult AlreadyInvoked(long runStartQpc)
        {
            long end = Stopwatch.GetTimestamp();
            return new ContainedPowerShellResult(
                ContainedPowerShellOutcome.RejectedBeforeCreate, null, null, null, false, false,
                false, false, true, new byte[0], new byte[0], 0, 0,
                new ContainedPowerShellFailure("AlreadyInvoked", null, "This host has already consumed its one Run admission."),
                new ContainedPowerShellFailure[0], 0, 0, 0, Thread.CurrentThread.ManagedThreadId,
                ContainedNativeMethods.GetCurrentThreadId(), new string[0], null, null,
                SourceIdentity(), null, true, runStartQpc, end, null, null, null,
                Stopwatch.Frequency, new string[0]);
        }

        internal ContainedPowerShellResult Execute()
        {
            _managedOwnerThreadId = Thread.CurrentThread.ManagedThreadId;
            _nativeOwnerThreadId = ContainedNativeMethods.GetCurrentThreadId();
            if (_request != null)
            {
                _executionDeadline = _runStartQpc + (long)((double)_request.ExecutionTimeoutMilliseconds * Stopwatch.Frequency / 1000);
            }
            try
            {
                if (_request == null)
                {
                    throw new ArgumentNullException("request");
                }
                CheckExecution();
                AdmitAndCreate();
                ObserveAndResume();
                if (_purpose == ContainedOwnerPurpose.CloseCalibrationControl)
                {
                    RunCloseCalibration();
                }
                else
                {
                    PumpToCompletion();
                }
            }
            catch (Exception exception)
            {
                ContainedImageAdmission.AdmissionFailure admissionFailure =
                    exception as ContainedImageAdmission.AdmissionFailure;
                if (exception is OperationCanceledException)
                {
                    _failureOutcome = ContainedPowerShellOutcome.Cancelled;
                }
                else if (exception is TimeoutException)
                {
                    _failureOutcome = ContainedPowerShellOutcome.TimedOut;
                }
                string reason = _failureOutcome == ContainedPowerShellOutcome.Cancelled ? "CancellationRequested" :
                    _failureOutcome == ContainedPowerShellOutcome.TimedOut ? "ExecutionTimeout" :
                    admissionFailure != null ? admissionFailure.Reason :
                    _failureOutcome == ContainedPowerShellOutcome.IdentityFailed ? _identityFailureReason :
                    _failureOutcome == ContainedPowerShellOutcome.LaunchFailed ? "LaunchFailed" :
                    _failureOutcome == ContainedPowerShellOutcome.IoFailed ? "StreamOrJobObservationFailed" :
                    "RequestRejected";
                RecordPrimary(_failureOutcome, reason, exception);
            }
            try
            {
                Cleanup();
            }
            catch (Exception exception)
            {
                _resourcesRetired = false;
                RecordCleanup("UnhandledCleanupFailure", exception);
                if (_process != null && !_rootExited && !_memberConfirmed)
                {
                    try { TerminateRoot(); }
                    catch (Exception terminationException)
                    {
                        RecordCleanup("EmergencyRootTerminationFailure", terminationException);
                    }
                }
                if (_job != null && !_job.IsClosed && !_calibrationCloseAttempted)
                {
                    try { TerminateJob(); }
                    catch (Exception terminationException)
                    {
                        RecordCleanup("EmergencyJobTerminationFailure", terminationException);
                    }
                }
            }
            ContainedPowerShellOutcome outcome = ProjectOutcome(_resourcesRetired, _cleanupFailures.Count,
                _primaryFailure, _primaryOutcome, _rootExited, _rootExitCode, _jobQuiescent,
                _stdout != null && _stdout.Eof, _stderr != null && _stderr.Eof);
            if (outcome == ContainedPowerShellOutcome.IoFailed && _primaryFailure == null)
            {
                RecordPrimary(ContainedPowerShellOutcome.IoFailed, "IncompleteExecution", new IOException("Completion predicates were not observed."));
            }
            if (!_resourcesRetired)
            {
                lock (s_quarantinedOwners)
                {
                    s_quarantinedOwners.Add(this);
                }
            }
            string[] observations = new string[3];
            int observationCount = 0;
            foreach (string phase in new string[] { "AfterCreate", "LastPoll", "BeforeClose" })
            {
                string observation;
                if (_jobObservations.TryGetValue(phase, out observation))
                {
                    observations[observationCount++] = observation;
                }
            }
            Array.Resize(ref observations, observationCount);
            long end = Stopwatch.GetTimestamp();
            return new ContainedPowerShellResult(
                outcome, _rootExitCode, _rootProcessId, _rootCreationTime, _rootExited, _jobQuiescent,
                _stdout != null && _stdout.Eof, _stderr != null && _stderr.Eof, _resourcesRetired,
                _stdout == null ? new byte[0] : _stdout.Snapshot(),
                _stderr == null ? new byte[0] : _stderr.Snapshot(),
                _stdout == null ? 0 : _stdout.ObservedBytes, _stderr == null ? 0 : _stderr.ObservedBytes,
                _primaryFailure, _cleanupFailures.ToArray(), _resumeCalls, _cleanupEpisodes, _createCalls,
                _managedOwnerThreadId, _nativeOwnerThreadId, _gatewaySamples.ToArray(), _executableIdentity,
                _executableSha256, SourceIdentity(), _environment == null ? null : _environment.ScratchDirectory,
                _scratchRetired, _runStartQpc, end, _rootExitQpc,
                _stdout == null ? null : _stdout.EofQpc, _stderr == null ? null : _stderr.EofQpc,
                Stopwatch.Frequency, observations);
        }

        private static string SourceIdentity()
        {
            return typeof(ContainedPowerShellRunner).Assembly.FullName + "|" +
                typeof(ContainedPowerShellRunner).Module.ModuleVersionId.ToString("D");
        }

        internal static ContainedPowerShellOutcome ProjectOutcome(bool resourcesRetired, int cleanupFailureCount,
            ContainedPowerShellFailure primaryFailure, ContainedPowerShellOutcome primaryOutcome,
            bool rootExited, uint? rootExitCode, bool jobQuiescent, bool stdoutComplete, bool stderrComplete)
        {
            if (!resourcesRetired || cleanupFailureCount != 0)
            {
                return ContainedPowerShellOutcome.CleanupIncomplete;
            }
            if (primaryFailure != null)
            {
                return primaryOutcome == ContainedPowerShellOutcome.Succeeded ?
                    ContainedPowerShellOutcome.IoFailed : primaryOutcome;
            }
            if (rootExited && rootExitCode == 0 && jobQuiescent && stdoutComplete && stderrComplete)
            {
                return ContainedPowerShellOutcome.Succeeded;
            }
            return ContainedPowerShellOutcome.IoFailed;
        }

        internal static ContainedPowerShellFailure KeepFirstFailure(
            ContainedPowerShellFailure existing, ContainedPowerShellFailure candidate)
        {
            if (candidate == null)
            {
                throw new ArgumentNullException("candidate");
            }
            return existing == null ? candidate : existing;
        }

        private void CheckExecution()
        {
            if (_cancellationToken.IsCancellationRequested)
            {
                _failureOutcome = ContainedPowerShellOutcome.Cancelled;
                throw new OperationCanceledException("The capture owner was cancelled.");
            }
            if (Stopwatch.GetTimestamp() >= _executionDeadline)
            {
                _failureOutcome = ContainedPowerShellOutcome.TimedOut;
                throw new TimeoutException("The capture execution deadline elapsed.");
            }
        }

        private void AdmitAndCreate()
        {
            _failureOutcome = ContainedPowerShellOutcome.RejectedBeforeCreate;
            _executable = ContainedImageAdmission.Open(_request.ExecutablePath, _request.ExpectedExecutableSha256, _request.ExpectedExecutableIdentity);
            _executable.Revalidate(_executionDeadline, _cancellationToken);
            CheckExecution();
            _script = ContainedImageAdmission.Open(_request.ScriptPath, _request.ExpectedScriptSha256, null);
            _script.Revalidate(_executionDeadline, _cancellationToken);
            CheckExecution();
            _executableIdentity = _executable.Identity;
            _executableSha256 = _executable.Sha256;
            RequireDirectoryAliasFree(_request.WorkingDirectory);
            RequireDirectoryAliasFree(_request.ScratchParent);
            _environment = ContainedEnvironment.Reserve(_request);
            _scratchRetired = false;
            RequireOwnedScratchPath(_request.ScratchParent, _environment.ScratchDirectory);
            _environment.Create();
            string command = ContainedCommandLine.Build(_request);
            ContainedCommandLine.RequireExact(_request, command);
            CheckExecution();
            _failureOutcome = ContainedPowerShellOutcome.LaunchFailed;
            IntPtr job = ContainedNativeMethods.CreateJobObjectW(IntPtr.Zero, null);
            if (job == IntPtr.Zero)
            {
                ThrowNative("CreateJobObjectW");
            }
            _job = new ContainedKernelHandle(job);
            ContainedNativeMethods.ExtendedJobLimits limits = new ContainedNativeMethods.ExtendedJobLimits();
            limits.Basic.LimitFlags = ContainedNativeMethods.JobLimitActiveProcess |
                (_purpose == ContainedOwnerPurpose.ParentLossControlDisabled ? 0 : ContainedNativeMethods.JobLimitKillOnClose);
            limits.Basic.ActiveProcessLimit = MaximumJobProcesses;
            if (!ContainedNativeMethods.SetInformationJobObject(job, ContainedNativeMethods.JobObjectExtendedLimitInformation,
                ref limits, (uint)Marshal.SizeOf(typeof(ContainedNativeMethods.ExtendedJobLimits))))
            {
                ThrowNative("SetInformationJobObject");
            }
            _stdout = ContainedOutputPipe.Create();
            _stderr = ContainedOutputPipe.Create();
            if (ContainedNativeMethods.GetFileType(_stdout.Reader.DangerousGetHandle()) != 3 ||
                ContainedNativeMethods.GetFileType(_stdout.Writer.DangerousGetHandle()) != 3 ||
                ContainedNativeMethods.GetFileType(_stderr.Reader.DangerousGetHandle()) != 3 ||
                ContainedNativeMethods.GetFileType(_stderr.Writer.DangerousGetHandle()) != 3)
            {
                throw new InvalidDataException("A standard stream is not an anonymous pipe.");
            }
            IntPtr input = ContainedNativeMethods.CreateFileW(@"\\.\NUL", ContainedNativeMethods.GenericRead,
                ContainedNativeMethods.FileShareRead, IntPtr.Zero, ContainedNativeMethods.OpenExisting, 0, IntPtr.Zero);
            if (input == IntPtr.Zero || input == new IntPtr(-1))
            {
                ThrowNative("CreateFileW(NUL)");
            }
            _stdin = new ContainedKernelHandle(input);
            _failureOutcome = ContainedPowerShellOutcome.RejectedBeforeCreate;
            _executable.Revalidate(_executionDeadline, _cancellationToken);
            _script.Revalidate(_executionDeadline, _cancellationToken);
            CheckExecution();
            _failureOutcome = ContainedPowerShellOutcome.LaunchFailed;
            CreateSuspended(command);
        }

        private void RequireDirectoryAliasFree(string path)
        {
            ContainedImageAdmission.RequirePlainPath(path, true);
            IntPtr raw = ContainedNativeMethods.CreateFileW(path, ContainedNativeMethods.FileReadAttributes,
                ContainedNativeMethods.FileShareRead, IntPtr.Zero, ContainedNativeMethods.OpenExisting,
                ContainedNativeMethods.FileFlagBackupSemantics, IntPtr.Zero);
            if (raw == IntPtr.Zero || raw == new IntPtr(-1))
            {
                ThrowNative("CreateFileW(directory)");
            }
            ContainedKernelHandle directory = new ContainedKernelHandle(raw);
            _retainedHandles.Add(directory);
            try
            {
                if (!string.Equals(ContainedImageAdmission.GetFinalPath(raw), @"\\?\" + path,
                    StringComparison.OrdinalIgnoreCase))
                {
                    throw new ContainedImageAdmission.AdmissionFailure("PathRejected",
                        "A requested directory resolves through an alias.");
                }
            }
            finally
            {
                Close(directory, "DirectoryAliasHandle");
            }
        }

        private void CreateSuspended(string command)
        {
            IntPtr attributes = IntPtr.Zero;
            IntPtr jobValue = IntPtr.Zero;
            IntPtr handleValues = IntPtr.Zero;
            IntPtr policyValue = IntPtr.Zero;
            IntPtr environment = IntPtr.Zero;
            bool initialized = false;
            try
            {
                IntPtr size = IntPtr.Zero;
                ContainedNativeMethods.InitializeProcThreadAttributeList(IntPtr.Zero, 3, 0, ref size);
                if (size == IntPtr.Zero)
                {
                    ThrowNative("InitializeProcThreadAttributeList(size)");
                }
                attributes = Marshal.AllocHGlobal(size);
                if (!ContainedNativeMethods.InitializeProcThreadAttributeList(attributes, 3, 0, ref size))
                {
                    ThrowNative("InitializeProcThreadAttributeList");
                }
                initialized = true;
                jobValue = Marshal.AllocHGlobal(IntPtr.Size);
                Marshal.WriteIntPtr(jobValue, _job.DangerousGetHandle());
                if (!ContainedNativeMethods.UpdateProcThreadAttribute(attributes, 0,
                    new IntPtr(ContainedNativeMethods.ProcThreadAttributeJobList), jobValue,
                    new IntPtr(IntPtr.Size), IntPtr.Zero, IntPtr.Zero))
                {
                    ThrowNative("UpdateProcThreadAttribute(JOB_LIST)");
                }
                IntPtr[] standard = new IntPtr[] { _stdin.DangerousGetHandle(),
                    _stdout.Writer.DangerousGetHandle(), _stderr.Writer.DangerousGetHandle() };
                handleValues = Marshal.AllocHGlobal(standard.Length * IntPtr.Size);
                for (int index = 0; index < standard.Length; index++)
                {
                    Marshal.WriteIntPtr(handleValues, index * IntPtr.Size, standard[index]);
                }
                policyValue = Marshal.AllocHGlobal(sizeof(uint));
                Marshal.WriteInt32(policyValue, 2);
                if (!ContainedNativeMethods.UpdateProcThreadAttribute(attributes, 0,
                    new IntPtr(ContainedNativeMethods.ProcThreadAttributeDesktopAppPolicy), policyValue,
                    new IntPtr(sizeof(uint)), IntPtr.Zero, IntPtr.Zero))
                {
                    ThrowNative("UpdateProcThreadAttribute(DESKTOP_APP_POLICY)");
                }
                environment = Marshal.StringToHGlobalUni(_environment.Block);
                ContainedNativeMethods.StartupInfoEx startup = new ContainedNativeMethods.StartupInfoEx();
                startup.Startup.Size = (uint)Marshal.SizeOf(typeof(ContainedNativeMethods.StartupInfoEx));
                startup.Startup.Flags = ContainedNativeMethods.StartfUseStdHandles;
                startup.Startup.StandardInput = standard[0];
                startup.Startup.StandardOutput = standard[1];
                startup.Startup.StandardError = standard[2];
                startup.AttributeList = attributes;
                _failureOutcome = ContainedPowerShellOutcome.RejectedBeforeCreate;
                _executable.Revalidate(_executionDeadline, _cancellationToken);
                _script.Revalidate(_executionDeadline, _cancellationToken);
                ContainedCommandLine.RequireExact(_request, command);
                CheckExecution();
                _failureOutcome = ContainedPowerShellOutcome.LaunchFailed;
                foreach (IntPtr handle in standard)
                {
                    if (!ContainedNativeMethods.SetHandleInformation(handle, ContainedNativeMethods.HandleFlagInherit,
                        ContainedNativeMethods.HandleFlagInherit))
                    {
                        ThrowNative("SetHandleInformation(inherit)");
                    }
                }
                try
                {
                    if (!ContainedNativeMethods.UpdateProcThreadAttribute(attributes, 0,
                        new IntPtr(ContainedNativeMethods.ProcThreadAttributeHandleList), handleValues,
                        new IntPtr(standard.Length * IntPtr.Size), IntPtr.Zero, IntPtr.Zero))
                    {
                        ThrowNative("UpdateProcThreadAttribute(HANDLE_LIST)");
                    }
                    ContainedNativeMethods.ProcessInformation information;
                    StringBuilder nativeCommand = new StringBuilder(command);
                    _gatewaySamples.Add(Gateway("Create"));
                    _createCalls++;
                    bool created = ContainedNativeMethods.CreateProcessW(_request.ExecutablePath, nativeCommand,
                        IntPtr.Zero, IntPtr.Zero, true, ContainedNativeMethods.CreateSuspended |
                        ContainedNativeMethods.CreateNoWindow | ContainedNativeMethods.CreateUnicodeEnvironment |
                        ContainedNativeMethods.ExtendedStartupInfoPresent, environment,
                        _request.WorkingDirectory, ref startup, out information);
                    int createError = created ? 0 : Marshal.GetLastWin32Error();
                    if (created)
                    {
                        _process = new ContainedKernelHandle(information.Process);
                        _thread = new ContainedKernelHandle(information.Thread);
                        _rootProcessId = information.ProcessId;
                    }
                    else
                    {
                        throw new Win32Exception(createError, "CreateProcessW failed.");
                    }
                }
                finally
                {
                    foreach (IntPtr handle in standard)
                    {
                        if (!ContainedNativeMethods.SetHandleInformation(handle, ContainedNativeMethods.HandleFlagInherit, 0))
                        {
                            RecordCleanup("ClearInheritFlag", Marshal.GetLastWin32Error());
                        }
                    }
                }
            }
            finally
            {
                if (initialized)
                {
                    ContainedNativeMethods.DeleteProcThreadAttributeList(attributes);
                }
                if (attributes != IntPtr.Zero) { Marshal.FreeHGlobal(attributes); }
                if (jobValue != IntPtr.Zero) { Marshal.FreeHGlobal(jobValue); }
                if (handleValues != IntPtr.Zero) { Marshal.FreeHGlobal(handleValues); }
                if (policyValue != IntPtr.Zero) { Marshal.FreeHGlobal(policyValue); }
                if (environment != IntPtr.Zero) { Marshal.FreeHGlobal(environment); }
                if (_process != null)
                {
                    Close(_stdout.Writer, "StdoutChildWriter");
                    Close(_stderr.Writer, "StderrChildWriter");
                    Close(_stdin, "ChildStdin");
                }
            }
        }

        private void ObserveAndResume()
        {
            _failureOutcome = ContainedPowerShellOutcome.IdentityFailed;
            _identityFailureReason = "SuspendedRootIdentityFailed";
            long exit;
            long kernel;
            long user;
            long creation;
            if (!ContainedNativeMethods.GetProcessTimes(_process.DangerousGetHandle(), out creation, out exit, out kernel, out user))
            {
                ThrowNative("GetProcessTimes");
            }
            _rootCreationTime = creation;
            bool member;
            if (!ContainedNativeMethods.IsProcessInJob(_process.DangerousGetHandle(), _job.DangerousGetHandle(), out member))
            {
                ThrowNative("IsProcessInJob");
            }
            if (!member)
            {
                throw new InvalidDataException("The suspended root is not in the exact owned job.");
            }
            _memberConfirmed = true;
            ObserveJob("AfterCreate", _executionDeadline, false);
            CheckExecution();
            _identityFailureReason = "MappedImageIdentityMismatch";
            VerifyMappedExecutable();
            _identityFailureReason = "PackageIdentityMismatch";
            VerifyPackage();
            CheckExecution();
            _executable.Revalidate(_executionDeadline, _cancellationToken);
            _script.Revalidate(_executionDeadline, _cancellationToken);
            ContainedCommandLine.RequireExact(_request, ContainedCommandLine.Build(_request));
            if (_cleanupFailures.Count != 0)
            {
                throw new IOException("An owned handle failed to retire before root resume.");
            }
            CheckExecution();
            if (_purpose == ContainedOwnerPurpose.SetupFailureControl)
            {
                _failureOutcome = ContainedPowerShellOutcome.LaunchFailed;
                throw new InvalidOperationException("The fixed control rejected the suspended root before resume.");
            }
            _resumeCalls++;
            uint previous = ContainedNativeMethods.ResumeThread(_thread.DangerousGetHandle());
            if (previous != 1)
            {
                int error = previous == uint.MaxValue ? Marshal.GetLastWin32Error() : 0;
                throw new Win32Exception(error, "The original root thread did not resume from suspension count one.");
            }
            Close(_thread, "PrimaryThread");
            _failureOutcome = ContainedPowerShellOutcome.IoFailed;
        }

        private void VerifyMappedExecutable()
        {
            HashSet<long> imageBases = new HashSet<long>();
            List<string> identities = new List<string>();
            ulong address = 0;
            bool finished = false;
            for (int region = 0; region < ContainedImageAdmission.MaximumMappingRegions; region++)
            {
                CheckExecution();
                ContainedNativeMethods.MemoryBasicInformation memory;
                IntPtr length = ContainedNativeMethods.VirtualQueryEx(_process.DangerousGetHandle(),
                    new IntPtr(unchecked((long)address)), out memory,
                    new IntPtr(Marshal.SizeOf(typeof(ContainedNativeMethods.MemoryBasicInformation))));
                int queryError = length == IntPtr.Zero ? Marshal.GetLastWin32Error() : 0;
                if (ContainedImageAdmission.RequireMappingQueryCompletion(length, queryError))
                {
                    finished = true;
                    break;
                }
                ulong baseAddress = unchecked((ulong)memory.BaseAddress.ToInt64());
                ulong regionSize = memory.RegionSize.ToUInt64();
                if (regionSize == 0 || baseAddress < address || regionSize > ulong.MaxValue - baseAddress)
                {
                    throw new InvalidDataException("VirtualQueryEx reported an invalid region boundary.");
                }
                address = baseAddress + regionSize;
                if (memory.State != ContainedNativeMethods.MemCommit || memory.Type != ContainedNativeMethods.MemImage ||
                    !imageBases.Add(memory.AllocationBase.ToInt64()))
                {
                    continue;
                }
                StringBuilder name = new StringBuilder(32768);
                uint copied = ContainedNativeMethods.GetMappedFileNameW(_process.DangerousGetHandle(),
                    memory.AllocationBase, name, (uint)name.Capacity);
                int mappingError = copied == 0 ? Marshal.GetLastWin32Error() : 0;
                ContainedImageAdmission.RequireMappedName(name.ToString(), copied, name.Capacity, mappingError);
                IntPtr mapped = ContainedNativeMethods.CreateFileW(@"\\?\GLOBALROOT" + name, ContainedNativeMethods.FileReadAttributes,
                    ContainedNativeMethods.FileShareRead, IntPtr.Zero, ContainedNativeMethods.OpenExisting, 0, IntPtr.Zero);
                int openError = mapped == IntPtr.Zero || mapped == new IntPtr(-1) ? Marshal.GetLastWin32Error() : 0;
                ContainedImageAdmission.RequireMappedFileOpen(mapped, openError);
                ContainedKernelHandle mappedHandle = new ContainedKernelHandle(mapped);
                try
                {
                    identities.Add(ContainedImageAdmission.GetIdentity(mapped));
                }
                finally
                {
                    Close(mappedHandle, "MappedImage");
                }
            }
            ContainedImageAdmission.RequireUniqueMappedIdentity(_executable.Identity, identities, finished);
        }

        private void VerifyPackage()
        {
            uint length = 0;
            int status = ContainedNativeMethods.GetPackageFullName(_process.DangerousGetHandle(), ref length, null);
            if (!ContainedImageAdmission.RequirePackageProbe(status, length))
            {
                ContainedImageAdmission.RequireExpectedPackage(_request.ExpectedPackageFullName, null);
                return;
            }
            StringBuilder name = new StringBuilder((int)length);
            status = ContainedNativeMethods.GetPackageFullName(_process.DangerousGetHandle(), ref length, name);
            string observedPackage = ContainedImageAdmission.RequirePackageRead(status, name.ToString());
            ContainedImageAdmission.RequireExpectedPackage(_request.ExpectedPackageFullName, observedPackage);
        }

        private void RunCloseCalibration()
        {
            string[] arguments = _request.ScriptArgumentTokens;
            string caseId = GetCalibrationArgument(arguments, "-CaseId");
            string role = GetCalibrationArgument(arguments, "-Role");
            string runDirectory = GetCalibrationArgument(arguments, "-RunDirectory");
            string nonce = GetCalibrationArgument(arguments, "-Nonce");
            if (!string.Equals(caseId, "Control.CloseCalibration", StringComparison.Ordinal) ||
                !string.Equals(role, "Root", StringComparison.Ordinal) ||
                !string.Equals(runDirectory, _request.WorkingDirectory, StringComparison.OrdinalIgnoreCase) ||
                nonce.Length != 32)
            {
                throw new InvalidDataException("The fixed calibration command does not bind to its admitted evidence directory.");
            }
            foreach (char character in nonce)
            {
                if (!((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')))
                {
                    throw new InvalidDataException("The calibration nonce is not canonical lowercase hexadecimal.");
                }
            }
            while (true)
            {
                CheckExecution();
                bool progress = PumpBoth();
                ObserveRoot();
                if (_rootExited)
                {
                    throw new InvalidDataException("The silent calibration root exited before the sole job close.");
                }
                ObserveJob("LastPoll", _executionDeadline, false);
                if (_stdout.Overflowed || _stderr.Overflowed)
                {
                    RecordPrimary(ContainedPowerShellOutcome.OutputLimitExceeded, "OutputLimitExceeded",
                        new IOException("A calibration stream exceeded its bounded retention."));
                    return;
                }
                CalibrationRecord rootReady = ReadCalibrationRecord(runDirectory, nonce, "fixture-root-ready", "Root", "ready", false);
                CalibrationRecord descendantReady = ReadCalibrationRecord(runDirectory, nonce, "fixture-descendant-ready", "Descendant", "ready", false);
                CalibrationRecord rootFinal = ReadCalibrationRecord(runDirectory, nonce, "fixture-job-final", "Root", "immediate-job", true);
                CalibrationRecord descendantFinal = ReadCalibrationRecord(runDirectory, nonce, "fixture-job-final", "Descendant", "immediate-job", true);
                CalibrationRecord rootStimulus = ReadCalibrationRecord(runDirectory, nonce, "fixture-root-stimulus-ready", "Root", "stimulus-ready", false);
                CalibrationRecord descendantStimulus = ReadCalibrationRecord(runDirectory, nonce, "fixture-descendant-stimulus-ready", "Descendant", "stimulus-ready", false);
                CalibrationRecord rootRelease = ReadCalibrationRecord(runDirectory, nonce, "orchestration-close-calibration-release", "Root", "custody-release", false);
                CalibrationRecord descendantRelease = ReadCalibrationRecord(runDirectory, nonce, "orchestration-close-calibration-release", "Descendant", "custody-release", false);
                if (rootReady != null && descendantReady != null && rootFinal != null &&
                    descendantFinal != null && rootStimulus != null && descendantStimulus != null &&
                    rootRelease != null && descendantRelease != null)
                {
                    ObserveJob("BeforeClose", _executionDeadline, false);
                    RequireCalibrationCustody(rootReady, rootFinal, rootStimulus, rootRelease,
                        descendantReady, descendantFinal, descendantStimulus, descendantRelease);
                    ObserveRoot();
                    if (_rootExited || _job == null || _job.IsClosed || _calibrationCloseAttempted ||
                        !_memberConfirmed || _resumeCalls != 1 || _thread == null || !_thread.IsClosed ||
                        _cleanupFailures.Count != 0)
                    {
                        throw new InvalidDataException("The original calibration owner cannot prove an exclusive live job-close boundary.");
                    }
                    CheckExecution();
                    _calibrationCloseAttempted = true;
                    Close(_job, "CalibrationJob");
                    if (!_job.IsClosed)
                    {
                        throw new IOException("The sole calibration job handle did not close.");
                    }
                    _calibrationJobClosed = true;
                    RecordPrimary(ContainedPowerShellOutcome.IoFailed, "CalibrationControlJobClosed",
                        new IOException("The calibration owner closed its sole job handle after bound custody release."));
                    break;
                }
                if (!progress)
                {
                    WaitBriefly(_executionDeadline);
                }
            }
            while (true)
            {
                CheckExecution();
                bool progress = PumpBoth();
                ObserveRoot();
                if (_stdout.Overflowed || _stderr.Overflowed)
                {
                    RecordCleanup("CalibrationOutputLimitExceeded", null,
                        "A standard stream exceeded its bounded retention after the calibration close.");
                    return;
                }
                if (_rootExited && _stdout.Eof && _stderr.Eof)
                {
                    return;
                }
                if (!progress)
                {
                    WaitBriefly(_executionDeadline);
                }
            }
        }

        private static string GetCalibrationArgument(string[] arguments, string switchName)
        {
            string value = null;
            for (int index = 0; index < arguments.Length; index++)
            {
                if (!string.Equals(arguments[index], switchName, StringComparison.Ordinal))
                {
                    continue;
                }
                if (value != null || index + 1 >= arguments.Length)
                {
                    throw new InvalidDataException("A fixed calibration argument is repeated or lacks its value.");
                }
                value = arguments[++index];
            }
            if (string.IsNullOrEmpty(value))
            {
                throw new InvalidDataException("A required fixed calibration argument is missing.");
            }
            return value;
        }

        private CalibrationRecord ReadCalibrationRecord(string runDirectory, string nonce,
            string kind, string role, string detail, bool requiresJob)
        {
            string name = kind + "." + role + "." + nonce + ".json";
            CalibrationRecord existing;
            if (_calibrationRecords.TryGetValue(name, out existing))
            {
                return existing;
            }
            string path = Path.Combine(runDirectory, name);
            if (!File.Exists(path))
            {
                return null;
            }
            FileAttributes attributes = File.GetAttributes(path);
            if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            {
                throw new InvalidDataException("A calibration observation is not a plain file.");
            }
            IntPtr raw = ContainedNativeMethods.CreateFileW(path, ContainedNativeMethods.GenericRead,
                ContainedNativeMethods.FileShareRead, IntPtr.Zero, ContainedNativeMethods.OpenExisting, 0, IntPtr.Zero);
            if (raw == IntPtr.Zero || raw == new IntPtr(-1))
            {
                ThrowNative("CreateFileW(calibration observation)");
            }
            ContainedKernelHandle recordHandle = new ContainedKernelHandle(raw);
            _retainedHandles.Add(recordHandle);
            CalibrationRecord observation = null;
            try
            {
                byte[] buffer = new byte[4097];
                int length = 0;
                while (length < buffer.Length)
                {
                    CheckExecution();
                    byte[] chunk = new byte[buffer.Length - length];
                    uint read;
                    if (!ContainedNativeMethods.ReadFile(raw, chunk, (uint)chunk.Length, out read, IntPtr.Zero))
                    {
                        ThrowNative("ReadFile(calibration observation)");
                    }
                    if (read == 0) { break; }
                    Buffer.BlockCopy(chunk, 0, buffer, length, (int)read);
                    length += (int)read;
                }
                if (length == 0 || length > 4096)
                {
                    throw new InvalidDataException("A calibration observation is empty or exceeds 4096 bytes.");
                }
                string text = new UTF8Encoding(false, true).GetString(buffer, 0, length);
                observation = ParseCalibrationRecord(text, nonce, role, detail, requiresJob);
            }
            finally
            {
                Close(recordHandle, "CalibrationObservation");
            }
            if (!recordHandle.IsClosed)
            {
                throw new IOException("A calibration observation handle did not retire.");
            }
            _calibrationRecords.Add(name, observation);
            return observation;
        }

        private static CalibrationRecord ParseCalibrationRecord(
            string text, string nonce, string role, string detail, bool requiresJob)
        {
            Match match = Regex.Match(text, CalibrationRecordPattern, RegexOptions.CultureInvariant);
            if (!match.Success || !string.Equals(match.Groups["nonce"].Value, nonce, StringComparison.Ordinal) ||
                !string.Equals(match.Groups["role"].Value, role, StringComparison.Ordinal) ||
                !string.Equals(match.Groups["detail"].Value, detail, StringComparison.Ordinal) ||
                match.Groups["job"].Success != requiresJob)
            {
                throw new InvalidDataException("A calibration observation does not match the fixed case, role, generation or record shape.");
            }
            CalibrationRecord observation = new CalibrationRecord();
            observation.Pid = uint.Parse(match.Groups["pid"].Value, NumberStyles.None, CultureInfo.InvariantCulture);
            observation.Creation = long.Parse(match.Groups["creation"].Value, NumberStyles.None, CultureInfo.InvariantCulture);
            observation.StdoutSlot = ulong.Parse(match.Groups["stdout"].Value, NumberStyles.None, CultureInfo.InvariantCulture);
            observation.StderrSlot = ulong.Parse(match.Groups["stderr"].Value, NumberStyles.None, CultureInfo.InvariantCulture);
            observation.ParentPid = uint.Parse(match.Groups["parent"].Value, NumberStyles.None, CultureInfo.InvariantCulture);
            if (requiresJob)
            {
                observation.JobActive = uint.Parse(match.Groups["active"].Value, NumberStyles.None, CultureInfo.InvariantCulture);
                observation.JobTotal = uint.Parse(match.Groups["total"].Value, NumberStyles.None, CultureInfo.InvariantCulture);
                observation.JobLimit = uint.Parse(match.Groups["limit"].Value, NumberStyles.None, CultureInfo.InvariantCulture);
                observation.JobFlags = uint.Parse(match.Groups["flags"].Value, NumberStyles.None, CultureInfo.InvariantCulture);
                string[] parts = match.Groups["pids"].Value.Split(',');
                if (parts.Length < 2 || parts.Length > MaximumJobProcesses)
                {
                    throw new InvalidDataException("A calibration final job census is incomplete or oversized.");
                }
                observation.JobPids = new uint[parts.Length];
                for (int index = 0; index < parts.Length; index++)
                {
                    observation.JobPids[index] = uint.Parse(parts[index], NumberStyles.None, CultureInfo.InvariantCulture);
                    if (observation.JobPids[index] == 0 ||
                        (index != 0 && observation.JobPids[index] <= observation.JobPids[index - 1]))
                    {
                        throw new InvalidDataException("A calibration final job census is not strictly ascending.");
                    }
                }
            }
            return observation;
        }

        private void RequireCalibrationCustody(CalibrationRecord rootReady, CalibrationRecord rootFinal,
            CalibrationRecord rootStimulus, CalibrationRecord rootRelease,
            CalibrationRecord descendantReady, CalibrationRecord descendantFinal,
            CalibrationRecord descendantStimulus, CalibrationRecord descendantRelease)
        {
            if (!_rootProcessId.HasValue || !_rootCreationTime.HasValue ||
                rootReady.Pid != _rootProcessId.Value || rootReady.Creation != _rootCreationTime.Value ||
                descendantReady.Pid == rootReady.Pid ||
                !HasSameFixtureGeneration(rootReady, rootFinal, rootStimulus, ContainedNativeMethods.GetCurrentProcessId()) ||
                !HasSameFixtureGeneration(descendantReady, descendantFinal, descendantStimulus, rootReady.Pid) ||
                rootReady.StdoutSlot == 0 || rootReady.StderrSlot == 0 ||
                descendantReady.StdoutSlot == 0 || descendantReady.StderrSlot == 0 ||
                rootRelease.Pid != rootReady.Pid || rootRelease.Creation != rootReady.Creation ||
                descendantRelease.Pid != descendantReady.Pid || descendantRelease.Creation != descendantReady.Creation ||
                rootRelease.StdoutSlot != 0 || rootRelease.StderrSlot != 0 || rootRelease.ParentPid != 0 ||
                descendantRelease.StdoutSlot != 0 || descendantRelease.StderrSlot != 0 || descendantRelease.ParentPid != 0 ||
                !HasSameFinalJobCensus(rootFinal, descendantFinal))
            {
                throw new InvalidDataException("The calibration readiness and outer-custody releases do not bind both observed generations.");
            }
            if (_lastJobActive != rootFinal.JobActive || _lastJobTotal != rootFinal.JobTotal ||
                _lastJobPids.Length != rootFinal.JobPids.Length)
            {
                throw new InvalidDataException("The held inner job does not match both complete fixture final censuses.");
            }
            bool rootMember = false;
            bool descendantMember = false;
            for (int index = 0; index < _lastJobPids.Length; index++)
            {
                if (_lastJobPids[index] != rootFinal.JobPids[index])
                {
                    throw new InvalidDataException("The held inner job population changed before calibration closure.");
                }
                rootMember |= _lastJobPids[index] == rootReady.Pid;
                descendantMember |= _lastJobPids[index] == descendantReady.Pid;
            }
            if (!rootMember || !descendantMember)
            {
                throw new InvalidDataException("Both silent calibration actors must remain in the held inner job.");
            }
        }

        private static bool HasSameFixtureGeneration(CalibrationRecord ready, CalibrationRecord final,
            CalibrationRecord stimulus, uint expectedParent)
        {
            return ready.ParentPid == expectedParent &&
                final.ParentPid == expectedParent && stimulus.ParentPid == expectedParent &&
                ready.Pid == final.Pid && ready.Pid == stimulus.Pid &&
                ready.Creation == final.Creation && ready.Creation == stimulus.Creation &&
                ready.StdoutSlot == final.StdoutSlot && ready.StdoutSlot == stimulus.StdoutSlot &&
                ready.StderrSlot == final.StderrSlot && ready.StderrSlot == stimulus.StderrSlot;
        }

        private static bool HasSameFinalJobCensus(CalibrationRecord root, CalibrationRecord descendant)
        {
            if (root.JobActive < 2 || root.JobActive != descendant.JobActive ||
                root.JobActive != root.JobPids.Length || root.JobTotal != descendant.JobTotal ||
                root.JobTotal > MaximumJobProcesses ||
                root.JobLimit != MaximumJobProcesses || descendant.JobLimit != MaximumJobProcesses ||
                root.JobFlags != (ContainedNativeMethods.JobLimitActiveProcess | ContainedNativeMethods.JobLimitKillOnClose) ||
                descendant.JobFlags != root.JobFlags ||
                root.JobPids.Length != descendant.JobPids.Length)
            {
                return false;
            }
            for (int index = 0; index < root.JobPids.Length; index++)
            {
                if (root.JobPids[index] != descendant.JobPids[index]) { return false; }
            }
            return true;
        }

        private void PumpToCompletion()
        {
            while (true)
            {
                CheckExecution();
                bool progress = PumpBoth();
                ObserveRoot();
                ObserveJob("LastPoll", _executionDeadline, false);
                if (_stdout.Overflowed || _stderr.Overflowed)
                {
                    RecordPrimary(ContainedPowerShellOutcome.OutputLimitExceeded, "OutputLimitExceeded",
                        new IOException("A standard stream exceeded its 65536-byte retention limit."));
                    return;
                }
                if (_rootExited && _rootExitCode != 0)
                {
                    RecordPrimary(ContainedPowerShellOutcome.ChildFailed, "ChildExitCode",
                        new IOException("The held root exited with a nonzero exit code."));
                    return;
                }
                if (_rootExited && _jobQuiescent && _stdout.Eof && _stderr.Eof)
                {
                    return;
                }
                if (!progress)
                {
                    WaitBriefly(_executionDeadline);
                }
            }
        }

        private bool PumpBoth()
        {
            bool progress = false;
            if (_gatewaySamples.Count < MaximumGatewaySamples - 1)
            {
                _gatewaySamples.Add(Gateway("Read"));
            }
            if (_stdoutFirst)
            {
                progress = _stderr.PumpOnce() | _stdout.PumpOnce();
            }
            else
            {
                progress = _stdout.PumpOnce() | _stderr.PumpOnce();
            }
            _stdoutFirst = !_stdoutFirst;
            return progress;
        }

        private void ObserveRoot()
        {
            if (_process == null || _rootExited)
            {
                return;
            }
            uint state = ContainedNativeMethods.WaitForSingleObject(_process.DangerousGetHandle(), 0);
            if (state == ContainedNativeMethods.WaitTimeout)
            {
                return;
            }
            if (state != ContainedNativeMethods.WaitObject0)
            {
                ThrowNative("WaitForSingleObject(root)");
            }
            uint code;
            if (!ContainedNativeMethods.GetExitCodeProcess(_process.DangerousGetHandle(), out code))
            {
                ThrowNative("GetExitCodeProcess(root)");
            }
            _rootExitCode = code;
            _rootExited = true;
            _rootExitQpc = Stopwatch.GetTimestamp();
        }

        private void ObserveJob(string phase, long deadline, bool cleanup)
        {
            if (_job == null || _job.IsClosed)
            {
                return;
            }
            _jobQuiescent = false;
            while (true)
            {
                CheckJobObservationDeadline(deadline, cleanup);
                List<ulong> firstPids = ReadCompleteJobPids();
                CheckJobObservationDeadline(deadline, cleanup);
                ContainedNativeMethods.BasicJobAccounting accounting;
                if (!ContainedNativeMethods.QueryInformationJobObject(_job.DangerousGetHandle(),
                    ContainedNativeMethods.JobObjectBasicAccountingInformation, out accounting,
                    (uint)Marshal.SizeOf(typeof(ContainedNativeMethods.BasicJobAccounting)), IntPtr.Zero))
                {
                    ThrowNative("QueryInformationJobObject(accounting)");
                }
                RequireJobAccounting(accounting.ActiveProcesses, accounting.TotalProcesses);
                CheckJobObservationDeadline(deadline, cleanup);
                List<ulong> lastPids = ReadCompleteJobPids();
                CheckJobObservationDeadline(deadline, cleanup);
                bool stable = firstPids.Count == lastPids.Count && accounting.ActiveProcesses == lastPids.Count;
                if (stable)
                {
                    for (int index = 0; index < firstPids.Count; index++)
                    {
                        if (firstPids[index] != lastPids[index])
                        {
                            stable = false;
                            break;
                        }
                    }
                }
                if (!stable)
                {
                    WaitBriefly(deadline);
                    continue;
                }
                StringBuilder record = new StringBuilder();
                record.Append(phase).Append('|').Append(Stopwatch.GetTimestamp().ToString(CultureInfo.InvariantCulture))
                    .Append('|').Append(accounting.ActiveProcesses.ToString(CultureInfo.InvariantCulture))
                    .Append('|').Append(accounting.TotalProcesses.ToString(CultureInfo.InvariantCulture))
                    .Append('|').Append(lastPids.Count.ToString(CultureInfo.InvariantCulture)).Append('|');
                for (int index = 0; index < lastPids.Count; index++)
                {
                    if (index != 0) { record.Append(','); }
                    record.Append(lastPids[index].ToString(CultureInfo.InvariantCulture));
                }
                _jobObservations[phase] = record.ToString();
                _lastJobPids = lastPids.ToArray();
                _lastJobActive = accounting.ActiveProcesses;
                _lastJobTotal = accounting.TotalProcesses;
                _jobQuiescent = lastPids.Count == 0 && accounting.ActiveProcesses == 0;
                return;
            }
        }

        private List<ulong> ReadCompleteJobPids()
        {
            IntPtr records = Marshal.AllocHGlobal(8 + MaximumJobProcesses * IntPtr.Size);
            try
            {
                if (!ContainedNativeMethods.QueryJobProcessIds(_job.DangerousGetHandle(),
                    ContainedNativeMethods.JobObjectBasicProcessIdList, records,
                    (uint)(8 + MaximumJobProcesses * IntPtr.Size), IntPtr.Zero))
                {
                    ThrowNative("QueryInformationJobObject(process list)");
                }
                uint assigned = unchecked((uint)Marshal.ReadInt32(records, 0));
                uint count = unchecked((uint)Marshal.ReadInt32(records, 4));
                RequireJobCounts(assigned, count);
                List<ulong> pids = new List<ulong>();
                for (int index = 0; index < count; index++)
                {
                    pids.Add(unchecked((ulong)Marshal.ReadIntPtr(records, 8 + index * IntPtr.Size).ToInt64()));
                }
                RequireCompleteJobPids(assigned, pids);
                pids.Sort();
                return pids;
            }
            finally
            {
                Marshal.FreeHGlobal(records);
            }
        }

        internal static void RequireJobCounts(uint assigned, uint returnedCount)
        {
            if (assigned > MaximumJobProcesses || returnedCount != assigned)
            {
                throw new InvalidDataException("The job PID list was partial or exceeded the bounded population.");
            }
        }

        internal static void RequireJobAccounting(uint active, uint total)
        {
            if (active > MaximumJobProcesses || total > MaximumJobProcesses || total < active)
            {
                throw new InvalidDataException("The job active or cumulative population exceeded the owned limit.");
            }
        }

        internal static void RequireCompleteJobPids(uint assigned, IList<ulong> pids)
        {
            if (pids == null || pids.Count != assigned || pids.Count > MaximumJobProcesses)
            {
                throw new InvalidDataException("The job PID list was incomplete.");
            }
            HashSet<ulong> distinct = new HashSet<ulong>();
            foreach (ulong pid in pids)
            {
                if (pid == 0 || !distinct.Add(pid))
                {
                    throw new InvalidDataException("The job PID list contains an invalid generation.");
                }
            }
        }

        private void CheckJobObservationDeadline(long deadline, bool cleanup)
        {
            if (!cleanup)
            {
                CheckExecution();
            }
            if (Stopwatch.GetTimestamp() >= deadline)
            {
                throw new TimeoutException(cleanup ? "The shared cleanup deadline elapsed during job observation." :
                    "The execution deadline elapsed during job observation.");
            }
        }

        private void Cleanup()
        {
            _cleanupEpisodes++;
            _gatewaySamples.Add(Gateway("Cleanup"));
            long deadline = Stopwatch.GetTimestamp() + (long)((double)CleanupMilliseconds * Stopwatch.Frequency / 1000);
            CloseIfPresent(_stdout == null ? null : _stdout.Writer, "StdoutChildWriter");
            CloseIfPresent(_stderr == null ? null : _stderr.Writer, "StderrChildWriter");
            CloseIfPresent(_stdin, "ChildStdin");
            if (_process != null && !_rootExited && !_memberConfirmed)
            {
                TerminateRoot();
            }
            if (_job != null && !_job.IsClosed && !_calibrationCloseAttempted &&
                (_primaryFailure != null || _cleanupFailures.Count != 0))
            {
                TerminateJob();
            }
            bool pipeFailed = false;
            bool rootQueryFailed = false;
            bool jobQueryFailed = false;
            while (Stopwatch.GetTimestamp() < deadline)
            {
                bool progress = false;
                if (!pipeFailed)
                {
                    try
                    {
                        if (_stdout != null && _stderr != null)
                        {
                            progress = PumpBoth();
                        }
                        else if (_stdout != null)
                        {
                            progress = _stdout.PumpOnce();
                        }
                        else if (_stderr != null)
                        {
                            progress = _stderr.PumpOnce();
                        }
                    }
                    catch (Exception exception)
                    {
                        pipeFailed = true;
                        RecordCleanup("DrainPipes", exception);
                        if (!_calibrationCloseAttempted) { TerminateJob(); }
                    }
                }
                if (!rootQueryFailed)
                {
                    try { ObserveRoot(); }
                    catch (Exception exception)
                    {
                        rootQueryFailed = true;
                        RecordCleanup("ObserveRoot", exception);
                        if (!_calibrationCloseAttempted) { TerminateJob(); }
                    }
                }
                if (!jobQueryFailed)
                {
                    try { ObserveJob("LastPoll", deadline, true); }
                    catch (Exception exception)
                    {
                        jobQueryFailed = true;
                        RecordCleanup("ObserveJob", exception);
                        if (!_calibrationCloseAttempted) { TerminateJob(); }
                    }
                }
                if ((_process == null || _rootExited) &&
                    (_job == null || _jobQuiescent || _calibrationJobClosed) &&
                    (_stdout == null || _stdout.Eof) && (_stderr == null || _stderr.Eof))
                {
                    break;
                }
                if (_job != null && !_jobTerminated && !_calibrationCloseAttempted &&
                    (_primaryFailure != null || _stdout != null && _stdout.Overflowed || _stderr != null && _stderr.Overflowed))
                {
                    TerminateJob();
                }
                if (!progress)
                {
                    WaitBriefly(deadline);
                }
            }
            if (_job != null && !_job.IsClosed)
            {
                try { ObserveJob("BeforeClose", deadline, true); }
                catch (Exception exception) { RecordCleanup("BeforeClose", exception); }
            }
            if (_process != null && !_rootExited)
            {
                if (!_memberConfirmed) { TerminateRoot(); }
                else if (!_calibrationCloseAttempted) { TerminateJob(); }
                RecordCleanup("RootStillAlive", null, "The held root did not exit within the shared cleanup deadline.");
            }
            if (_job != null && !_jobQuiescent && !_calibrationJobClosed)
            {
                RecordCleanup("JobStillActive", null, "The exact owned job was not observed empty.");
            }
            if (_stdout != null && !_stdout.Eof) { RecordCleanup("StdoutNoEof", null, "Stdout EOF was not observed."); }
            if (_stderr != null && !_stderr.Eof) { RecordCleanup("StderrNoEof", null, "Stderr EOF was not observed."); }
            if (_thread != null && !_thread.IsClosed && (_process == null || _rootExited))
            {
                Close(_thread, "PrimaryThread");
            }
            if (_rootExited && (_job == null || _jobQuiescent || _calibrationJobClosed) &&
                (_stdout == null || _stdout.Eof) && (_stderr == null || _stderr.Eof))
            {
                CloseIfPresent(_process, "RootProcess");
                CloseIfPresent(_stdout == null ? null : _stdout.Reader, "StdoutReader");
                CloseIfPresent(_stderr == null ? null : _stderr.Reader, "StderrReader");
            }
            if (_process == null && (_job == null || _jobQuiescent || _calibrationJobClosed))
            {
                CloseIfPresent(_stdout == null ? null : _stdout.Reader, "StdoutReader");
                CloseIfPresent(_stderr == null ? null : _stderr.Reader, "StderrReader");
            }
            if (_job != null && _jobQuiescent && !_calibrationCloseAttempted &&
                (_process == null || _process.IsClosed) &&
                (_thread == null || _thread.IsClosed))
            {
                Close(_job, "OwnedJob");
            }
            foreach (ContainedKernelHandle retained in _retainedHandles)
            {
                if (!retained.IsClosed && (retained != _job || !_calibrationCloseAttempted))
                {
                    Close(retained, "RetainedNativeHandle");
                }
            }
            bool kernelRetired = Closed(_job) && Closed(_process) && Closed(_thread) && Closed(_stdin) &&
                (_stdout == null || Closed(_stdout.Reader) && Closed(_stdout.Writer)) &&
                (_stderr == null || Closed(_stderr.Reader) && Closed(_stderr.Writer));
            foreach (ContainedKernelHandle retained in _retainedHandles)
            {
                kernelRetired = kernelRetired && retained.IsClosed;
            }
            if (kernelRetired)
            {
                bool inputsRetired = true;
                try { inputsRetired = CloseImage(_script, "RetireScript") && inputsRetired; }
                catch (Exception exception) { inputsRetired = false; RecordCleanup("RetireScript", exception); }
                try { inputsRetired = CloseImage(_executable, "RetireExecutable") && inputsRetired; }
                catch (Exception exception) { inputsRetired = false; RecordCleanup("RetireExecutable", exception); }
                if (inputsRetired && _environment != null && !_scratchRetired)
                {
                    try { DeleteOwnedScratch(deadline); }
                    catch (Exception exception) { RecordCleanup("RetireScratch", exception); }
                }
                kernelRetired = kernelRetired && inputsRetired;
            }
            _resourcesRetired = kernelRetired && _scratchRetired &&
                (_process == null || _rootExited) &&
                (_job == null || _jobQuiescent || _calibrationJobClosed) &&
                (_stdout == null || _stdout.Eof) &&
                (_stderr == null || _stderr.Eof);
            if (!_resourcesRetired && _cleanupFailures.Count == 0)
            {
                RecordCleanup("ResourcesUnretired", null, "The owned resource retirement predicate was not satisfied.");
            }
        }

        private void DeleteOwnedScratch(long deadline)
        {
            RequireOwnedScratchPath(_request.ScratchParent, _environment.ScratchDirectory);
            while (true)
            {
                try
                {
                    try
                    {
                        File.GetAttributes(_environment.ScratchDirectory);
                    }
                    catch (FileNotFoundException)
                    {
                        _scratchRetired = true;
                        return;
                    }
                    catch (DirectoryNotFoundException)
                    {
                        _scratchRetired = true;
                        return;
                    }
                    int entries = 0;
                    DeletePlainScratch(_environment.ScratchDirectory, deadline, ref entries);
                    _scratchRetired = true;
                    return;
                }
                catch (IOException exception)
                {
                    if (!IsRetryableScratchSharing(exception) ||
                        Stopwatch.GetTimestamp() >= deadline)
                    {
                        throw;
                    }
                    WaitBriefly(deadline);
                }
            }
        }

        internal static void RequireOwnedScratchPath(string scratchParent, string scratchDirectory)
        {
            const string prefix = "pspkt-contained-";
            string leaf = scratchDirectory == null ? null : Path.GetFileName(scratchDirectory);
            if (string.IsNullOrEmpty(scratchParent) || string.IsNullOrEmpty(leaf) ||
                leaf.Length != prefix.Length + 32 || !leaf.StartsWith(prefix, StringComparison.Ordinal) ||
                !string.Equals(Path.GetDirectoryName(scratchDirectory), scratchParent, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The scratch path is not a direct owned nonce directory.");
            }
            for (int index = prefix.Length; index < leaf.Length; index++)
            {
                char character = leaf[index];
                if (!((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')))
                {
                    throw new InvalidDataException("The scratch nonce is not canonical lowercase hexadecimal.");
                }
            }
        }

        internal static bool IsRetryableScratchSharing(IOException exception)
        {
            return exception != null && Marshal.GetHRForException(exception) == unchecked((int)0x80070020);
        }

        private static void DeletePlainScratch(string path, long deadline, ref int entries)
        {
            if (Stopwatch.GetTimestamp() >= deadline)
            {
                throw new TimeoutException("The shared scratch cleanup deadline elapsed.");
            }
            FileAttributes attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0 ||
                (attributes & FileAttributes.Directory) == 0)
            {
                throw new IOException("The owned scratch tree contains an unsupported directory.");
            }
            foreach (string entry in Directory.EnumerateFileSystemEntries(path))
            {
                if (Stopwatch.GetTimestamp() >= deadline || ++entries > MaximumScratchEntries)
                {
                    throw new TimeoutException("The owned scratch cleanup boundary was exceeded.");
                }
                FileAttributes childAttributes = File.GetAttributes(entry);
                if ((childAttributes & FileAttributes.ReparsePoint) != 0)
                {
                    throw new IOException("The owned scratch tree contains a reparse point.");
                }
                if ((childAttributes & FileAttributes.Directory) != 0)
                {
                    DeletePlainScratch(entry, deadline, ref entries);
                }
                else
                {
                    File.Delete(entry);
                }
            }
            Directory.Delete(path, false);
        }

        private void TerminateRoot()
        {
            if (_rootTerminated || _process == null || _rootExited) { return; }
            _rootTerminated = true;
            if (!ContainedNativeMethods.TerminateProcess(_process.DangerousGetHandle(), NonmemberRootTerminationStatus))
            {
                RecordCleanup("TerminateUnassignedRoot", Marshal.GetLastWin32Error());
            }
        }

        private void TerminateJob()
        {
            if (_jobTerminated || _job == null || _job.IsClosed) { return; }
            _jobTerminated = true;
            if (!ContainedNativeMethods.TerminateJobObject(_job.DangerousGetHandle(), ControlledJobTerminationStatus))
            {
                RecordCleanup("TerminateOwnedJob", Marshal.GetLastWin32Error());
            }
        }

        private static bool Closed(ContainedKernelHandle handle)
        {
            return handle == null || handle.IsClosed;
        }

        private bool CloseImage(ContainedImageAdmission image, string label)
        {
            if (image == null || image.IsClosed) { return true; }
            int nativeError;
            if (image.CloseChecked(out nativeError)) { return true; }
            RecordCleanup(label, nativeError);
            return false;
        }

        private void CloseIfPresent(ContainedKernelHandle handle, string label)
        {
            if (handle != null && !handle.IsClosed) { Close(handle, label); }
        }

        private void Close(ContainedKernelHandle handle, string label)
        {
            int error;
            if (!handle.CloseChecked(out error))
            {
                if (!_retainedHandles.Contains(handle)) { _retainedHandles.Add(handle); }
                RecordCleanup(label, error);
            }
        }

        private void RecordPrimary(ContainedPowerShellOutcome outcome, string reason, Exception exception)
        {
            Win32Exception native = exception as Win32Exception;
            ContainedPowerShellFailure candidate = new ContainedPowerShellFailure(reason,
                native == null ? (int?)null : native.NativeErrorCode, exception.Message);
            if (_primaryFailure == null)
            {
                _failureOutcome = outcome;
                _primaryOutcome = outcome;
            }
            _primaryFailure = KeepFirstFailure(_primaryFailure, candidate);
        }

        private void RecordCleanup(string reason, Exception exception)
        {
            Win32Exception native = exception as Win32Exception;
            RecordCleanup(reason, native == null ? (int?)null : native.NativeErrorCode, exception.Message);
        }

        private void RecordCleanup(string reason, int? nativeError, string message)
        {
            _cleanupFailures.Add(new ContainedPowerShellFailure(reason, nativeError, message));
        }

        private void RecordCleanup(string reason, int nativeError)
        {
            RecordCleanup(reason, nativeError, new Win32Exception(nativeError).Message);
        }

        private string Gateway(string name)
        {
            return name + "|" + _managedOwnerThreadId.ToString(CultureInfo.InvariantCulture) + "|" +
                _nativeOwnerThreadId.ToString(CultureInfo.InvariantCulture) + "|" +
                Stopwatch.GetTimestamp().ToString(CultureInfo.InvariantCulture);
        }

        private static void ThrowNative(string operation)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), operation + " failed.");
        }

        private static void WaitBriefly(long deadline)
        {
            long remaining = deadline - Stopwatch.GetTimestamp();
            if (remaining <= 0) { return; }
            int milliseconds = Math.Min(PollMilliseconds,
                (int)Math.Max(1, (double)remaining * 1000 / Stopwatch.Frequency));
            Thread.Sleep(milliseconds);
        }

        private sealed class CalibrationRecord
        {
            internal uint Pid;
            internal long Creation;
            internal ulong StdoutSlot;
            internal ulong StderrSlot;
            internal uint ParentPid;
            internal uint JobActive;
            internal uint JobTotal;
            internal uint JobLimit;
            internal uint JobFlags;
            internal uint[] JobPids;
        }
    }
}

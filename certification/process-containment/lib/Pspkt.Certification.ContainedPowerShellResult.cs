using System;

namespace Pspkt.Certification.ProcessContainment
{
    public sealed class ContainedPowerShellResult
    {
        private readonly byte[] _standardOutput;
        private readonly byte[] _standardError;
        private readonly ContainedPowerShellFailure[] _cleanupFailures;
        private readonly string[] _gatewaySamples;
        private readonly string[] _jobObservations;

        internal ContainedPowerShellResult(
            ContainedPowerShellOutcome outcome, uint? rootExitCode, uint? rootProcessId,
            long? rootCreationTime, bool rootExited, bool jobQuiescent, bool stdoutComplete,
            bool stderrComplete, bool resourcesRetired, byte[] standardOutput, byte[] standardError,
            ulong stdoutObservedBytes, ulong stderrObservedBytes, ContainedPowerShellFailure primaryFailure,
            ContainedPowerShellFailure[] cleanupFailures, int resumeCalls, int cleanupEpisodes,
            int createProcessCallCount, int managedOwnerThreadId, uint nativeOwnerThreadId,
            string[] gatewaySamples, string executableIdentity, string executableSha256,
            string sourceIdentity, string scratchDirectory, bool scratchRetired, long runStartQpc,
            long runEndQpc, long? rootExitObservedQpc, long? stdoutEofObservedQpc,
            long? stderrEofObservedQpc, long qpcFrequency, string[] jobObservations)
        {
            Outcome = outcome;
            RootExitCode = rootExitCode;
            RootProcessId = rootProcessId;
            RootCreationTime = rootCreationTime;
            RootExited = rootExited;
            JobQuiescent = jobQuiescent;
            StdoutComplete = stdoutComplete;
            StderrComplete = stderrComplete;
            ResourcesRetired = resourcesRetired;
            _standardOutput = (byte[])standardOutput.Clone();
            _standardError = (byte[])standardError.Clone();
            StdoutObservedBytes = stdoutObservedBytes;
            StderrObservedBytes = stderrObservedBytes;
            PrimaryFailure = primaryFailure;
            _cleanupFailures = (ContainedPowerShellFailure[])cleanupFailures.Clone();
            ResumeCalls = resumeCalls;
            CleanupEpisodes = cleanupEpisodes;
            CreateProcessCallCount = createProcessCallCount;
            ManagedOwnerThreadId = managedOwnerThreadId;
            NativeOwnerThreadId = nativeOwnerThreadId;
            _gatewaySamples = (string[])gatewaySamples.Clone();
            ExecutableIdentity = executableIdentity;
            ExecutableSha256 = executableSha256;
            SourceIdentity = sourceIdentity;
            ScratchDirectory = scratchDirectory;
            ScratchRetired = scratchRetired;
            RunStartQpc = runStartQpc;
            RunEndQpc = runEndQpc;
            RootExitObservedQpc = rootExitObservedQpc;
            StdoutEofObservedQpc = stdoutEofObservedQpc;
            StderrEofObservedQpc = stderrEofObservedQpc;
            QpcFrequency = qpcFrequency;
            _jobObservations = (string[])jobObservations.Clone();
        }

        public ContainedPowerShellOutcome Outcome { get; private set; }
        public uint? RootExitCode { get; private set; }
        public uint? RootProcessId { get; private set; }
        public long? RootCreationTime { get; private set; }
        public bool RootExited { get; private set; }
        public bool JobQuiescent { get; private set; }
        public bool StdoutComplete { get; private set; }
        public bool StderrComplete { get; private set; }
        public bool ResourcesRetired { get; private set; }
        public byte[] StandardOutput { get { return (byte[])_standardOutput.Clone(); } }
        public byte[] StandardError { get { return (byte[])_standardError.Clone(); } }
        public ulong StdoutObservedBytes { get; private set; }
        public ulong StderrObservedBytes { get; private set; }
        public ContainedPowerShellFailure PrimaryFailure { get; private set; }
        public ContainedPowerShellFailure[] CleanupFailures { get { return (ContainedPowerShellFailure[])_cleanupFailures.Clone(); } }
        public int ResumeCalls { get; private set; }
        public int CleanupEpisodes { get; private set; }
        public int CreateProcessCallCount { get; private set; }
        public int ManagedOwnerThreadId { get; private set; }
        public uint NativeOwnerThreadId { get; private set; }
        public string[] GatewaySamples { get { return (string[])_gatewaySamples.Clone(); } }
        public string ExecutableIdentity { get; private set; }
        public string ExecutableSha256 { get; private set; }
        public string SourceIdentity { get; private set; }
        public string ScratchDirectory { get; private set; }
        public bool ScratchRetired { get; private set; }
        public long RunStartQpc { get; private set; }
        public long RunEndQpc { get; private set; }
        public long? RootExitObservedQpc { get; private set; }
        public long? StdoutEofObservedQpc { get; private set; }
        public long? StderrEofObservedQpc { get; private set; }
        public long QpcFrequency { get; private set; }
        public string[] JobObservations { get { return (string[])_jobObservations.Clone(); } }
    }
}

namespace Pspkt.Certification.ProcessContainment
{
    public enum ContainedPowerShellOutcome
    {
        Succeeded = 0,
        RejectedBeforeCreate = 1,
        Cancelled = 2,
        TimedOut = 3,
        OutputLimitExceeded = 4,
        ChildFailed = 5,
        LaunchFailed = 6,
        IdentityFailed = 7,
        IoFailed = 8,
        CleanupIncomplete = 9
    }
}

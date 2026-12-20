namespace Pspkt.Certification.ProcessContainment
{
    public sealed class ContainedPowerShellFailure
    {
        internal ContainedPowerShellFailure(string reason, int? nativeErrorCode, string message)
        {
            Reason = reason;
            NativeErrorCode = nativeErrorCode;
            Message = message;
        }

        public string Reason { get; private set; }
        public int? NativeErrorCode { get; private set; }
        public string Message { get; private set; }
    }
}

using System;
using System.Diagnostics;
using System.Threading;
using Pspkt.Certification.ProcessContainment.Launch;

namespace Pspkt.Certification.ProcessContainment
{
    public static class ContainedPowerShellRunner
    {
        private static int s_admitted;

        public static ContainedPowerShellResult Run(ContainedPowerShellRequest request, CancellationToken cancellationToken)
        {
            long start = Stopwatch.GetTimestamp();
            if (Interlocked.Exchange(ref s_admitted, 1) != 0)
            {
                return ContainedLaunchOwner.AlreadyInvoked(start);
            }
            return new ContainedLaunchOwner(request, cancellationToken, start, ContainedOwnerPurpose.Production).Execute();
        }
    }
}

using System;
using System.Diagnostics;
using System.Threading;
using Pspkt.Certification.ProcessContainment;
using Pspkt.Certification.ProcessContainment.Launch;

namespace Pspkt.Certification.ProcessContainment.Qualification
{
    public static class QualificationControls
    {
        public static ContainedPowerShellResult RunFixedControl(
            string caseId, ContainedPowerShellRequest request, CancellationToken cancellationToken)
        {
            ContainedOwnerPurpose purpose;
            switch (caseId)
            {
                case "Control.SetupFailure":
                    purpose = ContainedOwnerPurpose.SetupFailureControl;
                    break;
                case "Control.CloseCalibration":
                    purpose = ContainedOwnerPurpose.CloseCalibrationControl;
                    break;
                case "Control.ParentLossEnabled":
                    purpose = ContainedOwnerPurpose.ParentLossControlEnabled;
                    break;
                case "Control.ParentLossDisabled":
                    purpose = ContainedOwnerPurpose.ParentLossControlDisabled;
                    break;
                default:
                    throw new ArgumentException("The case is not a fixed control purpose.", "caseId");
            }
            if (request == null)
            {
                throw new ArgumentNullException("request");
            }
            return new ContainedLaunchOwner(request, cancellationToken, Stopwatch.GetTimestamp(), purpose).Execute();
        }
    }
}

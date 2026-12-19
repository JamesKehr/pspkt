using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

namespace Pspkt.Certification.ProcessContainment.Qualification
{
    public static class LabComponents
    {
        private static int s_componentPermitState;
        private static string s_admittedComponentId;
        private static string s_admittedDirectory;

        public static string[] ReceiveComponentPermit(byte expectedKind, string expectedCaseId,
            string expectedRole, string runDirectory, string nonce, string sourceManifestSha256,
            string[] imageNames, string[] imageDigests, long deadlineQpc)
        {
            if (expectedKind != 5 || !string.Equals(expectedRole, "LabComponent", StringComparison.Ordinal) ||
                imageNames == null || imageDigests == null || imageNames.Length != 1 ||
                imageDigests.Length != 1 ||
                !string.Equals(imageNames[0], "lab.dll", StringComparison.Ordinal))
            {
                throw new InvalidDataException("Permit.WrongLabComponentRole");
            }
            if (Interlocked.CompareExchange(ref s_componentPermitState, 1, 0) != 0)
            {
                throw new InvalidDataException("Permit.LabComponentAlreadyAdmitted");
            }
            string[] records = ContainmentQualificationLabNative.ReceiveLabComponentPermit(expectedCaseId,
                runDirectory, nonce, sourceManifestSha256, imageDigests[0], deadlineQpc);
            s_admittedComponentId = expectedCaseId;
            s_admittedDirectory = runDirectory;
            Interlocked.Exchange(ref s_componentPermitState, 2);
            return records;
        }

        public static string[] RunFixedLabComponent(string componentId, string ownedDirectory)
        {
            if (Interlocked.CompareExchange(ref s_componentPermitState, 3, 2) != 2)
            {
                throw new InvalidDataException("Permit.LabComponentEntryWithoutAdmission");
            }
            if (!string.Equals(componentId, s_admittedComponentId, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Permit.LabComponentCaseMismatch");
            }
            if (!string.Equals(ownedDirectory, s_admittedDirectory, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Permit.LabComponentDirectoryMismatch");
            }
            ContainmentQualificationLab.RequirePlainOwnedPath(ownedDirectory, false);
            if (componentId == "Environment.UnsupportedModuleInputsReject")
            {
                return RunModuleVectors(componentId);
            }
            if (componentId == "Policy.GroupPrecedenceReject")
            {
                return RunPolicyVectors(componentId);
            }
            if (componentId == "Receipt.SharingOnlyPending")
            {
                return RunReceiptVectors(componentId, ownedDirectory);
            }
            if (componentId == "Snapshot.DocumentedAbiAndKnownPipeCompare")
            {
                string observation = ContainmentQualificationLabNative.RunDocumentedSnapshotAndPipeComponent();
                return new string[] { componentId + "|current-process-pss-none-and-known-pipes|Accepted|" + observation };
            }
            if (componentId == "Ledger.SkipDuplicateMissingReject")
            {
                return RunLedgerVectors(componentId);
            }
            throw new ArgumentException("Unknown lab component ID.", "componentId");
        }

        private static string[] RunModuleVectors(string componentId)
        {
            List<string> records = new List<string>();
            ModuleFacts core = new ModuleFacts(true);
            ExpectModuleAccepted(records, componentId, "core-two-machine-roots", core,
                @"X:\FixtureUser\Documents\PowerShell\Modules;X:\FixturePrograms\PowerShell\Modules;x:\fixturecore\pwsh\Modules;;X:\FixturePrograms\WindowsPowerShell\Modules;X:\FixtureWindows\system32\WindowsPowerShell\v1.0\Modules");

            core = new ModuleFacts(true);
            core.MachineRegistryRawValue = @"%WINDIR%\System32\WindowsPowerShell\v1.0\Modules";
            core.ObservedChildModulePath =
                @"X:\FixtureUser\Documents\PowerShell\Modules;X:\FixturePrograms\PowerShell\Modules;x:\fixturecore\pwsh\Modules;;X:\FixtureWindows\System32\WindowsPowerShell\v1.0\Modules";
            ExpectModuleAccepted(records, componentId, "core-home-only", core,
                @"X:\FixtureUser\Documents\PowerShell\Modules;X:\FixturePrograms\PowerShell\Modules;x:\fixturecore\pwsh\Modules;;X:\FixtureWindows\System32\WindowsPowerShell\v1.0\Modules");

            ModuleFacts desktop = new ModuleFacts(false);
            desktop.MachineRegistryRawValue = @"Z:\CustomModules;Z:\CustomModules";
            ExpectModuleRejected(records, componentId, "desktop-custom-machine-context", desktop,
                "Module.MachineRootsUnsupported");

            desktop = new ModuleFacts(false);
            ExpectModuleAccepted(records, componentId, "desktop-lowercase-registry-roots", desktop,
                @"X:\FixtureUser\Documents\WindowsPowerShell\Modules;X:\FixturePrograms\WindowsPowerShell\Modules;X:\FixtureWindows\system32\WindowsPowerShell\v1.0\Modules");

            desktop = new ModuleFacts(false);
            desktop.MachineRegistryRawValue = @"%SystemRoot%\system32\WindowsPowerShell\v1.0\Modules";
            ExpectModuleRejected(records, componentId, "desktop-one-machine-root", desktop,
                "Module.DesktopMachineRootsUnsupported");

            core = new ModuleFacts(true);
            core.CoreExecutablePath = @"X:\FixtureWindows\System32\WindowsPowerShell\v1.0\pwsh.exe";
            ExpectModuleRejected(records, componentId, "core-home-machine-deduplication", core,
                "Module.CoreDedupUnsupported");

            core = new ModuleFacts(true);
            core.CoreExecutablePath = @"X:\FixtureWindows\SysWOW64\pwsh.exe";
            ExpectModuleRejected(records, componentId, "core-syswow64-home", core,
                "Module.CorePsHomeUnsupported");

            core = new ModuleFacts(true);
            core.UserRegistryRawValue = "";
            ExpectModuleRejected(records, componentId, "user-registry-empty-override", core, "Module.UserScopeOverride");

            core = new ModuleFacts(true);
            core.UserConfigurationOverrideValue = @"X:\OtherModules";
            ExpectModuleRejected(records, componentId, "user-configuration-override", core, "Module.ConfigurationOverride");

            core = new ModuleFacts(true);
            core.SystemConfigurationOverrideValue = "";
            ExpectModuleRejected(records, componentId, "system-configuration-empty-override", core, "Module.ConfigurationOverride");

            core = new ModuleFacts(true);
            core.UserRegistryReadComplete = false;
            ExpectModuleRejected(records, componentId, "user-registry-incomplete", core, "Module.CaptureIncomplete");

            core = new ModuleFacts(true);
            core.MachineRegistryReadComplete = false;
            ExpectModuleRejected(records, componentId, "machine-registry-incomplete", core, "Module.CaptureIncomplete");

            core = new ModuleFacts(true);
            core.UserConfigurationReadComplete = false;
            ExpectModuleRejected(records, componentId, "user-configuration-incomplete", core, "Module.CaptureIncomplete");

            core = new ModuleFacts(true);
            core.SystemConfigurationReadComplete = false;
            ExpectModuleRejected(records, componentId, "system-configuration-incomplete", core, "Module.CaptureIncomplete");

            core = new ModuleFacts(true);
            core.IncomingProcessEnvironmentReadComplete = false;
            ExpectModuleRejected(records, componentId, "incoming-environment-incomplete", core, "Module.CaptureIncomplete");

            core = new ModuleFacts(true);
            core.IncomingProcessModulePath = "";
            ExpectModuleRejected(records, componentId, "core-incoming-empty-variable", core, "Module.IncomingProcessPathPresent");

            desktop = new ModuleFacts(false);
            desktop.IncomingProcessModulePath = @"X:\OtherModules";
            ExpectModuleRejected(records, componentId, "desktop-incoming-variable", desktop, "Module.IncomingProcessPathPresent");

            core = new ModuleFacts(true);
            core.MachineRegistryRawValue = @"X:\CustomModules";
            ExpectModuleRejected(records, componentId, "core-custom-machine-root", core, "Module.MachineRootsUnsupported");

            core = new ModuleFacts(true);
            core.MachineRegistryRawValue =
                @"%WINDIR%\System32\WindowsPowerShell\v1.0\Modules;%ProgramFiles%\WindowsPowerShell\Modules";
            ExpectModuleRejected(records, componentId, "core-machine-order", core, "Module.MachineRootsUnsupported");

            core = new ModuleFacts(true);
            core.MachineRegistryRawValue =
                @"%WINDIR%\System32\WindowsPowerShell\v1.0\Modules;%WINDIR%\System32\WindowsPowerShell\v1.0\Modules";
            ExpectModuleRejected(records, componentId, "core-machine-duplicate", core, "Module.MachineRootsUnsupported");

            core = new ModuleFacts(true);
            core.MachineRegistryRawValue = @"%UNDECLARED%\WindowsPowerShell\Modules";
            ExpectModuleRejected(records, componentId, "core-undeclared-expansion", core, "Module.MachineExpansionUnsupported");

            core = new ModuleFacts(true);
            core.MachineRegistryRawValue = null;
            ExpectModuleRejected(records, componentId, "core-machine-path-absent", core, "Module.MachineRootsUnsupported");

            core = new ModuleFacts(true);
            core.ObservedChildModulePath = @"X:\ObservedInsteadOfExpected";
            ExpectModuleRejected(records, componentId, "core-observed-path-differs", core, "Module.ChildPathMismatch");

            core = new ModuleFacts(true);
            core.DocumentsDirectory = null;
            ExpectModuleRejected(records, componentId, "documents-fact-missing", core, "Module.PathUnsupported");

            core = new ModuleFacts(true);
            core.CoreExecutablePath = null;
            ExpectModuleRejected(records, componentId, "core-executable-fact-missing", core, "Module.ExecutableFactMissing");

            return records.ToArray();
        }

        private static string[] RunPolicyVectors(string componentId)
        {
            List<string> records = new List<string>();
            PolicyFacts facts = new PolicyFacts();
            ExpectPolicyAccepted(records, componentId, "undefined-group-restricted-lower-scopes", facts);

            facts = new PolicyFacts();
            facts.MachinePolicy = "Bypass";
            facts.UserPolicy = "Bypass";
            facts.CurrentUserPolicy = "AllSigned";
            facts.LocalMachinePolicy = "Restricted";
            ExpectPolicyAccepted(records, componentId, "bypass-group-restricted-lower-scope", facts);

            facts = new PolicyFacts();
            facts.MachinePolicy = "Restricted";
            ExpectPolicyRejected(records, componentId, "machine-group-restricted-effective-bypass", facts, "Policy.GroupPolicyUnsupported");

            facts = new PolicyFacts();
            facts.UserPolicy = "AllSigned";
            facts.EffectiveChildPolicy = "AllSigned";
            ExpectPolicyRejected(records, componentId, "user-group-allsigned-effective-allsigned", facts, "Policy.GroupPolicyUnsupported");

            facts = new PolicyFacts();
            facts.ProcessPolicy = "Undefined";
            ExpectPolicyRejected(records, componentId, "process-scope-not-bypass", facts, "Policy.ProcessBypassMissing");

            facts = new PolicyFacts();
            facts.ChildProcessExecutionPolicyPreference = null;
            ExpectPolicyRejected(records, componentId, "child-preference-missing", facts, "Policy.CaptureIncomplete");

            facts = new PolicyFacts();
            facts.EffectiveChildPolicy = "RemoteSigned";
            ExpectPolicyRejected(records, componentId, "effective-child-not-bypass", facts, "Policy.EffectiveBypassMissing");

            facts = new PolicyFacts();
            facts.LocalMachinePolicy = null;
            ExpectPolicyRejected(records, componentId, "lower-scope-not-captured", facts, "Policy.CaptureIncomplete");

            facts = new PolicyFacts();
            facts.CurrentUserPolicy = "Unexpected";
            ExpectPolicyRejected(records, componentId, "unknown-lower-scope", facts, "Policy.UnknownScopeValue");

            return records.ToArray();
        }

        private static string[] RunReceiptVectors(string componentId, string ownedDirectory)
        {
            string path = Path.Combine(ownedDirectory, "sharing-component.json");
            if (File.Exists(path))
            {
                throw new InvalidDataException("Receipt.PreexistingComponentPath");
            }
            List<string> records = new List<string>();
            byte[] expected = new UTF8Encoding(false, true).GetBytes("{\"version\":1}");
            byte[] observed;
            using (FileStream heldWriter = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                heldWriter.Write(expected, 0, expected.Length);
                heldWriter.Flush(true);
                if (ContainmentQualificationLab.TryReadImmutableReceipt(path, out observed) || observed != null)
                {
                    throw new InvalidOperationException("Sharing-only pending was incorrectly admitted.");
                }
                records.Add(componentId + "|sharing-violation|Pending|Receipt.SharingPending");
            }
            observed = ContainmentQualificationLab.ReadImmutableReceipt(path);
            if (!ByteArraysEqual(expected, observed))
            {
                throw new InvalidOperationException("The immutable receipt bytes changed.");
            }
            records.Add(componentId + "|closed-writer|Accepted|Receipt.ExactBytes");
            File.Delete(path);
            try
            {
                ContainmentQualificationLab.TryReadImmutableReceipt(path, out observed);
            }
            catch (FileNotFoundException)
            {
                records.Add(componentId + "|missing-record|FileNotFoundException|Receipt.NoFalsePending");
                return records.ToArray();
            }
            throw new InvalidOperationException("A missing receipt was classified as sharing pending.");
        }

        private static bool ByteArraysEqual(byte[] first, byte[] second)
        {
            if (second == null || first.Length != second.Length) { return false; }
            for (int index = 0; index < first.Length; index++)
            {
                if (first[index] != second[index]) { return false; }
            }
            return true;
        }

        private static string[] RunLedgerVectors(string componentId)
        {
            List<string> records = new List<string>();
            string[] declared = { "PowerShell.Basic", "PowerShell.DescendantCapacity",
                "PowerShell.RetainedWriter" };
            if (ContainmentQualificationLab.RequireLedgerAdmission(declared, (string[])declared.Clone(), 14) !=
                "Ledger.ExactComplete")
            {
                throw new InvalidOperationException("The complete ledger did not admit its exact inventory.");
            }
            records.Add(componentId + "|complete|Accepted|Ledger.ExactComplete");
            ExpectLedgerRejected(records, componentId, "missing",
                declared, new string[] { "PowerShell.Basic", "PowerShell.DescendantCapacity" }, "Ledger.MissingCharge");
            ExpectLedgerRejected(records, componentId, "skip",
                declared, new string[] { "PowerShell.Basic", "PowerShell.RetainedWriter" }, "Ledger.SkippedOrReordered");
            ExpectLedgerRejected(records, componentId, "duplicate",
                declared, new string[] { "PowerShell.Basic", "PowerShell.Basic" }, "Ledger.DuplicateCharge");
            ExpectLedgerRejected(records, componentId, "unknown",
                declared, new string[] { "PowerShell.Basic", "Unknown" }, "Ledger.UnknownCase");
            ExpectLedgerRejected(records, componentId, "order",
                declared, new string[] { "PowerShell.DescendantCapacity", "PowerShell.Basic",
                    "PowerShell.RetainedWriter" }, "Ledger.SkippedOrReordered");
            return records.ToArray();
        }

        private static void ExpectLedgerRejected(List<string> records, string componentId,
            string scenario, string[] declared, string[] charged, string reason)
        {
            try
            {
                ContainmentQualificationLab.RequireLedgerAdmission(declared, charged, 14);
            }
            catch (InvalidDataException exception)
            {
                if (!string.Equals(exception.Message, reason, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("Ledger rejection reason changed.", exception);
                }
                records.Add(componentId + "|" + scenario + "|InvalidDataException|" + reason);
                return;
            }
            throw new InvalidOperationException("The ledger accepted an incomplete charge sequence.");
        }

        private static void ExpectModuleAccepted(
            List<string> records, string componentId, string caseName, ModuleFacts facts, string expectedPath)
        {
            string actualPath = RequireModuleFacts(facts);
            if (!string.Equals(actualPath, expectedPath, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("The accepted module vector returned a different expected engine path.");
            }
            records.Add(componentId + "|" + caseName + "|Accepted|Module.ExpectedChildPath");
        }

        private static void ExpectModuleRejected(
            List<string> records, string componentId, string caseName, ModuleFacts facts, string expectedCode)
        {
            try
            {
                RequireModuleFacts(facts);
            }
            catch (InvalidDataException exception)
            {
                if (!string.Equals(exception.Message, expectedCode, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("The module decision produced the wrong rejection code.", exception);
                }
                records.Add(componentId + "|" + caseName + "|InvalidDataException|" + expectedCode);
                return;
            }
            throw new InvalidOperationException("The module decision accepted a fixed rejection vector.");
        }

        private static void ExpectPolicyAccepted(
            List<string> records, string componentId, string caseName, PolicyFacts facts)
        {
            RequirePolicyFacts(facts);
            records.Add(componentId + "|" + caseName + "|Accepted|Policy.EffectiveBypass");
        }

        private static void ExpectPolicyRejected(
            List<string> records, string componentId, string caseName, PolicyFacts facts, string expectedCode)
        {
            try
            {
                RequirePolicyFacts(facts);
            }
            catch (InvalidDataException exception)
            {
                if (!string.Equals(exception.Message, expectedCode, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("The policy decision produced the wrong rejection code.", exception);
                }
                records.Add(componentId + "|" + caseName + "|InvalidDataException|" + expectedCode);
                return;
            }
            throw new InvalidOperationException("The policy decision accepted a fixed rejection vector.");
        }

        private static string RequireModuleFacts(ModuleFacts facts)
        {
            return ContainmentQualificationLab.RequireSupportedModuleInputs(
                facts.IsCoreEdition,
                facts.UserRegistryReadComplete,
                facts.UserRegistryRawValue,
                facts.MachineRegistryReadComplete,
                facts.MachineRegistryRawValue,
                facts.UserConfigurationReadComplete,
                facts.UserConfigurationOverrideValue,
                facts.SystemConfigurationReadComplete,
                facts.SystemConfigurationOverrideValue,
                facts.IncomingProcessEnvironmentReadComplete,
                facts.IncomingProcessModulePath,
                facts.DocumentsDirectory,
                facts.ProgramFilesDirectory,
                facts.SystemDrive,
                facts.SystemRoot,
                facts.WindowsDirectory,
                facts.ProgramDataDirectory,
                facts.DesktopExecutablePath,
                facts.CoreExecutablePath,
                facts.ObservedChildModulePath);
        }

        private static void RequirePolicyFacts(PolicyFacts facts)
        {
            ContainmentQualificationLab.RequireSupportedPolicy(
                facts.MachinePolicy,
                facts.UserPolicy,
                facts.ProcessPolicy,
                facts.CurrentUserPolicy,
                facts.LocalMachinePolicy,
                facts.EffectiveChildPolicy,
                facts.ChildProcessExecutionPolicyPreference);
        }

        private sealed class ModuleFacts
        {
            public bool IsCoreEdition;
            public bool UserRegistryReadComplete = true;
            public string UserRegistryRawValue;
            public bool MachineRegistryReadComplete = true;
            public string MachineRegistryRawValue =
                @"%ProgramFiles%\WindowsPowerShell\Modules;%SystemRoot%\system32\WindowsPowerShell\v1.0\Modules";
            public bool UserConfigurationReadComplete = true;
            public string UserConfigurationOverrideValue;
            public bool SystemConfigurationReadComplete = true;
            public string SystemConfigurationOverrideValue;
            public bool IncomingProcessEnvironmentReadComplete = true;
            public string IncomingProcessModulePath;
            public string DocumentsDirectory = @"X:\FixtureUser\Documents";
            public string ProgramFilesDirectory = @"X:\FixturePrograms";
            public string SystemDrive = "X:";
            public string SystemRoot = @"X:\FixtureWindows";
            public string WindowsDirectory = @"X:\FixtureWindows";
            public string ProgramDataDirectory = @"X:\FixtureProgramData";
            public string DesktopExecutablePath =
                @"X:\FixtureWindows\System32\WindowsPowerShell\v1.0\powershell.exe";
            public string CoreExecutablePath = @"X:\FixtureCore\pwsh\pwsh.exe";
            public string ObservedChildModulePath;

            public ModuleFacts(bool isCoreEdition)
            {
                IsCoreEdition = isCoreEdition;
                if (isCoreEdition)
                {
                    ObservedChildModulePath =
                        @"X:\FixtureUser\Documents\PowerShell\Modules;X:\FixturePrograms\PowerShell\Modules;x:\fixturecore\pwsh\Modules;;X:\FixturePrograms\WindowsPowerShell\Modules;X:\FixtureWindows\system32\WindowsPowerShell\v1.0\Modules";
                }
                else
                {
                    ObservedChildModulePath =
                        @"X:\FixtureUser\Documents\WindowsPowerShell\Modules;X:\FixturePrograms\WindowsPowerShell\Modules;X:\FixtureWindows\system32\WindowsPowerShell\v1.0\Modules";
                }
            }
        }

        private sealed class PolicyFacts
        {
            public string MachinePolicy = "Undefined";
            public string UserPolicy = "Undefined";
            public string ProcessPolicy = "Bypass";
            public string CurrentUserPolicy = "Restricted";
            public string LocalMachinePolicy = "Restricted";
            public string EffectiveChildPolicy = "Bypass";
            public string ChildProcessExecutionPolicyPreference = "Bypass";
        }
    }
}

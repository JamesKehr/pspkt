using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Security.Cryptography;
using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Threading;

namespace Pspkt.Certification.ProcessContainment.Qualification
{
    public static class ContainmentQualificationLab
    {
        public const int MaximumReceiptBytes = 4096;
        public const int SharingViolationHResult = unchecked((int)0x80070020);
        private const int PackageIdentityRejectedOutcome = 7;
        private const string ObservationBasePattern =
            "^\\{\"version\":1,\"caseId\":\"([A-Za-z0-9._-]+)\",\"role\":\"([A-Za-z]+)\"," +
            "\"nonce\":\"([0-9a-f]{32})\",\"pid\":([1-9][0-9]*|0)," +
            "\"creation\":([1-9][0-9]*|0),\"stdoutSlot\":([1-9][0-9]*|0)," +
            "\"stderrSlot\":([1-9][0-9]*|0),\"parentPid\":([1-9][0-9]*|0)," +
            "\"detail\":\"([A-Za-z0-9._:-]*)\"";

        public static byte[] ReadImmutableReceipt(string path)
        {
            byte[] contents;
            if (!TryReadImmutableReceipt(path, out contents))
            {
                throw new IOException("Receipt.SharingPending", SharingViolationHResult);
            }
            return contents;
        }

        public static bool TryReadImmutableReceipt(string path, out byte[] contents)
        {
            contents = null;
            if (string.IsNullOrEmpty(path) ||
                !string.Equals(Path.GetExtension(path), ".json", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Receipt.PathUnsupported");
            }
            RequirePlainOwnedPath(Path.GetDirectoryName(path), false);
            FileAttributes receiptAttributes;
            try { receiptAttributes = File.GetAttributes(path); }
            catch (IOException exception)
            {
                if (exception.HResult == SharingViolationHResult) { return false; }
                throw;
            }
            if ((receiptAttributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidDataException("Receipt.ReparseFile");
            }
            FileStream stream;
            try
            {
                stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            }

            catch (IOException exception)
            {
                if (exception.HResult == SharingViolationHResult)
                {
                    return false;
                }
                throw;
            }
            using (stream)
            {
                if (stream.Length < 1 || stream.Length > MaximumReceiptBytes)
                {
                    throw new InvalidDataException("Receipt.LengthUnsupported");
                }
                contents = new byte[(int)stream.Length];
                int offset = 0;
                while (offset != contents.Length)
                {
                    int count = stream.Read(contents, offset, contents.Length - offset);
                    if (count <= 0)
                    {
                        throw new InvalidDataException("Receipt.ShortRead");
                    }
                    offset += count;
                }
                if (stream.ReadByte() != -1)
                {
                    throw new InvalidDataException("Receipt.GrewDuringRead");
                }
                new UTF8Encoding(false, true).GetString(contents);
                return true;
            }
        }

        public static void RequirePlainOwnedPath(string path, bool requireFile)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 3 || path.Length > 1024 ||
                !Regex.IsMatch(path, "^[A-Za-z]:\\\\") ||
                !string.Equals(Path.GetFullPath(path), path, StringComparison.OrdinalIgnoreCase) ||
                path.IndexOfAny(new char[] { '/', '\0', '%', '"', '|', '?', '*' }) >= 0)
            {
                throw new InvalidDataException("Path.NotPlainAbsoluteDos");
            }
            string root = Path.GetPathRoot(path);
            string current = root;
            string[] segments = path.Substring(root.Length).Split('\\');
            for (int index = 0; index < segments.Length; index++)
            {
                if (segments[index].Length == 0 || segments[index] == "." || segments[index] == ".." ||
                    segments[index].IndexOf(':') >= 0)
                {
                    throw new InvalidDataException("Path.NoncanonicalSegment");
                }
                current = Path.Combine(current, segments[index]);
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0 ||
                    (index == segments.Length - 1 && requireFile &&
                        (File.GetAttributes(current) & FileAttributes.Directory) != 0))
                {
                    throw new InvalidDataException("Path.ReparseOrWrongLeaf");
                }
            }
        }

        public static string RequireLedgerAdmission(string[] expectedIds, string[] chargedIds, int maximumCharges)
        {
            if (expectedIds == null || chargedIds == null || maximumCharges < 1 ||
                expectedIds.Length < 1 || expectedIds.Length > maximumCharges ||
                chargedIds.Length > maximumCharges)
            {
                throw new InvalidDataException("Ledger.BoundExceeded");
            }
            HashSet<string> expected = new HashSet<string>(StringComparer.Ordinal);
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            for (int index = 0; index < expectedIds.Length; index++)
            {
                if (string.IsNullOrEmpty(expectedIds[index]) || !expected.Add(expectedIds[index]))
                {
                    throw new InvalidDataException("Ledger.InvalidInventory");
                }
            }
            for (int index = 0; index < chargedIds.Length; index++)
            {
                if (string.IsNullOrEmpty(chargedIds[index]) || !expected.Contains(chargedIds[index]))
                {
                    throw new InvalidDataException("Ledger.UnknownCase");
                }
                if (!seen.Add(chargedIds[index]))
                {
                    throw new InvalidDataException("Ledger.DuplicateCharge");
                }
                if (index >= expectedIds.Length ||
                    !string.Equals(expectedIds[index], chargedIds[index], StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Ledger.SkippedOrReordered");
                }

            }
            if (chargedIds.Length != expectedIds.Length)
            {
                throw new InvalidDataException("Ledger.MissingCharge");
            }
            return "Ledger.ExactComplete";
        }

        public static string RequireNextLedgerCharge(string[] expectedIds, string[] priorCharges,
            string requestedCaseId, int maximumCharges)
        {
            if (expectedIds == null || priorCharges == null || priorCharges.Length >= expectedIds.Length ||
                priorCharges.Length >= maximumCharges ||
                !string.Equals(expectedIds[priorCharges.Length], requestedCaseId, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Ledger.UnapprovedNextCharge");
            }
            HashSet<string> observed = new HashSet<string>(StringComparer.Ordinal);
            for (int index = 0; index < priorCharges.Length; index++)
            {
                if (string.IsNullOrEmpty(priorCharges[index]) || !observed.Add(priorCharges[index]) ||
                    !string.Equals(expectedIds[index], priorCharges[index], StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Ledger.PreviousChargeIncomplete");
                }
            }
            if (observed.Contains(requestedCaseId))
            {
                throw new InvalidDataException("Ledger.DuplicateCharge");
            }
            return requestedCaseId;
        }

        public static string ComputeReceiptSha256(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0 || bytes.Length > MaximumReceiptBytes)
            {
                throw new InvalidDataException("Receipt.DigestInputUnsupported");
            }
            using (SHA256 algorithm = SHA256.Create())
            {
                return BitConverter.ToString(algorithm.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
            }
        }

            public static FileStream PublishImmutableReceipt(string finalPath, byte[] bytes)
            {
                if (string.IsNullOrEmpty(finalPath) || bytes == null || bytes.Length < 1 ||
                    bytes.Length > MaximumReceiptBytes ||
                    !string.Equals(Path.GetExtension(finalPath), ".json", StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException("Receipt.InvalidPublication");
                }
                RequirePlainOwnedPath(Path.GetDirectoryName(finalPath), false);
                new UTF8Encoding(false, true).GetString(bytes);
                string pendingPath = finalPath + ".pending";
                if (File.Exists(finalPath) || File.Exists(pendingPath))
                {
                    throw new InvalidDataException("Receipt.PreexistingPublication");
                }
                using (FileStream pending = new FileStream(pendingPath, FileMode.CreateNew,
                    FileAccess.Write, FileShare.None))
                {
                    pending.Write(bytes, 0, bytes.Length);
                    pending.Flush(true);
                }
                File.Move(pendingPath, finalPath);
                FileStream pin = new FileStream(finalPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                try
                {
                    if (pin.Length != bytes.Length)
                    {
                        throw new InvalidDataException("Receipt.PublicationLengthChanged");
                    }
                    for (int index = 0; index < bytes.Length; index++)
                    {
                        if (pin.ReadByte() != bytes[index])
                        {
                            throw new InvalidDataException("Receipt.PublicationBytesChanged");
                        }
                    }
                    pin.Position = 0;
                    return pin;
                }
                catch
                {
                    pin.Dispose();
                    throw;
                }
            }

            public static byte[] PollImmutableReceipt(string finalPath, long deadlineQpc)
            {
                while (Stopwatch.GetTimestamp() < deadlineQpc)
                {
                    if (File.Exists(finalPath))
                    {
                        byte[] contents;
                        if (TryReadImmutableReceipt(finalPath, out contents))
                        {
                            return contents;
                        }
                    }
                    long remaining = deadlineQpc - Stopwatch.GetTimestamp();
                    int milliseconds = (int)Math.Min(25, Math.Max(1, remaining * 1000 / Stopwatch.Frequency));
                    Thread.Sleep(milliseconds);
                }
                throw new TimeoutException("Receipt.PollDeadlineExpired");
            }

            public static LabFixtureObservation RequireFixtureObservation(byte[] bytes,
                string expectedCaseId, string expectedRole, string expectedNonce, bool expectJob)
            {
                return RequireFixtureObservation(bytes, expectedCaseId, expectedRole, expectedNonce,
                    expectJob, true);
            }

            public static LabFixtureObservation RequireFixtureObservation(byte[] bytes,
                string expectedCaseId, string expectedRole, string expectedNonce, bool expectJob, bool killOnClose)
            {
                if (bytes == null || bytes.Length < 1 || bytes.Length > MaximumReceiptBytes ||
                    string.IsNullOrEmpty(expectedCaseId) || string.IsNullOrEmpty(expectedRole) ||
                    !Regex.IsMatch(expectedNonce ?? "", "^[0-9a-f]{32}$"))
                {
                    throw new InvalidDataException("Receipt.InvalidExpectedObservation");
                }
                string text = new UTF8Encoding(false, true).GetString(bytes);
                string decimalCapture = "([1-9][0-9]*|0)";
                string jobFields = ",\"job-active\":" + decimalCapture + ",\"job-total\":" + decimalCapture +
                    ",\"job-limit\":" + decimalCapture + ",\"job-flags\":" + decimalCapture +
                    ",\"job-pids\":\"([0-9,]*)\"";
                Match match = Regex.Match(text, ObservationBasePattern + (expectJob ? jobFields : "") + "\\}\\z",
                    RegexOptions.CultureInvariant);
                if (!match.Success || !string.Equals(match.Groups[1].Value, expectedCaseId, StringComparison.Ordinal) ||
                    !string.Equals(match.Groups[2].Value, expectedRole, StringComparison.Ordinal) ||
                    !string.Equals(match.Groups[3].Value, expectedNonce, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Receipt.NoncanonicalOrWrongRole");
                }
                uint processId = ParseBoundedUint(match.Groups[4].Value, true);
                long creation = ParseBoundedLong(match.Groups[5].Value, true);
                ulong stdoutSlot = ParseBoundedUlong(match.Groups[6].Value);
                ulong stderrSlot = ParseBoundedUlong(match.Groups[7].Value);
                uint parentId = ParseBoundedUint(match.Groups[8].Value, false);
                string detail = match.Groups[9].Value;
                uint active = 0;
                uint total = 0;
                uint limit = 0;
                uint flags = 0;
                uint[] members = new uint[0];
                if (expectJob)
                {
                    active = ParseBoundedUint(match.Groups[10].Value, false);
                    total = ParseBoundedUint(match.Groups[11].Value, false);
                    limit = ParseBoundedUint(match.Groups[12].Value, false);
                    flags = ParseBoundedUint(match.Groups[13].Value, false);
                    string list = match.Groups[14].Value;
                    if (list.Length != 0)
                    {
                        string[] parts = list.Split(',');
                        if (parts.Length > 4)
                        {
                            throw new InvalidDataException("Receipt.JobListBoundExceeded");
                        }
                        members = new uint[parts.Length];
                        for (int index = 0; index < parts.Length; index++)
                        {
                            members[index] = ParseBoundedUint(parts[index], true);
                            if (index != 0 && members[index - 1] >= members[index])
                            {
                                throw new InvalidDataException("Receipt.JobListNotAscending");
                            }
                        }
                    }
                    if (active != members.Length || limit != 4 ||
                        flags != (killOnClose ? (uint)(0x8 | 0x2000) : (uint)0x8) ||
                        total < active || total > 4)
                    {
                        throw new InvalidDataException("Receipt.JobPolicyMismatch");
                    }
                }
                return new LabFixtureObservation(processId, creation, stdoutSlot, stderrSlot,
                    parentId, detail, active, total, members);
            }

            public static string RequireFixtureConfiguration(byte[] bytes, string caseId, string role,
                string nonce, uint expectedProcessId, long expectedCreation,
                string[] expectedArgvAfterElementZero, string[] expectedEnvironmentNames,
                string[] expectedEnvironmentValues, string expectedPolicy, string expectedPackage)
            {
                if (bytes == null || bytes.Length > MaximumReceiptBytes || expectedArgvAfterElementZero == null ||
                    expectedEnvironmentNames == null || expectedEnvironmentValues == null ||
                    expectedEnvironmentNames.Length != expectedEnvironmentValues.Length ||
                    string.IsNullOrEmpty(expectedPolicy) || string.IsNullOrEmpty(expectedPackage))
                {
                    throw new InvalidDataException("Configuration.MissingExpectedFacts");
                }
                RequireExpectedEnvironmentInventory(expectedEnvironmentNames, expectedEnvironmentValues,
                    "Configuration.EnvironmentCount", "Configuration.EnvironmentMissingName", null);
                string text = new UTF8Encoding(false, true).GetString(bytes);
                Match prefix = Regex.Match(text, ObservationBasePattern, RegexOptions.CultureInvariant);
                if (!prefix.Success)
                {
                    throw new InvalidDataException("Configuration.MalformedObservedGeneration");
                }
                LabFixtureObservation observed = RequireFixtureObservation(
                    new UTF8Encoding(false, true).GetBytes(prefix.Value + "}"), caseId, role, nonce, false);
                if (observed.ProcessId != expectedProcessId || observed.CreationTime != expectedCreation ||
                    !string.Equals(observed.Detail, "configuration", StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Configuration.GenerationMismatch");
                }
                JsonCursor cursor = new JsonCursor(text, prefix.Length);
                cursor.RequireLiteral(",\"raw-argv\":[");
                string[] argv = cursor.ReadStringArray(128);
                if (argv.Length != expectedArgvAfterElementZero.Length + 1 ||
                    string.IsNullOrEmpty(argv[0]))
                {
                    throw new InvalidDataException("Configuration.RawArgvCountMismatch");
                }
                for (int index = 1; index < argv.Length; index++)
                {
                    if (!string.Equals(argv[index], expectedArgvAfterElementZero[index - 1], StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Configuration.RawArgvMismatch");
                    }
                }
                cursor.RequireLiteral(",\"environment\":[");
                List<string> observedNames = new List<string>();
                List<string> observedValues = new List<string>();
                while (!cursor.IsNextLiteral("]"))
                {
                    if (observedNames.Count >= 13)
                    {
                        throw new InvalidDataException("Configuration.EnvironmentCount");
                    }
                    if (observedNames.Count != 0) { cursor.RequireLiteral(","); }
                    cursor.RequireLiteral("{\"name\":");
                    observedNames.Add(cursor.ReadString());
                    cursor.RequireLiteral(",\"value\":");
                    observedValues.Add(cursor.ReadString());
                    cursor.RequireLiteral("}");
                }
                if (observedNames.Count != expectedEnvironmentNames.Length)
                {
                    throw new InvalidDataException("Configuration.EnvironmentCount");
                }
                HashSet<string> uniqueNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string name in observedNames)
                {
                    if (!uniqueNames.Add(name))
                    {
                        throw new InvalidDataException("Configuration.EnvironmentDuplicateName");
                    }
                }
                string previousName = null;
                HashSet<string> matchedNames = new HashSet<string>(StringComparer.Ordinal);
                for (int index = 0; index < observedNames.Count; index++)
                {
                    string name = observedNames[index];
                    if (name.Length == 0 || (previousName != null &&
                        string.CompareOrdinal(previousName, name) >= 0))
                    {
                        throw new InvalidDataException("Configuration.EnvironmentWriterOrder");
                    }
                    previousName = name;
                    string canonicalName = null;
                    foreach (string expectedName in expectedEnvironmentNames)
                    {
                        StringComparison comparison = IsEngineEnvironmentName(expectedName) ?
                            StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                        if (string.Equals(name, expectedName, comparison))
                        {
                            canonicalName = expectedName;
                            break;
                        }
                    }
                    if (canonicalName == null)
                    {
                        throw new InvalidDataException("Configuration.EnvironmentUnknownName");
                    }
                    matchedNames.Add(canonicalName);
                    if (!string.Equals(observedValues[index],
                        ExpectedEnvironmentValue(expectedEnvironmentNames, expectedEnvironmentValues,
                            canonicalName), StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Configuration.EnvironmentValueMismatch:" + canonicalName);
                    }
                }
                if (matchedNames.Count != expectedEnvironmentNames.Length)
                {
                    throw new InvalidDataException("Configuration.EnvironmentMissingName");
                }
                cursor.RequireLiteral("],\"policy\":");
                if (!string.Equals(cursor.ReadString(), expectedPolicy, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Configuration.PolicyScopeMismatch");
                }
                cursor.RequireLiteral(",\"package\":");
                if (!string.Equals(cursor.ReadString(), expectedPackage, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Configuration.PackageMismatch");
                }
                cursor.RequireLiteral("}");
                cursor.RequireEnd();
                return argv[0];
            }

            private static bool IsEngineEnvironmentName(string name)
            {
                return string.Equals(name, "PSExecutionPolicyPreference", StringComparison.Ordinal) ||
                    string.Equals(name, "PSModulePath", StringComparison.Ordinal) ||
                    string.Equals(name, "PATHEXT", StringComparison.Ordinal);
            }

            private static void RequireExpectedEnvironmentInventory(string[] names, string[] values,
                string countDiagnostic, string inventoryDiagnostic, string executablePath)
            {
                string[] required = { "APPDATA", "LOCALAPPDATA", "PSExecutionPolicyPreference",
                    "PSModulePath", "ProgramData", "ProgramFiles", "SystemDrive",
                    "SystemRoot", "TEMP", "TMP", "WINDIR", "PATHEXT" };
                bool core = executablePath != null && string.Equals(Path.GetFileName(executablePath),
                    "pwsh.exe", StringComparison.OrdinalIgnoreCase);
                bool shapeOnly = executablePath == null;
                int expectedCount = required.Length + (core ? 1 : 0);
                if (names == null || values == null || names.Length != values.Length ||
                    (shapeOnly ? names.Length != required.Length && names.Length != required.Length + 1 :
                        names.Length != expectedCount))
                {
                    throw new InvalidDataException(countDiagnostic);
                }
                if (!shapeOnly && !core && !string.Equals(Path.GetFileName(executablePath),
                    "powershell.exe", StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(inventoryDiagnostic);
                }
                for (int index = 0; index < required.Length; index++)
                {
                    if (!string.Equals(names[index], required[index], StringComparison.Ordinal))
                    {
                        throw new InvalidDataException(inventoryDiagnostic);
                    }
                    ExpectedEnvironmentValue(names, values, required[index]);
                }
                if (names.Length > required.Length)
                {
                    string path = values[required.Length];
                    if (!string.Equals(names[required.Length], "PATH", StringComparison.Ordinal) ||
                        string.IsNullOrEmpty(path) || !path.EndsWith(";", StringComparison.Ordinal) ||
                        (!shapeOnly && !string.Equals(path, Path.GetDirectoryName(executablePath) + ";",
                            StringComparison.Ordinal)))
                    {
                        throw new InvalidDataException(inventoryDiagnostic);
                    }
                }
                if (!string.Equals(ExpectedEnvironmentValue(names, values, "PATHEXT"),
                    ".CPL", StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Configuration.EnvironmentValueMismatch:PATHEXT");
                }
            }

            private static string ExpectedEnvironmentValue(string[] names, string[] values, string name)
            {
                if (names == null || values == null || names.Length != values.Length)
                {
                    throw new InvalidDataException("Configuration.EnvironmentMissingName");
                }
                string value = null;
                bool found = false;
                for (int index = 0; index < names.Length; index++)
                {
                    if (string.Equals(names[index], name, StringComparison.Ordinal))
                    {
                        if (found)
                        {
                            throw new InvalidDataException("Configuration.EnvironmentDuplicateName");
                        }
                        found = true;
                        value = values[index];
                    }
                }
                if (!found || value == null)
                {
                    throw new InvalidDataException("Configuration.EnvironmentMissingName");
                }
                return value;
            }

            public static LabHostResultReceipt PollHostResult(string runDirectory, string caseId,
                string role, string nonce, string sourceManifestSha256, long deadlineQpc)
            {
                string path = Path.Combine(runDirectory, "host-result.v1.json");
                RequirePlainOwnedPath(runDirectory, false);
                while (Stopwatch.GetTimestamp() < deadlineQpc)
                {
                    if (File.Exists(path))
                    {
                        byte[] bytes = null;
                        FileStream stream = null;
                        bool completedRead = false;
                        try
                        {
                            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                            {
                                throw new InvalidDataException("Result.ReparsePublication");
                            }
                            stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                            if (stream.Length < 1 || stream.Length > 262144)
                            {
                                throw new InvalidDataException("Result.InvalidPublicationLength");
                            }
                            bytes = new byte[(int)stream.Length];
                            int offset = 0;
                            while (offset != bytes.Length)
                            {
                                int count = stream.Read(bytes, offset, bytes.Length - offset);
                                if (count < 1)
                                {
                                    throw new InvalidDataException("Result.ShortRead");
                                }
                                offset += count;
                            }
                            if (stream.ReadByte() != -1)
                            {
                                throw new InvalidDataException("Result.GrewWhilePinned");
                            }
                            completedRead = true;
                        }
                        catch (IOException exception)
                        {
                            if (exception.HResult != SharingViolationHResult)
                            {
                                throw;
                            }
                            bytes = null;
                        }
                        finally
                        {
                            if (stream != null && !completedRead) { stream.Dispose(); }
                        }
                        if (bytes != null)
                        {
                          try
                          {
                            string text = new UTF8Encoding(false, true).GetString(bytes);
                            JsonCursor reader = new JsonCursor(text, 0, 262144);
                            Dictionary<string, object> record = reader.ReadValue(0) as Dictionary<string, object>;
                            reader.RequireEnd();
                            if (record == null || record.Count != 9 ||
                                RequiredNumber(record, "Version", 1, 1) != 1 ||
                                RequiredString(record, "CaseId") != caseId ||
                                RequiredString(record, "Role") != role ||
                                RequiredString(record, "Nonce") != nonce ||
                                RequiredString(record, "SourceManifestSha256") != sourceManifestSha256)
                            {
                                throw new InvalidDataException("Result.PublicationBindingMismatch");
                            }
                            string classification = RequiredString(record, "Classification");
                            if (classification != (role == "ProductionHost" ? "ProductionRun" :
                                role == "ControlHost" ? "ControlSourceOnly" : "ComponentObservation"))
                            {
                                throw new InvalidDataException("Result.WrongExecutionClassification");
                            }
                            string[] permits = RequiredStringArray(record, "PermitRecords", 64);
                            string[] components = RequiredStringArray(record, "ComponentRecords", 64);
                            if (permits.Length == 0)
                            {
                                throw new InvalidDataException("Result.MissingCompiledPermitEvidence");
                            }
                            object result;
                            if (!record.TryGetValue("Result", out result))
                            {
                                throw new InvalidDataException("Result.MissingActualReturnField");
                            }
                            if (role == "ProductionHost" || role == "ControlHost")
                            {
                                Dictionary<string, object> fields = result as Dictionary<string, object>;
                                if (fields == null || components.Length != 0)
                                {
                                    throw new InvalidDataException("Result.ExpectedActualRunReturn");
                                }
                                return new LabHostResultReceipt(classification, permits, components,
                                    RequireActualReturn(fields), stream);
                            }
                            if (result != null || components.Length == 0)
                            {
                                throw new InvalidDataException("Result.ComponentReturnedProductionResult");
                            }
                            return new LabHostResultReceipt(classification, permits, components, null, stream);
                          }
                          catch
                          {
                              stream.Dispose();
                              throw;
                          }
                        }
                    }
                    Thread.Sleep((int)Math.Min(25, Math.Max(1,
                        (deadlineQpc - Stopwatch.GetTimestamp()) * 1000 / Stopwatch.Frequency)));
                }
                throw new TimeoutException("Result.PublicationDeadlineExpired");
            }

            private static LabReturnedRun RequireActualReturn(Dictionary<string, object> fields)
            {
                string[] required = { "Outcome", "RootExitCode", "RootProcessId", "RootCreationTime",
                    "RootExited", "JobQuiescent", "StdoutComplete", "StderrComplete", "ResourcesRetired",
                    "StandardOutput", "StandardError", "StdoutObservedBytes", "StderrObservedBytes",
                    "PrimaryFailure", "CleanupFailures", "ResumeCalls", "CleanupEpisodes",
                    "CreateProcessCallCount", "ManagedOwnerThreadId", "NativeOwnerThreadId",
                    "GatewaySamples", "ExecutableIdentity", "ExecutableSha256", "SourceIdentity",
                    "ScratchDirectory", "ScratchRetired", "RunStartQpc", "RunEndQpc",
                    "RootExitObservedQpc", "StdoutEofObservedQpc", "StderrEofObservedQpc",
                    "QpcFrequency", "JobObservations" };
                if (fields.Count != required.Length)
                {
                    throw new InvalidDataException("Result.IncompleteProductionReturn");
                }
                foreach (string name in required)
                {
                    if (!fields.ContainsKey(name))
                    {
                        throw new InvalidDataException("Result.MissingProductionProperty:" + name);
                    }
                }
                long outcome = RequiredNumber(fields, "Outcome", 0, 9);
                byte[] stdout = RequiredBytes(fields, "StandardOutput");
                byte[] stderr = RequiredBytes(fields, "StandardError");
                long observedStdout = RequiredNumber(fields, "StdoutObservedBytes", stdout.Length, long.MaxValue);
                long observedStderr = RequiredNumber(fields, "StderrObservedBytes", stderr.Length, long.MaxValue);
                List<object> failures = fields["CleanupFailures"] as List<object>;
                if (failures == null || failures.Count > 64)
                {
                    throw new InvalidDataException("Result.InvalidCleanupFailureArray");
                }
                foreach (object failure in failures)
                {
                    RequireFailure(failure as Dictionary<string, object>);
                }
                string primaryReason = fields["PrimaryFailure"] == null ? null :
                    RequireFailure(fields["PrimaryFailure"] as Dictionary<string, object>);
                string[] gateway = RequiredStringArray(fields, "GatewaySamples", 128);
                string[] job = RequiredStringArray(fields, "JobObservations", 4);
                long start = RequiredNumber(fields, "RunStartQpc", 1, long.MaxValue);
                long end = RequiredNumber(fields, "RunEndQpc", start, long.MaxValue);
                long frequency = RequiredNumber(fields, "QpcFrequency", 1, long.MaxValue);
                int managedOwner = (int)RequiredNumber(fields, "ManagedOwnerThreadId", 1, int.MaxValue);
                uint nativeOwner = (uint)RequiredNumber(fields, "NativeOwnerThreadId", 1, uint.MaxValue);
                if (frequency != Stopwatch.Frequency ||
                    managedOwner < 1 || nativeOwner < 1)
                {
                    throw new InvalidDataException("Result.OwnerThreadOrClockMismatch");
                }
                bool createGateway = false;
                bool cleanupGateway = false;
                foreach (string sample in gateway)
                {
                    string[] parts = sample.Split('|');
                    long sampleTick;
                    if (parts.Length != 4 ||
                        (parts[0] != "Create" && parts[0] != "Read" && parts[0] != "Cleanup") ||
                        parts[1] != managedOwner.ToString(CultureInfo.InvariantCulture) ||
                        parts[2] != nativeOwner.ToString(CultureInfo.InvariantCulture) ||
                        !long.TryParse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture,
                            out sampleTick) || sampleTick < start || sampleTick > end)
                    {
                        throw new InvalidDataException("Result.GatewayChangedOwnerOrClock");
                    }
                    if (parts[0] == "Create") { createGateway = true; }
                    if (parts[0] == "Cleanup") { cleanupGateway = true; }
                }
                if (!createGateway || !cleanupGateway)
                {
                    throw new InvalidDataException("Result.MissingCreateOrCleanupGateway");
                }
                HashSet<string> jobPhases = new HashSet<string>(StringComparer.Ordinal);
                foreach (string observation in job)
                {
                    string[] parts = observation.Split('|');
                    long tick;
                    uint active;
                    uint total;
                    uint count;
                    if (parts.Length != 6 ||
                        (parts[0] != "AfterCreate" && parts[0] != "LastPoll" &&
                            parts[0] != "BeforeClose") || !jobPhases.Add(parts[0]) ||
                        !long.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture,
                            out tick) || tick < start || tick > end ||
                        !uint.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture,
                            out active) ||
                        !uint.TryParse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture,
                            out total) ||
                        !uint.TryParse(parts[4], NumberStyles.None, CultureInfo.InvariantCulture,
                            out count) || count > 4 || active != count || total < count || total > 4 ||
                        (count == 0 && parts[5].Length != 0) ||
                        (count != 0 && ParseStrictJobIds(parts[5]).Length != count))
                    {
                        throw new InvalidDataException("Result.JobObservationNoncanonical");
                    }
                }
                if (!jobPhases.Contains("AfterCreate") || !jobPhases.Contains("BeforeClose"))
                {
                    throw new InvalidDataException("Result.MissingPreCloseJobObservation");
                }
                return new LabReturnedRun((int)outcome, primaryReason,
                    OptionalNumber(fields, "RootExitCode", 0, uint.MaxValue),
                    OptionalNumber(fields, "RootProcessId", 1, uint.MaxValue),
                    OptionalNumber(fields, "RootCreationTime", 1, long.MaxValue),
                    RequiredBoolean(fields, "RootExited"), RequiredBoolean(fields, "JobQuiescent"),
                    RequiredBoolean(fields, "StdoutComplete"), RequiredBoolean(fields, "StderrComplete"),
                    RequiredBoolean(fields, "ResourcesRetired"),
                    RequiredBoolean(fields, "ScratchRetired"),
                    (int)RequiredNumber(fields, "ResumeCalls", 0, 1),
                    (int)RequiredNumber(fields, "CleanupEpisodes", 0, 1),
                    (int)RequiredNumber(fields, "CreateProcessCallCount", 0, 1),
                    managedOwner, nativeOwner,
                    stdout, stderr, observedStdout, observedStderr, failures.Count,
                    RequiredString(fields, "ExecutableIdentity", true),
                    RequiredString(fields, "ExecutableSha256", true),
                    RequiredString(fields, "SourceIdentity", true),
                    RequiredString(fields, "ScratchDirectory", true),
                    start, end, frequency,
                    OptionalNumber(fields, "RootExitObservedQpc", 1, long.MaxValue),
                    OptionalNumber(fields, "StdoutEofObservedQpc", 1, long.MaxValue),
                    OptionalNumber(fields, "StderrEofObservedQpc", 1, long.MaxValue),
                    gateway, job);
            }

            private static uint[] ParseStrictJobIds(string text)
            {
                string[] parts = text.Split(',');
                if (parts.Length > 4)
                {
                    throw new InvalidDataException("Result.JobPidBoundExceeded");
                }
                uint[] identifiers = new uint[parts.Length];
                for (int index = 0; index < parts.Length; index++)
                {
                    if (!Regex.IsMatch(parts[index], "^[1-9][0-9]*$") ||
                        !uint.TryParse(parts[index], NumberStyles.None, CultureInfo.InvariantCulture,
                            out identifiers[index]) ||
                        (index != 0 && identifiers[index] <= identifiers[index - 1]))
                    {
                        throw new InvalidDataException("Result.JobPidListNoncanonical");
                    }
                }
                return identifiers;
            }

            private static string RequireFailure(Dictionary<string, object> failure)
            {
                if (failure == null || failure.Count != 3 || !failure.ContainsKey("NativeErrorCode") ||
                    !failure.ContainsKey("Message") || string.IsNullOrEmpty(RequiredString(failure, "Reason")) ||
                    string.IsNullOrEmpty(RequiredString(failure, "Message")))
                {
                    throw new InvalidDataException("Result.InvalidFailureRecord");
                }
                OptionalNumber(failure, "NativeErrorCode", int.MinValue, int.MaxValue);
                return RequiredString(failure, "Reason");
            }

            private static long RequiredNumber(Dictionary<string, object> record, string name, long minimum, long maximum)
            {
                object raw;
                if (!record.TryGetValue(name, out raw) || !(raw is long) ||
                    (long)raw < minimum || (long)raw > maximum)
                {
                    throw new InvalidDataException("Result.InvalidNumericProperty:" + name);
                }
                return (long)raw;
            }

            private static long? OptionalNumber(Dictionary<string, object> record,
                string name, long minimum, long maximum)
            {
                object raw;
                if (!record.TryGetValue(name, out raw))
                {
                    throw new InvalidDataException("Result.MissingOptionalProperty:" + name);
                }
                return raw == null ? (long?)null : RequiredNumber(record, name, minimum, maximum);
            }

            private static string RequiredString(Dictionary<string, object> record, string name)
            {
                return RequiredString(record, name, false);
            }

            private static string RequiredString(Dictionary<string, object> record, string name, bool nullable)
            {
                object raw;
                if (!record.TryGetValue(name, out raw) || (!nullable && !(raw is string)) ||
                    (raw != null && !(raw is string)))
                {
                    throw new InvalidDataException("Result.InvalidStringProperty:" + name);
                }
                return (string)raw;
            }

            private static bool RequiredBoolean(Dictionary<string, object> record, string name)
            {
                object raw;
                if (!record.TryGetValue(name, out raw) || !(raw is bool))
                {
                    throw new InvalidDataException("Result.InvalidBooleanProperty:" + name);
                }
                return (bool)raw;
            }

            private static string[] RequiredStringArray(Dictionary<string, object> record, string name, int maximum)
            {
                object raw;
                if (!record.TryGetValue(name, out raw))
                {
                    throw new InvalidDataException("Result.MissingArray:" + name);
                }
                List<object> values = raw as List<object>;
                if (values == null || values.Count > maximum)
                {
                    throw new InvalidDataException("Result.InvalidArray:" + name);
                }
                string[] strings = new string[values.Count];
                for (int index = 0; index < strings.Length; index++)
                {
                    strings[index] = values[index] as string;
                    if (strings[index] == null || strings[index].Length > 4096)
                    {
                        throw new InvalidDataException("Result.InvalidArrayElement:" + name);
                    }
                }
                return strings;
            }

            private static byte[] RequiredBytes(Dictionary<string, object> record, string name)
            {
                object raw;
                if (!record.TryGetValue(name, out raw))
                {
                    throw new InvalidDataException("Result.MissingOutput:" + name);
                }
                string encoded = raw as string;
                if (encoded != null)
                {
                    if (encoded.Length > 87384)
                    {
                        throw new InvalidDataException("Result.EncodedOutputTooLong");
                    }
                    byte[] decoded;
                    try { decoded = Convert.FromBase64String(encoded); }
                    catch (FormatException exception)
                    {
                        throw new InvalidDataException("Result.InvalidBase64Output", exception);
                    }
                    if (decoded.Length > 65536 ||
                        !string.Equals(Convert.ToBase64String(decoded), encoded, StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Result.NoncanonicalByteEncoding");
                    }
                    return decoded;
                }
                List<object> values = raw as List<object>;
                if (values == null || values.Count > 65536)
                {
                    throw new InvalidDataException("Result.OutputNotBoundedByteArray");
                }
                byte[] bytes = new byte[values.Count];
                for (int index = 0; index < bytes.Length; index++)
                {
                    if (!(values[index] is long) || (long)values[index] < 0 || (long)values[index] > 255)
                    {
                        throw new InvalidDataException("Result.OutputNotByteArray");
                    }
                    bytes[index] = (byte)(long)values[index];
                }
                return bytes;
            }

            public sealed class LabHostResultReceipt
            {
                private readonly string[] _permitRecords;
                private readonly string[] _componentRecords;
                private FileStream _pin;
                internal LabHostResultReceipt(string classification, string[] permits,
                    string[] components, LabReturnedRun returnedRun, FileStream pin)
                {
                    Classification = classification;
                    _permitRecords = (string[])permits.Clone();
                    _componentRecords = (string[])components.Clone();
                    ReturnedRun = returnedRun;
                    _pin = pin;
                }
                public string Classification { get; private set; }
                public string[] PermitRecords { get { return (string[])_permitRecords.Clone(); } }
                public string[] ComponentRecords { get { return (string[])_componentRecords.Clone(); } }
                public LabReturnedRun ReturnedRun { get; private set; }
                public bool IsPinned { get { return _pin != null; } }

                public void ReleaseAfterHostRetirement(ContainmentQualificationLabNative.LabHost host)
                {
                    if (host == null || !host.ResourcesRetired || _pin == null)
                    {
                        throw new InvalidDataException("Result.HostCustodyStillLive");
                    }
                    _pin.Dispose();
                    _pin = null;
                }
            }

            public sealed class LabReturnedRun
            {
                private readonly byte[] _stdout;
                private readonly byte[] _stderr;
                private readonly string[] _gateway;
                private readonly string[] _job;
                internal LabReturnedRun(int outcome, string primaryReason, long? exitCode,
                    long? rootPid, long? rootCreation, bool rootExited, bool jobQuiescent,
                    bool stdoutComplete, bool stderrComplete, bool resourcesRetired, bool scratchRetired,
                    int resumes, int cleanupEpisodes, int creates,
                    int managedOwnerThreadId, uint nativeOwnerThreadId, byte[] stdout, byte[] stderr,
                    long observedStdout, long observedStderr, int cleanupFailureCount,
                    string executableIdentity, string executableSha256, string sourceIdentity,
                    string scratchDirectory, long start, long end, long frequency,
                    long? rootExitQpc, long? stdoutEofQpc, long? stderrEofQpc,
                    string[] gateway, string[] job)
                {
                    Outcome = outcome; PrimaryReason = primaryReason; RootExitCode = exitCode;
                    RootProcessId = rootPid; RootCreationTime = rootCreation;
                    RootExited = rootExited; JobQuiescent = jobQuiescent;
                    StdoutComplete = stdoutComplete; StderrComplete = stderrComplete;
                    ResourcesRetired = resourcesRetired; ScratchRetired = scratchRetired;
                    ResumeCalls = resumes; CleanupEpisodes = cleanupEpisodes;
                    CreateProcessCallCount = creates;
                    ManagedOwnerThreadId = managedOwnerThreadId;
                    NativeOwnerThreadId = nativeOwnerThreadId;
                    _stdout = (byte[])stdout.Clone(); _stderr = (byte[])stderr.Clone();
                    StdoutObservedBytes = observedStdout; StderrObservedBytes = observedStderr;
                    CleanupFailureCount = cleanupFailureCount;
                    ExecutableIdentity = executableIdentity; ExecutableSha256 = executableSha256;
                    SourceIdentity = sourceIdentity; ScratchDirectory = scratchDirectory;
                    RunStartQpc = start; RunEndQpc = end; QpcFrequency = frequency;
                    RootExitObservedQpc = rootExitQpc; StdoutEofObservedQpc = stdoutEofQpc;
                    StderrEofObservedQpc = stderrEofQpc;
                    _gateway = (string[])gateway.Clone(); _job = (string[])job.Clone();
                }
                public int Outcome { get; private set; }
                public string PrimaryReason { get; private set; }
                public long? RootExitCode { get; private set; }
                public long? RootProcessId { get; private set; }
                public long? RootCreationTime { get; private set; }
                public bool RootExited { get; private set; }
                public bool JobQuiescent { get; private set; }
                public bool StdoutComplete { get; private set; }
                public bool StderrComplete { get; private set; }
                public bool ResourcesRetired { get; private set; }
                public bool ScratchRetired { get; private set; }
                public int ResumeCalls { get; private set; }
                public int CleanupEpisodes { get; private set; }
                public int CreateProcessCallCount { get; private set; }
                public int ManagedOwnerThreadId { get; private set; }
                public uint NativeOwnerThreadId { get; private set; }
                public byte[] StandardOutput { get { return (byte[])_stdout.Clone(); } }
                public byte[] StandardError { get { return (byte[])_stderr.Clone(); } }
                public long StdoutObservedBytes { get; private set; }
                public long StderrObservedBytes { get; private set; }
                public int CleanupFailureCount { get; private set; }
                public string ExecutableIdentity { get; private set; }
                public string ExecutableSha256 { get; private set; }
                public string SourceIdentity { get; private set; }
                public string ScratchDirectory { get; private set; }
                public long RunStartQpc { get; private set; }
                public long RunEndQpc { get; private set; }
                public long QpcFrequency { get; private set; }
                public long? RootExitObservedQpc { get; private set; }
                public long? StdoutEofObservedQpc { get; private set; }
                public long? StderrEofObservedQpc { get; private set; }
                public string[] GatewaySamples { get { return (string[])_gateway.Clone(); } }
                public string[] JobObservations { get { return (string[])_job.Clone(); } }
            }

            private sealed class JsonCursor
            {
                private readonly string _text;
                private readonly int _maximumStringLength;
                private int _offset;

                internal JsonCursor(string text, int offset)
                    : this(text, offset, MaximumReceiptBytes)
                {
                }

                internal JsonCursor(string text, int offset, int maximumStringLength)
                {
                    _text = text;
                    _offset = offset;
                    _maximumStringLength = maximumStringLength;
                }

                internal void RequireLiteral(string literal)
                {
                    if (_offset + literal.Length > _text.Length ||
                        !string.Equals(_text.Substring(_offset, literal.Length), literal, StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Configuration.NoncanonicalJsonToken");
                    }
                    _offset += literal.Length;
                }

                internal bool IsNextLiteral(string literal)
                {
                    return _offset + literal.Length <= _text.Length &&
                        string.Equals(_text.Substring(_offset, literal.Length), literal, StringComparison.Ordinal);
                }

                internal void RequireEnd()
                {
                    if (_offset != _text.Length)
                    {
                        throw new InvalidDataException("Configuration.TrailingJson");
                    }
                }

                internal string[] ReadStringArray(int maximum)
                {
                    List<string> values = new List<string>();
                    while (_offset < _text.Length && _text[_offset] != ']')
                    {
                        if (values.Count != 0) { RequireLiteral(","); }
                        if (values.Count >= maximum)
                        {
                            throw new InvalidDataException("Configuration.ArgvBoundExceeded");
                        }
                        values.Add(ReadString());
                    }
                    RequireLiteral("]");
                    return values.ToArray();
                }

                internal string ReadString()
                {
                    RequireLiteral("\"");
                    StringBuilder value = new StringBuilder();
                    while (_offset < _text.Length)
                    {
                        char character = _text[_offset++];
                        if (character == '"') { return value.ToString(); }
                        if (character == '\\')
                        {
                            if (_offset == _text.Length)
                            {
                                throw new InvalidDataException("Configuration.TruncatedEscape");
                            }
                            char escape = _text[_offset++];
                            if (escape == 'u')
                            {
                                if (_offset + 4 > _text.Length)
                                {
                                    throw new InvalidDataException("Configuration.TruncatedUnicodeEscape");
                                }
                                ushort code;
                                if (!ushort.TryParse(_text.Substring(_offset, 4), NumberStyles.HexNumber,
                                    CultureInfo.InvariantCulture, out code))
                                {
                                    throw new InvalidDataException("Configuration.InvalidUnicodeEscape");
                                }
                                value.Append((char)code);
                                _offset += 4;
                            }
                            else if (escape == '"' || escape == '\\' || escape == '/')
                            {
                                value.Append(escape);
                            }
                            else if (escape == 'n') { value.Append('\n'); }
                            else if (escape == 'r') { value.Append('\r'); }
                            else if (escape == 't') { value.Append('\t'); }
                            else if (escape == 'b') { value.Append('\b'); }
                            else if (escape == 'f') { value.Append('\f'); }
                            else { throw new InvalidDataException("Configuration.UnknownJsonEscape"); }
                        }
                        else
                        {
                            if (character < 0x20)
                            {
                                throw new InvalidDataException("Configuration.UnescapedControl");
                            }
                            value.Append(character);
                        }
                        if (value.Length > _maximumStringLength)
                        {
                            throw new InvalidDataException("Configuration.JsonValueTooLong");
                        }
                    }
                    throw new InvalidDataException("Configuration.UnterminatedJsonString");
                }

                internal object ReadValue(int depth)
                {
                    if (depth > 12 || _offset >= _text.Length)
                    {
                        throw new InvalidDataException("Result.JsonDepthOrTruncation");
                    }
                    char next = _text[_offset];
                    if (next == '"') { return ReadString(); }
                    if (next == '{')
                    {
                        RequireLiteral("{");
                        Dictionary<string, object> properties = new Dictionary<string, object>(StringComparer.Ordinal);
                        if (_offset < _text.Length && _text[_offset] == '}')
                        {
                            RequireLiteral("}");
                            return properties;
                        }
                        while (true)
                        {
                            string key = ReadString();
                            RequireLiteral(":");
                            if (properties.ContainsKey(key))
                            {
                                throw new InvalidDataException("Result.DuplicateJsonProperty");
                            }
                            properties.Add(key, ReadValue(depth + 1));
                            if (_offset < _text.Length && _text[_offset] == '}')
                            {
                                RequireLiteral("}");
                                return properties;
                            }
                            RequireLiteral(",");
                        }
                    }
                    if (next == '[')
                    {
                        RequireLiteral("[");
                        List<object> values = new List<object>();
                        if (_offset < _text.Length && _text[_offset] == ']')
                        {
                            RequireLiteral("]");
                            return values;
                        }
                        while (true)
                        {
                            if (values.Count >= 65536)
                            {
                                throw new InvalidDataException("Result.JsonArrayBoundExceeded");
                            }
                            values.Add(ReadValue(depth + 1));
                            if (_offset < _text.Length && _text[_offset] == ']')
                            {
                                RequireLiteral("]");
                                return values;
                            }
                            RequireLiteral(",");
                        }
                    }
                    if (next == 't') { RequireLiteral("true"); return true; }
                    if (next == 'f') { RequireLiteral("false"); return false; }
                    if (next == 'n') { RequireLiteral("null"); return null; }
                    int start = _offset;
                    if (next == '-') { _offset++; }
                    if (_offset >= _text.Length || _text[_offset] < '0' || _text[_offset] > '9')
                    {
                        throw new InvalidDataException("Result.InvalidJsonNumber");
                    }
                    if (_text[_offset] == '0')
                    {
                        _offset++;
                    }
                    else
                    {
                        while (_offset < _text.Length && _text[_offset] >= '0' && _text[_offset] <= '9')
                        {
                            _offset++;
                        }
                    }
                    long number;
                    if (!long.TryParse(_text.Substring(start, _offset - start),
                        NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out number))
                    {
                        throw new InvalidDataException("Result.InvalidJsonInteger");
                    }
                    return number;
                }
            }

            public static FileStream PublishAcknowledgment(string directory, string kind,
                string caseId, string role, string nonce, uint processId, long creation)
            {
                if ((kind != "watchdog-root-accepted" && kind != "watchdog-descendant-accepted" &&
                    kind != "orchestration-root-accepted" && kind != "orchestration-descendant-accepted" &&
                    kind != "preflight-observe-request" && kind != "preflight-observe-accepted" &&
                    kind != "fixture-release" && kind != "desc-after-root-request" &&
                    kind != "orchestration-close-calibration-release") ||
                    !Regex.IsMatch(nonce ?? "", "^[0-9a-f]{32}$") ||
                    !Regex.IsMatch(caseId ?? "", "^[A-Za-z0-9._-]+$") ||
                    (role != "Root" && role != "Descendant" && role != "Preflight") ||
                    processId == 0 || creation <= 0)
                {
                    throw new InvalidDataException("Receipt.UnsupportedAcknowledgment");
                }
                string json = "{\"version\":1,\"caseId\":\"" + caseId + "\",\"role\":\"" +
                    role + "\",\"nonce\":\"" + nonce + "\",\"pid\":" +
                    processId.ToString(CultureInfo.InvariantCulture) + ",\"creation\":" +
                    creation.ToString(CultureInfo.InvariantCulture) +
                    ",\"stdoutSlot\":0,\"stderrSlot\":0,\"parentPid\":0,\"detail\":\"" +
                    (kind == "orchestration-close-calibration-release" ? "custody-release" : kind) + "\"}";
                return PublishImmutableReceipt(Path.Combine(directory, kind + "." + role + "." + nonce + ".json"),
                    new UTF8Encoding(false, true).GetBytes(json));
            }

            public static void RequirePackageIdentityRejectedReturn(int outcome, string primaryReason)
            {
                if (outcome != PackageIdentityRejectedOutcome ||
                    !string.Equals(primaryReason, "PackageIdentityMismatch", StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Case.WrongActualProductionOutcome");
                }
            }

            public static void RequirePermitImageBinding(int kind, string role, string caseId,
                string[] imageNames)
            {
                string[] roles = { "", "ProductionHost", "ControlHost", "ShippingRunComponent",
                    "PureComponent", "LabComponent", "BootstrapScriptComponent" };
                string[][] allowedImages = {
                    new string[0],
                    new string[] { "fixture-support.dll", "production.dll" },
                    new string[] { "control-fixture.dll", "fixture-support.dll" },
                    new string[] { "fixture-support.dll", "production.dll", "shipping-run-driver.dll" },
                    new string[] { "component.dll" },
                    new string[] { "lab.dll" },
                    new string[] { "component.dll", "fixture-support.dll" }
                };
                if (kind < 1 || kind > 6 || !string.Equals(role, roles[kind], StringComparison.Ordinal) ||
                    !IsAdmittedCaseForKind(caseId, kind) ||
                    imageNames == null || imageNames.Length != allowedImages[kind].Length)
                {
                    throw new InvalidDataException("Permit.NoncanonicalOrWrongKind");
                }
                for (int index = 0; index < imageNames.Length; index++)
                {
                    if (!string.Equals(imageNames[index], allowedImages[kind][index], StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Permit.InvalidImageBinding");
                    }
                }
            }

            public static void RequirePureComponentEvidence(string caseId, string[] componentRecords)
            {
                if (!IsAdmittedCaseForKind(caseId, 4) || componentRecords == null ||
                    componentRecords.Length != 1 || string.IsNullOrEmpty(componentRecords[0]))
                {
                    throw new InvalidDataException("Case.PureComponentEvidenceMissing");
                }
                string[] parts = componentRecords[0].Split('|');
                if (parts.Length >= 2 &&
                    string.Equals(parts[0], caseId, StringComparison.Ordinal) &&
                    !string.IsNullOrEmpty(parts[1]))
                {
                    return;
                }
                if (parts.Length >= 3 &&
                    string.Equals(parts[0], "CapturedDecision", StringComparison.Ordinal) &&
                    string.Equals(parts[1], caseId, StringComparison.Ordinal) &&
                    !string.IsNullOrEmpty(parts[2]) &&
                    (!string.Equals(parts[2], "Serialized", StringComparison.Ordinal) ||
                     parts.Length == 4 && !string.IsNullOrEmpty(parts[3])))
                {
                    return;
                }
                throw new InvalidDataException("Case.PureComponentEvidenceWrongIdOrPayload");
            }

            public static string FormatPrerequisiteRecord(string caseId, string classification,
                string hostExecutableSha256, bool basicReadinessQualified, uint? learnedKocStatus)
            {
                if (!Regex.IsMatch(hostExecutableSha256 ?? "", "^[0-9a-f]{64}$") ||
                    !(caseId == "PowerShell.Basic" && classification == "ProductionRun" &&
                      basicReadinessQualified && !learnedKocStatus.HasValue ||
                      caseId == "Control.CloseCalibration" &&
                      classification == "ControlSourceOnly" &&
                      !basicReadinessQualified && learnedKocStatus.HasValue) ||
                    learnedKocStatus.HasValue &&
                    learnedKocStatus.Value >= 0xE0530001u &&
                    learnedKocStatus.Value <= 0xE0530005u)
                {
                    throw new InvalidDataException("Case.PrerequisiteRecordFactsUnsupported");
                }
                string value = "pspkt.prerequisite.v1|caseId=" + caseId +
                    "|classification=" + classification + "|host=" + hostExecutableSha256 +
                    "|basic=" + (basicReadinessQualified ? "1" : "0") + "|koc=" +
                    (learnedKocStatus.HasValue ?
                        learnedKocStatus.Value.ToString(CultureInfo.InvariantCulture) : "null");
                if (value.Length > 512)
                {
                    throw new InvalidDataException("Case.PrerequisiteRecordTooLong");
                }
                return value;
            }

            public static uint? ReadPriorLiveEvidence(
                string caseId, string edition, string sourceManifestSha256,
                string sourceReviewApprovalSha256, string hostExecutableSha256,
                string basicOutcomePath, string basicOutcomeSha256,
                string calibrationOutcomePath, string calibrationOutcomeSha256)
            {
                if (!IsAdmittedCaseForKind(caseId, 1) &&
                    !IsAdmittedCaseForKind(caseId, 2) &&
                    !IsAdmittedCaseForKind(caseId, 3) &&
                    !IsAdmittedCaseForKind(caseId, 4) &&
                    !IsAdmittedCaseForKind(caseId, 5) &&
                    !IsAdmittedCaseForKind(caseId, 6) ||
                    edition != "Desktop" && edition != "Core" ||
                    !Regex.IsMatch(sourceManifestSha256 ?? "", "^[0-9a-f]{64}$") ||
                    !Regex.IsMatch(sourceReviewApprovalSha256 ?? "", "^[0-9a-f]{64}$") ||
                    !Regex.IsMatch(hostExecutableSha256 ?? "", "^[0-9a-f]{64}$"))
                {
                    throw new InvalidDataException("Case.PrerequisiteCurrentIdentityUnsupported");
                }
                bool basicPresent = basicOutcomePath != null || basicOutcomeSha256 != null;
                bool calibrationPresent = calibrationOutcomePath != null ||
                    calibrationOutcomeSha256 != null;
                if (basicPresent &&
                    (string.IsNullOrEmpty(basicOutcomePath) ||
                     !Regex.IsMatch(basicOutcomeSha256 ?? "", "^[0-9a-f]{64}$")) ||
                    calibrationPresent &&
                    (string.IsNullOrEmpty(calibrationOutcomePath) ||
                     !Regex.IsMatch(calibrationOutcomeSha256 ?? "", "^[0-9a-f]{64}$")) ||
                    caseId == "PowerShell.Timeout" && !basicPresent ||
                    IsParentLossCase(caseId) && !calibrationPresent)
                {
                    throw new InvalidDataException("Case.PrerequisitePairMissingOrMalformed");
                }
                if (basicPresent)
                {
                    ReadPriorPrerequisite(basicOutcomePath, basicOutcomeSha256,
                        "PowerShell.Basic", "ProductionRun", edition,
                        sourceManifestSha256, sourceReviewApprovalSha256,
                        hostExecutableSha256);
                }
                return calibrationPresent ?
                    ReadPriorPrerequisite(calibrationOutcomePath, calibrationOutcomeSha256,
                        "Control.CloseCalibration", "ControlSourceOnly", edition,
                        sourceManifestSha256, sourceReviewApprovalSha256,
                        hostExecutableSha256) : null;
            }

            private static uint? ReadPriorPrerequisite(
                string outcomePath, string outcomeSha256, string expectedCaseId,
                string expectedClassification, string edition,
                string sourceManifestSha256, string sourceReviewApprovalSha256,
                string hostExecutableSha256)
            {
                Dictionary<string, object> outcome;
                using (FileStream pin = OpenPinnedCaseFile(outcomePath, outcomeSha256, 1048576))
                {
                    byte[] bytes = ReadHeldBytes(pin, 1048576);
                    string text = new UTF8Encoding(false, true).GetString(bytes);
                    JsonCursor reader = new JsonCursor(text, 0, 1048576);
                    outcome = reader.ReadValue(0) as Dictionary<string, object>;
                    reader.RequireEnd();
                }
                if (outcome == null || RequiredNumber(outcome, "Version", 1, 1) != 1 ||
                    RequiredString(outcome, "Mode") != "Live" ||
                    RequiredString(outcome, "Edition") != edition ||
                    RequiredString(outcome, "CaseId") != expectedCaseId ||
                    RequiredString(outcome, "SourceManifestSha256") != sourceManifestSha256 ||
                    RequiredString(outcome, "SourceReviewApprovalSha256") !=
                        sourceReviewApprovalSha256 ||
                    RequiredString(outcome, "HostExecutableSha256") != hostExecutableSha256 ||
                    RequiredString(outcome, "Status") != "Passed" ||
                    !RequiredBoolean(outcome, "CleanupComplete") ||
                    RequiredString(outcome, "Classification") != expectedClassification)
                {
                    throw new InvalidDataException("Case.PrerequisiteTerminalOutcomeMismatch");
                }
                string canonical = RequiredString(outcome, "PrerequisiteRecord");
                if (canonical.Length > 512)
                {
                    throw new InvalidDataException("Case.PrerequisiteRecordTooLong");
                }
                Match match = Regex.Match(canonical,
                    "^pspkt\\.prerequisite\\.v1\\|caseId=(PowerShell\\.Basic|Control\\.CloseCalibration)" +
                    "\\|classification=(ProductionRun|ControlSourceOnly)\\|host=([0-9a-f]{64})" +
                    "\\|basic=(0|1)\\|koc=(null|0|[1-9][0-9]*)$",
                    RegexOptions.CultureInvariant);
                if (!match.Success || match.Groups[1].Value != expectedCaseId ||
                    match.Groups[2].Value != expectedClassification ||
                    match.Groups[3].Value != hostExecutableSha256)
                {
                    throw new InvalidDataException("Case.PrerequisiteRecordIdentityMismatch");
                }
                bool ready = match.Groups[4].Value == "1";
                uint? status = null;
                if (match.Groups[5].Value != "null")
                {
                    uint parsed;
                    if (!uint.TryParse(match.Groups[5].Value, NumberStyles.None,
                        CultureInfo.InvariantCulture, out parsed))
                    {
                        throw new InvalidDataException("Case.PrerequisiteKocOutOfRange");
                    }
                    status = parsed;
                }
                if (!string.Equals(canonical, FormatPrerequisiteRecord(expectedCaseId,
                    expectedClassification, hostExecutableSha256, ready, status),
                    StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Case.PrerequisiteRecordNotCanonical");
                }
                return status;
            }

            public static LabPermit PreparePermit(int kind, string caseId, string role, string runDirectory,
                string nonce, uint hostPid, long hostCreation, uint helperPid, long helperCreation,
                uint outerTotal, uint outerActive, uint[] outerPids, uint[] blockerPids,
                string sourceManifestSha256, long componentDeadlineQpc,
                string[] imageNames, string[] imageSha256)
            {
                RequirePermitImageBinding(kind, role, caseId, imageNames);
                if (!Regex.IsMatch(nonce ?? "", "^[0-9a-f]{32}$") ||
                    !Regex.IsMatch(sourceManifestSha256 ?? "", "^[0-9a-f]{64}$") ||
                    hostPid == 0 || hostCreation <= 0 ||
                    ((helperPid == 0) != (helperCreation == 0)) ||
                    (helperPid != 0 && helperCreation <= 0) ||
                    outerPids == null || outerPids.Length < 1 || outerPids.Length > 6 ||
                    outerActive != outerPids.Length || outerTotal < outerActive || outerTotal > 6 ||
                    blockerPids == null || imageSha256 == null ||
                    imageSha256.Length != imageNames.Length)
                {
                    throw new InvalidDataException("Permit.NoncanonicalOrWrongKind");
                }
                if ((kind <= 2 && (blockerPids.Length != 0 || componentDeadlineQpc != 0)) ||
                    (kind >= 3 && (blockerPids.Length != 1 || blockerPids[0] != hostPid ||
                        componentDeadlineQpc <= Stopwatch.GetTimestamp() ||
                        componentDeadlineQpc - Stopwatch.GetTimestamp() > Stopwatch.Frequency * 20)))
                {
                    throw new InvalidDataException("Permit.BlockerOrDeadlineMismatch");
                }
                bool hostPresent = false;
                bool helperPresent = helperPid == 0;
                StringBuilder outer = new StringBuilder("[");
                for (int index = 0; index < outerPids.Length; index++)
                {
                    if (outerPids[index] == 0 || (index != 0 && outerPids[index - 1] >= outerPids[index]))
                    {
                        throw new InvalidDataException("Permit.NoncanonicalOuterCensus");
                    }
                    if (index != 0) { outer.Append(','); }
                    outer.Append(outerPids[index].ToString(CultureInfo.InvariantCulture));
                    if (outerPids[index] == hostPid) { hostPresent = true; }
                    if (outerPids[index] == helperPid) { helperPresent = true; }
                }
                outer.Append(']');
                if (!hostPresent || !helperPresent || (helperPid != 0 && helperPid == hostPid))
                {
                    throw new InvalidDataException("Permit.MissingHeldGenerations");
                }
                StringBuilder bindings = new StringBuilder("[");
                for (int index = 0; index < imageNames.Length; index++)
                {
                    if (!Regex.IsMatch(imageSha256[index] ?? "", "^[0-9a-f]{64}$"))
                    {
                        throw new InvalidDataException("Permit.InvalidImageBinding");
                    }
                    if (index != 0) { bindings.Append(','); }
                    bindings.Append("{\"name\":\"").Append(imageNames[index]).Append("\",\"sha256\":\"")
                        .Append(imageSha256[index]).Append("\"}");
                }
                bindings.Append(']');
                string json = "{\"version\":1,\"caseId\":\"" + caseId + "\",\"role\":\"" +
                    role + "\",\"nonce\":\"" + nonce + "\",\"hostPid\":" +
                    hostPid.ToString(CultureInfo.InvariantCulture) + ",\"hostCreation\":" +
                    hostCreation.ToString(CultureInfo.InvariantCulture) + ",\"helperPid\":" +
                    helperPid.ToString(CultureInfo.InvariantCulture) + ",\"helperCreation\":" +
                    helperCreation.ToString(CultureInfo.InvariantCulture) + ",\"outerTotal\":" +
                    outerTotal.ToString(CultureInfo.InvariantCulture) + ",\"outerActive\":" +
                    outerActive.ToString(CultureInfo.InvariantCulture) + ",\"outerPids\":" + outer +
                    ",\"blockerPids\":" + (blockerPids.Length == 0 ? "[]" :
                        "[" + hostPid.ToString(CultureInfo.InvariantCulture) + "]") +
                    ",\"sourceManifestSha256\":\"" + sourceManifestSha256 +
                    "\",\"componentDeadlineQpc\":" + componentDeadlineQpc.ToString(CultureInfo.InvariantCulture) +
                    ",\"imageBindings\":" + bindings + "}";
                byte[] observation = new UTF8Encoding(false, true).GetBytes(json);
                if (observation.Length > MaximumReceiptBytes)
                {
                    throw new InvalidDataException("Permit.ObservationTooLong");
                }
                FileStream pin = PublishImmutableReceipt(Path.Combine(runDirectory, "permit-observation.v1.json"),
                    observation);
                byte[] frame = new byte[49];
                frame[0] = (byte)kind;
                for (int index = 0; index < 16; index++)
                {
                    frame[index + 1] = byte.Parse(nonce.Substring(index * 2, 2),
                        NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                }
                using (SHA256 algorithm = SHA256.Create())
                {
                    byte[] digest = algorithm.ComputeHash(observation);
                    Buffer.BlockCopy(digest, 0, frame, 17, digest.Length);
                }
                return new LabPermit(frame, pin, observation);
            }

            private static bool IsAdmittedCaseForKind(string caseId, int kind)
            {
                if (kind == 1)
                {
                    return Array.IndexOf(new string[] { "PowerShell.Basic", "PowerShell.DescendantCapacity",
                        "PowerShell.RetainedWriter", "PowerShell.StdoutOverflow", "PowerShell.StderrOverflow",
                        "PowerShell.Cancellation", "PowerShell.Timeout", "PowerShell.NonzeroExit",
                        "PowerShell.PackageRejected", "PowerShell.ParentLossEnabled" }, caseId) >= 0;
                }
                if (kind == 2)
                {
                    return Array.IndexOf(new string[] { "Control.SetupFailure", "Control.CloseCalibration",
                        "Control.ParentLossEnabled", "Control.ParentLossDisabled" }, caseId) >= 0;
                }
                if (kind == 3)
                {
                    return Array.IndexOf(new string[] { "Admission.ScriptPinMismatchReject",
                        "Admission.ExecutableFileIdMismatchReject", "Admission.ReparseReject",
                        "Admission.SingleOwnerGuard" }, caseId) >= 0;
                }
                if (kind == 5)
                {
                    return Array.IndexOf(new string[] { "Receipt.SharingOnlyPending",
                        "Snapshot.DocumentedAbiAndKnownPipeCompare", "Ledger.SkipDuplicateMissingReject",
                        "Environment.UnsupportedModuleInputsReject", "Policy.GroupPrecedenceReject" }, caseId) >= 0;
                }
                if (kind == 6)
                {
                    return Array.IndexOf(new string[] { "Bootstrap.AmbientTypeCollisionReject",
                        "Bootstrap.ExtraPublicExportReject", "Bootstrap.RetainedImageDigestBinding" }, caseId) >= 0;
                }
                if (kind == 4)
                {
                    return Array.IndexOf(new string[] { "Request.RequiredFieldsReject", "Request.HashCanonicalityReject",
                        "Request.ExecutableLeafReject", "Request.ArgumentBoundsReject", "Request.TimeoutBoundsReject",
                        "Command.MissingExecutableTokenReject", "Command.MissingNoProfileReject",
                        "Command.LiteralQuoteBackslashCorpus", "Environment.ExactKeysAndRunPaths",
                        "Mapping.ZeroMatchesReject", "Mapping.MultipleMatchesReject", "Mapping.TruncatedNameReject",
                        "Mapping.QueryExhaustionReject", "Mapping.DeviceOpenErrorReject",
                        "Package.CapturedMismatchReject", "Stream.RetentionOverflowBound",
                        "Stream.BrokenPipeVsIoFailure", "Outcome.PrimaryAndCleanupIncomplete",
                        "Job.CumulativeGenerationCeiling", "Scratch.OwnedPathAndSharingRefusal" }, caseId) >= 0;
                }
                return false;
            }

            public sealed class LabPermit
            {
                private readonly byte[] _frame;
                private readonly byte[] _observation;
                private FileStream _pin;

                internal LabPermit(byte[] frame, FileStream pin, byte[] observation)
                {
                    _frame = (byte[])frame.Clone();
                    _observation = (byte[])observation.Clone();
                    _pin = pin;
                }
                public byte[] Frame { get { return (byte[])_frame.Clone(); } }
                public byte[] Observation { get { return (byte[])_observation.Clone(); } }
                public bool IsPinned { get { return _pin != null; } }

                public void ReleaseAfterHostRetirement(ContainmentQualificationLabNative.LabHost host)
                {
                    if (host == null || !host.ResourcesRetired || _pin == null)
                    {
                        throw new InvalidDataException("Permit.HostCustodyStillLive");
                    }
                    _pin.Dispose();
                    _pin = null;
                }
            }

                private static readonly string[] s_closedLiveCaseOrder =
                {
                    "PowerShell.Basic", "PowerShell.DescendantCapacity", "PowerShell.RetainedWriter",
                    "PowerShell.StdoutOverflow", "PowerShell.StderrOverflow", "PowerShell.Cancellation",
                    "PowerShell.Timeout", "PowerShell.NonzeroExit", "PowerShell.PackageRejected",
                    "Control.SetupFailure", "Control.CloseCalibration", "PowerShell.ParentLossEnabled",
                    "Control.ParentLossEnabled", "Control.ParentLossDisabled"
                };
                private static readonly string[] s_closedComponentCaseOrder =
                {
                    "Request.RequiredFieldsReject", "Request.HashCanonicalityReject",
                    "Request.ExecutableLeafReject", "Request.ArgumentBoundsReject",
                    "Request.TimeoutBoundsReject", "Admission.ReparseReject",
                    "Admission.ScriptPinMismatchReject", "Admission.ExecutableFileIdMismatchReject",
                    "Bootstrap.AmbientTypeCollisionReject", "Bootstrap.ExtraPublicExportReject",
                    "Command.MissingExecutableTokenReject", "Command.MissingNoProfileReject",
                    "Command.LiteralQuoteBackslashCorpus", "Environment.ExactKeysAndRunPaths",
                    "Environment.UnsupportedModuleInputsReject", "Policy.GroupPrecedenceReject",
                    "Mapping.ZeroMatchesReject", "Mapping.MultipleMatchesReject",
                    "Mapping.TruncatedNameReject", "Mapping.QueryExhaustionReject",
                    "Mapping.DeviceOpenErrorReject", "Package.CapturedMismatchReject",
                    "Stream.RetentionOverflowBound", "Stream.BrokenPipeVsIoFailure",
                    "Outcome.PrimaryAndCleanupIncomplete", "Admission.SingleOwnerGuard",
                    "Job.CumulativeGenerationCeiling", "Receipt.SharingOnlyPending",
                    "Snapshot.DocumentedAbiAndKnownPipeCompare", "Ledger.SkipDuplicateMissingReject",
                    "Bootstrap.RetainedImageDigestBinding", "Scratch.OwnedPathAndSharingRefusal"
                };
                private static readonly HashSet<string> s_startedCaseGenerations =
                    new HashSet<string>(StringComparer.Ordinal);
                private static readonly HashSet<string> s_startedPreflightHosts =
                    new HashSet<string>(StringComparer.Ordinal);

                public sealed class LabCaseInputs
                {
                    private readonly string[] _expectedEnvironmentNames;
                    private readonly string[] _expectedEnvironmentValues;
                    private readonly string[] _imageNames;
                    private readonly string[] _imageSha256;
                    private readonly string[] _priorCharges;

                    public LabCaseInputs(string caseId, string runDirectory, string nonce,
                        string hostExecutablePath, string hostExecutableIdentity, string hostExecutableSha256,
                        string hostScriptPath, string hostScriptSha256, string instructionPath,
                        string instructionSha256, string sourceReviewApprovalSha256,
                        string sourceManifestSha256, string helperIdentity, string helperSha256,
                        string environmentBlock, string expectedHostPackage, string expectedFixturePackage,
                        string[] expectedEnvironmentNames, string[] expectedEnvironmentValues,
                        string expectedPolicy, string[] imageNames, string[] imageSha256,
                        string[] priorCharges, long componentDeadlineQpc,
                        string basicOutcomePath, string basicOutcomeSha256,
                        string calibrationOutcomePath, string calibrationOutcomeSha256)
                    {
                        CaseId = caseId; RunDirectory = runDirectory; Nonce = nonce;
                        HostExecutablePath = hostExecutablePath;
                        HostExecutableIdentity = hostExecutableIdentity;
                        HostExecutableSha256 = hostExecutableSha256;
                        HostScriptPath = hostScriptPath; HostScriptSha256 = hostScriptSha256;
                        InstructionPath = instructionPath; InstructionSha256 = instructionSha256;
                        SourceReviewApprovalSha256 = sourceReviewApprovalSha256;
                        SourceManifestSha256 = sourceManifestSha256;
                        HelperIdentity = helperIdentity; HelperSha256 = helperSha256;
                        EnvironmentBlock = environmentBlock; ExpectedHostPackage = expectedHostPackage;
                        ExpectedFixturePackage = expectedFixturePackage;
                        _expectedEnvironmentNames = expectedEnvironmentNames == null ? null :
                            (string[])expectedEnvironmentNames.Clone();
                        _expectedEnvironmentValues = expectedEnvironmentValues == null ? null :
                            (string[])expectedEnvironmentValues.Clone();
                        ExpectedPolicy = expectedPolicy;
                        _imageNames = imageNames == null ? null : (string[])imageNames.Clone();
                        _imageSha256 = imageSha256 == null ? null : (string[])imageSha256.Clone();
                        _priorCharges = priorCharges == null ? null : (string[])priorCharges.Clone();
                        ComponentDeadlineQpc = componentDeadlineQpc;
                        BasicOutcomePath = basicOutcomePath;
                        BasicOutcomeSha256 = basicOutcomeSha256;
                        CalibrationOutcomePath = calibrationOutcomePath;
                        CalibrationOutcomeSha256 = calibrationOutcomeSha256;
                    }
                    public string CaseId { get; private set; }
                    public string RunDirectory { get; private set; }
                    public string Nonce { get; private set; }
                    public string HostExecutablePath { get; private set; }
                    public string HostExecutableIdentity { get; private set; }
                    public string HostExecutableSha256 { get; private set; }
                    public string HostScriptPath { get; private set; }
                    public string HostScriptSha256 { get; private set; }
                    public string InstructionPath { get; private set; }
                    public string InstructionSha256 { get; private set; }
                    public string SourceReviewApprovalSha256 { get; private set; }
                    public string SourceManifestSha256 { get; private set; }
                    public string HelperIdentity { get; private set; }
                    public string HelperSha256 { get; private set; }
                    public string EnvironmentBlock { get; private set; }
                    public string ExpectedHostPackage { get; private set; }
                    public string ExpectedFixturePackage { get; private set; }
                    public string[] ExpectedEnvironmentNames
                    { get { return _expectedEnvironmentNames == null ? null :
                        (string[])_expectedEnvironmentNames.Clone(); } }
                    public string[] ExpectedEnvironmentValues
                    { get { return _expectedEnvironmentValues == null ? null :
                        (string[])_expectedEnvironmentValues.Clone(); } }
                    public string ExpectedPolicy { get; private set; }
                    public string[] ImageNames { get { return _imageNames == null ? null :
                        (string[])_imageNames.Clone(); } }
                    public string[] ImageSha256 { get { return _imageSha256 == null ? null :
                        (string[])_imageSha256.Clone(); } }
                    public string[] PriorCharges { get { return _priorCharges == null ? null :
                        (string[])_priorCharges.Clone(); } }
                    public long ComponentDeadlineQpc { get; private set; }
                    public string BasicOutcomePath { get; private set; }
                    public string BasicOutcomeSha256 { get; private set; }
                    public string CalibrationOutcomePath { get; private set; }
                    public string CalibrationOutcomeSha256 { get; private set; }
                }

                public sealed class LabQualificationFailureException : Exception
                {
                    internal LabQualificationFailureException(string phase, bool cleanupComplete,
                        string message, Exception inner)
                        : base(message, inner)
                    {
                        Phase = phase;
                        CleanupComplete = cleanupComplete;
                    }

                    public string Phase { get; private set; }
                    public bool CleanupComplete { get; private set; }
                }

                private static Exception ToVerifiedCleanupFailure(string phase, Exception failure)
                {
                    if (failure is LabQualificationFailureException) { return failure; }
                    Exception cause = failure.GetBaseException();
                    if (failure is OutOfMemoryException || failure is ThreadAbortException ||
                        failure is AccessViolationException || failure is InsufficientExecutionStackException ||
                        cause is OutOfMemoryException || cause is ThreadAbortException ||
                        cause is AccessViolationException || cause is InsufficientExecutionStackException)
                    {
                        return null;
                    }
                    return new LabQualificationFailureException(phase, true, failure.Message, failure);
                }

                public sealed class LabCaseResult
                {
                    private readonly string[] _records;
                    internal LabCaseResult(string caseId, string classification, uint? learnedKocStatus,
                        LabHostResultReceipt hostResult, string[] records,
                        string hostExecutableSha256, string prerequisiteRecord)
                    {
                        CaseId = caseId; Classification = classification;
                        LearnedKocStatus = learnedKocStatus; HostResult = hostResult;
                        HostExecutableSha256 = hostExecutableSha256;
                        PrerequisiteRecord = prerequisiteRecord;
                        _records = (string[])records.Clone();
                    }
                    public string CaseId { get; private set; }
                    public string Classification { get; private set; }
                    public uint? LearnedKocStatus { get; private set; }
                    public LabHostResultReceipt HostResult { get; private set; }
                    public string HostExecutableSha256 { get; private set; }
                    public string PrerequisiteRecord { get; private set; }
                    public string[] Records { get { return (string[])_records.Clone(); } }
                }

                private sealed class LabHelperSampler
                {
                    private readonly object _gate = new object();
                    private readonly List<ContainmentQualificationLabNative.LabActor> _helpers =
                        new List<ContainmentQualificationLabNative.LabActor>();
                    private readonly List<string> _samples = new List<string>();
                    private readonly Thread _thread;
                    private int _stopping;
                    private Exception _failure;

                    internal LabHelperSampler()
                    {
                        _thread = new Thread(SampleLoop);
                        _thread.IsBackground = true;
                        _thread.Start();
                    }

                    internal void Add(ContainmentQualificationLabNative.LabActor helper)
                    {
                        lock (_gate)
                        {
                            if (_stopping != 0 || _helpers.Contains(helper))
                            {
                                throw new InvalidDataException("HelperSampler.AlreadyStoppedOrDuplicated");
                            }
                            _helpers.Add(helper);
                        }
                    }

                    private void SampleLoop()
                    {
                        try
                        {
                            while (Interlocked.CompareExchange(ref _stopping, 0, 0) == 0)
                            {
                                ContainmentQualificationLabNative.LabActor[] observed;
                                lock (_gate) { observed = _helpers.ToArray(); }
                                foreach (ContainmentQualificationLabNative.LabActor actor in observed)
                                {
                                    bool exited = actor.HasExited();
                                    long tick = Stopwatch.GetTimestamp();
                                    lock (_gate)
                                    {
                                        if (_samples.Count >= 4096)
                                        {
                                            throw new InvalidDataException("HelperSampler.SampleBoundExceeded");
                                        }
                                        _samples.Add(actor.ProcessId.ToString(CultureInfo.InvariantCulture) + "|" +
                                            tick.ToString(CultureInfo.InvariantCulture) + "|" +
                                            (exited ? "Exited" : "Alive"));
                                    }
                                }
                                Thread.Sleep(25);
                            }
                        }
                        catch (Exception exception)
                        {
                            lock (_gate) { _failure = exception; }
                        }
                    }

                    internal string[] StopAndJoin(long deadlineQpc)
                    {
                        Interlocked.Exchange(ref _stopping, 1);
                        while (_thread.IsAlive && Stopwatch.GetTimestamp() < deadlineQpc)
                        {
                            _thread.Join((int)Math.Min(25, Math.Max(1,
                                (deadlineQpc - Stopwatch.GetTimestamp()) * 1000 / Stopwatch.Frequency)));
                        }
                        if (_thread.IsAlive)
                        {
                            throw new InvalidDataException("HelperSampler.ProbeThreadNotRetired");
                        }
                        lock (_gate)
                        {
                            if (_failure != null)
                            {
                                throw new InvalidDataException("HelperSampler.Failed", _failure);
                            }
                            return _samples.ToArray();
                        }
                    }

                    internal bool IsAlive { get { return _thread.IsAlive; } }
                }

                private static LabInstructionFacts ReadPinnedCaseInstruction(LabCaseInputs inputs,
                    int kind, string role, List<FileStream> retainedPins)
                {
                    FileStream instructionPin = OpenPinnedCaseFile(inputs.InstructionPath,
                        inputs.InstructionSha256, 262144);
                    retainedPins.Add(instructionPin);
                    Dictionary<string, object> instruction = ReadJsonObject(ReadHeldBytes(instructionPin, 262144));
                    string[] required = { "Version", "Kind", "CaseId", "Role", "RunDirectory", "Nonce",
                        "SourceReviewApprovalSha256", "SourceManifestSha256", "ValidatorPath",
                        "ValidatorSha256", "Images", "ComponentDeadlineQpc",
                        "CancellationAfterMilliseconds", "Request" };
                    if (kind == 6)
                    {
                        Array.Resize(ref required, 18);
                        required[14] = "ProductionTypeNames";
                        required[15] = "ProductionPublicSignatures";
                        required[16] = "HostSourcePath";
                        required[17] = "HostSourceSha256";
                    }
                    RequireExactKeys(instruction, required, "Instruction");
                    if (kind == 6 &&
                        (RequiredStringArray(instruction, "ProductionTypeNames", 256).Length == 0 ||
                        RequiredStringArray(instruction, "ProductionPublicSignatures", 256).Length == 0))
                    {
                        throw new InvalidDataException("Instruction.BootstrapExpectedMetadataMissing");
                    }
                    if (RequiredNumber(instruction, "Version", 1, 1) != 1 ||
                        RequiredNumber(instruction, "Kind", kind, kind) != kind ||
                        RequiredString(instruction, "CaseId") != inputs.CaseId ||
                        RequiredString(instruction, "Role") != role ||
                        RequiredString(instruction, "RunDirectory") != inputs.RunDirectory ||
                        RequiredString(instruction, "Nonce") != inputs.Nonce ||
                        RequiredString(instruction, "SourceReviewApprovalSha256") !=
                            inputs.SourceReviewApprovalSha256 ||
                        RequiredString(instruction, "SourceManifestSha256") != inputs.SourceManifestSha256 ||
                        RequiredNumber(instruction, "ComponentDeadlineQpc",
                            inputs.ComponentDeadlineQpc, inputs.ComponentDeadlineQpc) != inputs.ComponentDeadlineQpc)
                    {
                        throw new InvalidDataException("Instruction.CaseOrApprovalBindingMismatch");
                    }
                    string validatorPath = RequiredString(instruction, "ValidatorPath");
                    string validatorSha = RequiredString(instruction, "ValidatorSha256");
                    if (!Regex.IsMatch(validatorSha, "^[0-9a-f]{64}$"))
                    {
                        throw new InvalidDataException("Instruction.ValidatorPinMalformed");
                    }
                    retainedPins.Add(OpenPinnedCaseFile(validatorPath, validatorSha, 262144));
                    if (kind == 6)
                    {
                        string hostSourcePath = RequiredString(instruction, "HostSourcePath");
                        string hostSourceSha = RequiredString(instruction, "HostSourceSha256");
                        if (!string.Equals(Path.GetFileName(hostSourcePath),
                            "Invoke-PspktContainmentQualificationHost.ps1", StringComparison.Ordinal) ||
                            !Regex.IsMatch(hostSourceSha, "^[0-9a-f]{64}$"))
                        {
                            throw new InvalidDataException("Instruction.BootstrapHostSourceMalformed");
                        }
                        retainedPins.Add(OpenPinnedCaseFile(hostSourcePath, hostSourceSha, 262144));
                    }
                    object imageArray;
                    if (!instruction.TryGetValue("Images", out imageArray))
                    {
                        throw new InvalidDataException("Instruction.MissingImageInventory");
                    }
                    List<object> images = imageArray as List<object>;
                    if (images == null || images.Count != inputs.ImageNames.Length)
                    {
                        throw new InvalidDataException("Instruction.ImageInventoryMismatch");
                    }
                    string[] imageFields = { "Name", "Path", "Sha256", "Length", "FullName",
                        "Mvid", "References", "PublicSignatures", "Types" };
                    string supportImagePath = null;
                    string expectedRunnerSourceIdentity = null;
                    for (int index = 0; index < images.Count; index++)
                    {
                        Dictionary<string, object> image = images[index] as Dictionary<string, object>;
                        RequireExactKeys(image, imageFields, "Instruction.Image");
                        string name = RequiredString(image, "Name");
                        string imageSha = RequiredString(image, "Sha256");
                        if (!string.Equals(name, inputs.ImageNames[index], StringComparison.Ordinal) ||
                            !string.Equals(imageSha, inputs.ImageSha256[index], StringComparison.Ordinal) ||
                            !Regex.IsMatch(imageSha, "^[0-9a-f]{64}$") ||
                            string.IsNullOrEmpty(RequiredString(image, "FullName")) ||
                            string.IsNullOrEmpty(RequiredString(image, "Mvid")) ||
                            RequiredStringArray(image, "References", 64) == null ||
                            RequiredStringArray(image, "PublicSignatures", 512) == null ||
                            RequiredStringArray(image, "Types", 256) == null)
                        {
                            throw new InvalidDataException("Instruction.ImageMetadataMismatch");
                        }
                        FileStream pin = OpenPinnedCaseFile(RequiredString(image, "Path"), imageSha,
                            16777216);
                        retainedPins.Add(pin);
                        if (pin.Length != RequiredNumber(image, "Length", 1, 16777216))
                        {
                            throw new InvalidDataException("Instruction.ImageLengthMismatch");
                        }
                        if (name == "fixture-support.dll")
                        {
                            supportImagePath = RequiredString(image, "Path");
                        }
                        if (name == (kind == 2 ? "control-fixture.dll" : "production.dll"))
                        {
                            expectedRunnerSourceIdentity = RequiredString(image, "FullName") +
                                "|" + RequiredString(image, "Mvid");
                        }
                    }
                    long cancellation = RequiredNumber(instruction, "CancellationAfterMilliseconds", 0, 120000);
                    if (cancellation != 0)
                    {
                        throw new InvalidDataException("Instruction.TimerCancellationNotAdmitted");
                    }
                    object requestObject;
                    if (!instruction.TryGetValue("Request", out requestObject))
                    {
                        throw new InvalidDataException("Instruction.MissingRequestField");
                    }
                    Dictionary<string, object> request = requestObject as Dictionary<string, object>;
                    if (kind >= 4)
                    {
                        RequireRequestShape(request);
                        return new LabInstructionFacts(null, null, null, null,
                            new string[0], null, 0, null, null);
                    }
                    RequireRequestShape(request);
                    string executablePath = RequiredString(request, "ExecutablePath");
                    string executableSha = RequiredString(request, "ExpectedExecutableSha256");
                    string executableIdentity = RequiredString(request, "ExpectedExecutableIdentity");
                    string expectedPackage = RequiredString(request, "ExpectedPackageFullName");
                    string scriptPath = RequiredString(request, "ScriptPath");
                    string scriptSha = RequiredString(request, "ExpectedScriptSha256");
                    string[] tokens = RequiredStringArray(request, "ScriptArgumentTokens", 64);
                    string scratchParent = RequiredString(request, "ScratchParent");
                    RequirePlainOwnedPath(scratchParent, false);
                    if (kind == 3)
                    {
                        if (RequiredString(request, "WorkingDirectory") != inputs.RunDirectory)
                        {
                            throw new InvalidDataException("Instruction.ShippingOwnedDirectoryMismatch");
                        }
                        RequireShippingStimulus(inputs, request, retainedPins);
                        return new LabInstructionFacts(executablePath, executableIdentity,
                            executableSha, scriptPath, tokens, scriptSha,
                            (int)RequiredNumber(request, "ExecutionTimeoutMilliseconds", 1, 120000),
                            expectedRunnerSourceIdentity, scratchParent);
                    }
                    if (executablePath != inputs.HostExecutablePath ||
                        executableSha != inputs.HostExecutableSha256 ||
                        executableIdentity != inputs.HostExecutableIdentity ||
                        !Regex.IsMatch(scriptSha, "^[0-9a-f]{64}$"))
                    {
                        throw new InvalidDataException("Instruction.WorkerImagePinMismatch");
                    }
                    if (RequiredString(request, "WorkingDirectory") != inputs.RunDirectory ||
                        !string.Equals(Path.GetFileName(scriptPath),
                            "Invoke-PspktContainedPowerShellFixture.ps1", StringComparison.Ordinal) ||
                        RequiredNumber(request, "ExecutionTimeoutMilliseconds", 1, 120000) !=
                            (inputs.CaseId == "PowerShell.Timeout" ? 4000 : 10000) ||
                        (inputs.CaseId != "PowerShell.PackageRejected" &&
                            expectedPackage != inputs.ExpectedFixturePackage) ||
                        (inputs.CaseId == "PowerShell.PackageRejected" &&
                            expectedPackage == inputs.ExpectedFixturePackage))
                    {
                        throw new InvalidDataException("Instruction.RequestPolicyOrDirectoryMismatch");
                    }
                    if (tokens.Length == 0 &&
                        inputs.CaseId != "PowerShell.PackageRejected" &&
                        inputs.CaseId != "Control.SetupFailure")
                    {
                        throw new InvalidDataException("Instruction.ResumedFixtureBinderMissing");
                    }
                    if (tokens.Length != 0 &&
                        (inputs.CaseId == "PowerShell.PackageRejected" ||
                        inputs.CaseId == "Control.SetupFailure"))
                    {
                        throw new InvalidDataException("Instruction.ZeroResumeArgumentsPresent");
                    }
                    if (tokens.Length != 0)
                    {
                        RequireFixedRootTokens(inputs, tokens, supportImagePath);
                        string expiry = tokens[21];
                        string expectedExpiry = (inputs.CaseId == "PowerShell.Cancellation" ||
                            inputs.CaseId == "PowerShell.Timeout" ||
                            inputs.CaseId == "Control.CloseCalibration" ||
                            inputs.CaseId == "PowerShell.ParentLossEnabled" ||
                            inputs.CaseId == "Control.ParentLossEnabled" ||
                            inputs.CaseId == "Control.ParentLossDisabled")
                            ? @"Local\PspktContainedExpiry-" + inputs.Nonce + "-Root" : "None";
                        if (expiry != expectedExpiry)
                        {
                            throw new InvalidDataException("Instruction.FixtureExpiryEventMismatch");
                        }
                    }
                    retainedPins.Add(OpenPinnedCaseFile(scriptPath, scriptSha, 262144));
                    return new LabInstructionFacts(executablePath, executableIdentity,
                        executableSha, scriptPath, tokens, scriptSha,
                        (int)RequiredNumber(request, "ExecutionTimeoutMilliseconds", 1, 120000),
                        expectedRunnerSourceIdentity, scratchParent);
                }

                private static void RequireRequestShape(Dictionary<string, object> request)
                {
                    string[] fields = { "ExecutablePath", "ExpectedExecutableSha256",
                        "ExpectedExecutableIdentity", "ExpectedPackageFullName", "ScriptPath",
                        "ExpectedScriptSha256", "ScriptArgumentTokens", "WorkingDirectory",
                        "ScratchParent", "ExecutionTimeoutMilliseconds" };
                    RequireExactKeys(request, fields, "Instruction.Request");
                }

                private static void RequireShippingStimulus(LabCaseInputs inputs,
                    Dictionary<string, object> request, List<FileStream> retainedPins)
                {
                    string executable = RequiredString(request, "ExecutablePath");
                    string executableSha = RequiredString(request, "ExpectedExecutableSha256");
                    string executableIdentity = RequiredString(request, "ExpectedExecutableIdentity");
                    string script = RequiredString(request, "ScriptPath");
                    string scriptSha = RequiredString(request, "ExpectedScriptSha256");
                    string package = RequiredString(request, "ExpectedPackageFullName");
                    if (!Regex.IsMatch(scriptSha, "^[0-9a-f]{64}$") ||
                        !Regex.IsMatch(executableIdentity, "^[0-9]+:[0-9a-f]{32}$") ||
                        package != inputs.ExpectedFixturePackage ||
                        !string.Equals(Path.GetFileName(script),
                            "Invoke-PspktContainedPowerShellFixture.ps1", StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Shipping.RequestInputShapeAmbiguous");
                    }
                    string actualScriptSha = ReadHeldShippingDigest(script, retainedPins);
                    bool scriptMismatch = inputs.CaseId == "Admission.ScriptPinMismatchReject" ||
                        inputs.CaseId == "Admission.SingleOwnerGuard";
                    bool identityMismatch = inputs.CaseId == "Admission.ExecutableFileIdMismatchReject";
                    bool reparse = inputs.CaseId == "Admission.ReparseReject";
                    if ((scriptSha != actualScriptSha) != scriptMismatch ||
                        (executableIdentity != inputs.HostExecutableIdentity) != identityMismatch ||
                        executableSha != inputs.HostExecutableSha256 ||
                        (!reparse && executable != inputs.HostExecutablePath) ||
                        (reparse && !HasReparseSegment(executable)))
                    {
                        throw new InvalidDataException("Shipping.FixedRejectionStimulusMissing");
                    }
                }

                private static string ReadHeldShippingDigest(string path, List<FileStream> retainedPins)
                {
                    RequirePlainOwnedPath(path, true);
                    FileStream stream = new FileStream(path, FileMode.Open,
                        FileAccess.Read, FileShare.Read);
                    try
                    {
                        if (stream.Length < 1 || stream.Length > 262144)
                        {
                            throw new InvalidDataException("Shipping.ScriptLengthUnsupported");
                        }
                        string digest;
                        using (SHA256 algorithm = SHA256.Create())
                        {
                            digest = BitConverter.ToString(algorithm.ComputeHash(stream))
                                .Replace("-", "").ToLowerInvariant();
                        }
                        stream.Position = 0;
                        retainedPins.Add(stream);
                        return digest;
                    }
                    catch
                    {
                        stream.Dispose();
                        throw;
                    }
                }

                private static bool HasReparseSegment(string path)
                {
                    if (string.IsNullOrEmpty(path) || !Regex.IsMatch(path, "^[A-Za-z]:\\\\") ||
                        path.IndexOf('/') >= 0 || path.IndexOf(':', 2) >= 0)
                    {
                        throw new InvalidDataException("Shipping.ReparseInputNotAbsoluteDos");
                    }
                    string root = Path.GetPathRoot(path);
                    string current = root;
                    string[] segments = path.Substring(root.Length).Split('\\');
                    foreach (string segment in segments)
                    {
                        if (segment.Length == 0 || segment == "." || segment == "..")
                        {
                            throw new InvalidDataException("Shipping.ReparsePathMalformed");
                        }
                        current = Path.Combine(current, segment);
                        if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                        {
                            return true;
                        }
                    }
                    return false;
                }

                private static void RequireFixedRootTokens(LabCaseInputs inputs, string[] actual,
                    string supportImagePath)
                {
                    string supportSha = null;
                    for (int index = 0; index < inputs.ImageNames.Length; index++)
                    {
                        if (inputs.ImageNames[index] == "fixture-support.dll")
                        {
                            supportSha = inputs.ImageSha256[index];
                        }
                    }
                    if (supportSha == null || supportImagePath == null || actual.Length != 23 ||
                        actual[0] != "-CaseId" || actual[1] != inputs.CaseId ||
                        actual[2] != "-Role" || actual[3] != "Root" ||
                        actual[4] != "-RunDirectory" || actual[5] != inputs.RunDirectory ||
                        actual[6] != "-Nonce" || actual[7] != inputs.Nonce ||
                        actual[8] != "-SupportImagePath" || actual[9] != supportImagePath ||
                        actual[10] != "-SupportImageSha256" ||
                        actual[11] != supportSha ||
                        actual[12] != "-NamedValue" || actual[13] != "alpha" ||
                        actual[14] != "-QuotedValue" || actual[15] != "in \"quote\" with \u03b1" ||
                        actual[16] != "-EmptyValue" || actual[17] != "" ||
                        actual[18] != "-TrailingValue" || actual[19] != "value with trailing space-path\\" ||
                        actual[20] != "-ExpiryEventName" || actual[22] != "tail-\u03b1")
                    {
                        throw new InvalidDataException("Instruction.RootBinderCorpusMismatch");
                    }
                }

                private static void RequireExactKeys(Dictionary<string, object> record,
                    string[] expected, string context)
                {
                    if (record == null || record.Count != expected.Length)
                    {
                        throw new InvalidDataException(context + ".PropertyInventoryMismatch");
                    }
                    foreach (string key in expected)
                    {
                        if (!record.ContainsKey(key))
                        {
                            throw new InvalidDataException(context + ".PropertyMissing:" + key);
                        }
                    }
                }

                private static FileStream OpenPinnedCaseFile(string path, string digest, int maximum)
                {
                    if (!Regex.IsMatch(digest ?? "", "^[0-9a-f]{64}$"))
                    {
                        throw new InvalidDataException("Instruction.NoncanonicalDigest");
                    }
                    RequirePlainOwnedPath(path, true);
                    FileStream pin = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                    try
                    {
                        if (pin.Length <= 0 || pin.Length > maximum)
                        {
                            throw new InvalidDataException("Instruction.PinnedFileLengthUnsupported");
                        }
                        byte[] bytes = ReadHeldBytes(pin, maximum);
                        using (SHA256 algorithm = SHA256.Create())
                        {
                            string actual = BitConverter.ToString(algorithm.ComputeHash(bytes))
                                .Replace("-", "").ToLowerInvariant();
                            if (!string.Equals(actual, digest, StringComparison.Ordinal))
                            {
                                throw new InvalidDataException("Instruction.PinnedFileDigestMismatch");
                            }
                        }
                        pin.Position = 0;
                        return pin;
                    }
                    catch
                    {
                        pin.Dispose();
                        throw;
                    }
                }

                private static byte[] ReadHeldBytes(FileStream pin, int maximum)
                {
                    if (pin.Length <= 0 || pin.Length > maximum)
                    {
                        throw new InvalidDataException("Instruction.PinnedFileLengthUnsupported");
                    }
                    byte[] bytes = new byte[(int)pin.Length];
                    pin.Position = 0;
                    int offset = 0;
                    while (offset != bytes.Length)
                    {
                        int count = pin.Read(bytes, offset, bytes.Length - offset);
                        if (count < 1)
                        {
                            throw new InvalidDataException("Instruction.ShortHeldRead");
                        }
                        offset += count;
                    }
                    return bytes;
                }

                private static Dictionary<string, object> ReadJsonObject(byte[] bytes)
                {
                    string text = new UTF8Encoding(false, true).GetString(bytes);
                    JsonCursor reader = new JsonCursor(text, 0, 262144);
                    Dictionary<string, object> value = reader.ReadValue(0) as Dictionary<string, object>;
                    reader.RequireEnd();
                    if (value == null)
                    {
                        throw new InvalidDataException("Instruction.NotJsonObject");
                    }
                    return value;
                }

                private sealed class LabInstructionFacts
                {
                    internal readonly string ExecutablePath;
                    internal readonly string ExecutableIdentity;
                    internal readonly string ExecutableSha256;
                    internal readonly string ScriptPath;
                    internal readonly string[] RootTokens;
                    internal readonly string ScriptSha256;
                    internal readonly int ExecutionMilliseconds;
                    internal readonly string SourceIdentity;
                    internal readonly string ScratchParent;
                    internal LabInstructionFacts(string exe, string identity, string digest, string script,
                        string[] tokens, string scriptSha, int timeout, string sourceIdentity,
                        string scratchParent)
                    {
                        ExecutablePath = exe; ExecutableIdentity = identity;
                        ExecutableSha256 = digest; ScriptPath = script;
                        RootTokens = tokens; ScriptSha256 = scriptSha;
                        ExecutionMilliseconds = timeout;
                        SourceIdentity = sourceIdentity;
                        ScratchParent = scratchParent;
                    }
                }

                public static LabCaseResult RunLive(LabCaseInputs inputs)
                {
                    return RunClosedCase(inputs, false);
                }

                public static LabCaseResult RunComponent(LabCaseInputs inputs)
                {
                    return RunClosedCase(inputs, true);
                }

                private static LabCaseResult RunClosedCase(LabCaseInputs inputs, bool component)
                {
                    int kind = RequireCaseKind(inputs, component);
                    uint? expectedKocStatus = null;
                    if (!component || inputs.BasicOutcomePath != null ||
                        inputs.BasicOutcomeSha256 != null ||
                        inputs.CalibrationOutcomePath != null ||
                        inputs.CalibrationOutcomeSha256 != null)
                    {
                        string executableLeaf = Path.GetFileName(inputs.HostExecutablePath);
                        string edition = string.Equals(executableLeaf, "powershell.exe",
                            StringComparison.Ordinal) ? "Desktop" :
                            string.Equals(executableLeaf, "pwsh.exe",
                                StringComparison.Ordinal) ? "Core" : null;
                        if (edition == null)
                        {
                            throw new InvalidDataException("Case.UnsupportedPowerShellHostEdition");
                        }
                        expectedKocStatus = ReadPriorLiveEvidence(
                            inputs.CaseId, edition, inputs.SourceManifestSha256,
                            inputs.SourceReviewApprovalSha256, inputs.HostExecutableSha256,
                            inputs.BasicOutcomePath, inputs.BasicOutcomeSha256,
                            inputs.CalibrationOutcomePath, inputs.CalibrationOutcomeSha256);
                    }
                    string role = kind == 1 ? "ProductionHost" :
                        kind == 2 ? "ControlHost" : kind == 3 ? "ShippingRunComponent" :
                        kind == 4 ? "PureComponent" : kind == 5 ? "LabComponent" :
                        "BootstrapScriptComponent";
                    long caseDeadline = component ? inputs.ComponentDeadlineQpc :
                        Stopwatch.GetTimestamp() + Stopwatch.Frequency * 30;
                    int priorQuarantineCount = ContainmentQualificationLabNative.UnretiredCustodyCount;
                    int priorSnapshotQuarantineCount = ContainmentSnapshotNative.UnretiredSnapshotCount;
                    List<FileStream> pins = new List<FileStream>();
                    List<FileStream> acknowledgments = new List<FileStream>();
                    List<ContainmentQualificationLabNative.LabActor> heldActors =
                        new List<ContainmentQualificationLabNative.LabActor>();
                    ContainmentQualificationLabNative.LabJob outer = null;
                    ContainmentQualificationLabNative.LabJob blocker = null;
                    ContainmentQualificationLabNative.LabHost host = null;
                    ContainmentQualificationLabNative.LabActor hostHelper = null;
                    ContainmentQualificationLabNative.LabActor root = null;
                    ContainmentQualificationLabNative.LabActor descendant = null;
                    LabHelperSampler sampler = null;
                    LabPermit permit = null;
                    LabHostResultReceipt publishedResult = null;
                    LabInstructionFacts instruction = null;
                    uint? learnedKoc = null;
                    string classification = null;
                    string observedScratchRoot = null;
                    long readyObservedQpc = 0;
                    bool ownedPathsCreated = false;
                    bool intentionalOuterTermination = false;
                    List<string> evidence = new List<string>();
                    List<string> cleanupFailures = new List<string>();
                    Exception primary = null;
                    string tempDirectory = Path.Combine(inputs.RunDirectory, "temp");
                    string appdataDirectory = Path.Combine(inputs.RunDirectory, "appdata");
                    try
                    {
                        instruction = ReadPinnedCaseInstruction(inputs, kind, role, pins);
                        RequireRemainingDeadline(caseDeadline);
                        if (Directory.Exists(tempDirectory) || Directory.Exists(appdataDirectory))
                        {
                            throw new InvalidDataException("Case.OwnedPathsNotFresh");
                        }
                        Directory.CreateDirectory(tempDirectory);
                        ownedPathsCreated = true;
                        Directory.CreateDirectory(Path.Combine(appdataDirectory, "roaming"));
                        Directory.CreateDirectory(Path.Combine(appdataDirectory, "local"));
                        RequirePlainOwnedPath(tempDirectory, false);
                        RequirePlainOwnedPath(appdataDirectory, false);
                        RequireRemainingDeadline(caseDeadline);
                        string chargedGeneration = inputs.SourceManifestSha256 + "|" +
                            inputs.HostExecutableSha256 + "|" + inputs.CaseId;
                        lock (s_startedCaseGenerations)
                        {
                            if (!s_startedCaseGenerations.Add(chargedGeneration))
                            {
                                throw new InvalidDataException("Case.RepeatedSourceAndIdExecution");
                            }
                        }
                        outer = ContainmentQualificationLabNative.CreateJob(6);
                        string[] hostArguments =
                        {
                            "-CaseId", inputs.CaseId, "-Role", role,
                            "-RunDirectory", inputs.RunDirectory, "-Nonce", inputs.Nonce,
                            "-InstructionPath", inputs.InstructionPath,
                            "-InstructionSha256", inputs.InstructionSha256
                        };
                        RequireRemainingDeadline(caseDeadline);
                        host = ContainmentQualificationLabNative.StartHost(outer,
                            inputs.HostExecutablePath, inputs.HostScriptPath, hostArguments,
                            inputs.RunDirectory, inputs.EnvironmentBlock, false,
                            inputs.HostExecutableIdentity, inputs.HostExecutableSha256,
                            inputs.HostScriptSha256, caseDeadline);
                        RequireRemainingDeadline(caseDeadline);
                        host.RequirePackage(inputs.ExpectedHostPackage);
                        RequireRemainingDeadline(caseDeadline);
                        host.ResumeOnce(caseDeadline);
                        ContainmentQualificationLabNative.LabJobObservation stable =
                            ObserveStableHostPopulation(outer, host, caseDeadline);
                        uint[] stableIds = stable.ProcessIds;
                        if (stableIds.Length != 2)
                        {
                            throw new InvalidDataException("Case.UnsupportedHostHelperPopulation");
                        }
                        uint helperId = stableIds[0] == host.ProcessId ? stableIds[1] : stableIds[0];
                        hostHelper = ContainmentQualificationLabNative.OpenCensusActor(outer, helperId,
                            inputs.HelperIdentity, inputs.HelperSha256, false, caseDeadline);
                        AdmitHeldCensusHelper(heldActors, hostHelper);
                        sampler = new LabHelperSampler();
                        sampler.Add(hostHelper);
                        if (component)
                        {
                            RequireRemainingDeadline(caseDeadline);
                            if (!SameJobObservations(stable, outer.CaptureJobObservation(caseDeadline)))
                            {
                                throw new InvalidDataException("Case.OuterPopulationChangedBeforePermit");
                            }
                            blocker = ContainmentQualificationLabNative.CreateJob(1);
                            blocker.AssignHeldHost(host, caseDeadline);
                            blocker.RequirePolicyAndCensus(new uint[] { host.ProcessId }, 1, caseDeadline);
                        }
                        if (!SameJobObservations(stable, outer.CaptureJobObservation(caseDeadline)))
                        {
                            throw new InvalidDataException("Case.OuterPopulationChangedBeforePermit");
                        }
                        RequireRemainingDeadline(caseDeadline);
                        permit = PreparePermit(kind, inputs.CaseId, role, inputs.RunDirectory,
                            inputs.Nonce, host.ProcessId, host.CreationTime,
                            hostHelper == null ? 0u : hostHelper.ProcessId,
                            hostHelper == null ? 0L : hostHelper.CreationTime,
                            stable.Total, stable.Active, stable.ProcessIds,
                            component ? new uint[] { host.ProcessId } : new uint[0],
                            inputs.SourceManifestSha256, inputs.ComponentDeadlineQpc,
                            inputs.ImageNames, inputs.ImageSha256);
                        RequireRemainingDeadline(caseDeadline);
                        host.SendPermit(permit.Frame);
                        evidence.Add("Case|PermitBound|" + inputs.CaseId);
                        if (component)
                        {
                            publishedResult = PollHostResult(inputs.RunDirectory, inputs.CaseId, role,
                                inputs.Nonce, inputs.SourceManifestSha256, caseDeadline);
                            RequireComponentOutcome(inputs, kind, publishedResult);
                            sampler.StopAndJoin(caseDeadline);
                            classification = "ComponentObservation";
                        }
                        else
                        {
                            ExecuteLiveCustody(inputs, instruction, outer, host, hostHelper,
                                heldActors, acknowledgments, sampler, caseDeadline,
                                expectedKocStatus, out root,
                                out descendant, out readyObservedQpc, out learnedKoc,
                                out intentionalOuterTermination, out observedScratchRoot, evidence);
                            bool ownerLoss = IsParentLossCase(inputs.CaseId);
                            if (!ownerLoss)
                            {
                                publishedResult = PollHostResult(inputs.RunDirectory, inputs.CaseId,
                                    role, inputs.Nonce, inputs.SourceManifestSha256, caseDeadline);
                                RequireLiveReturn(inputs, instruction, publishedResult, root,
                                    descendant, readyObservedQpc, learnedKoc, observedScratchRoot);
                                string[] samples = sampler.StopAndJoin(caseDeadline);
                                ClassifyHelperAtEof(heldActors, root, descendant,
                                    publishedResult.ReturnedRun, samples, evidence);
                                classification = kind == 1 ? "ProductionRun" : "ControlSourceOnly";
                            }
                            else
                            {
                                if (File.Exists(Path.Combine(inputs.RunDirectory, "host-result.v1.json")))
                                {
                                    throw new InvalidDataException("Case.OwnerLossUnexpectedReturn");
                                }
                                classification = kind == 1 ?
                                    "ProductionOwnerLossObserved" : "ControlSourceOnly";
                            }
                        }
                        while (Stopwatch.GetTimestamp() < caseDeadline && !host.HasExited())
                        {
                            host.DrainAvailablePipes();
                            Thread.Sleep(25);
                        }
                        if (!host.HasExited())
                        {
                            throw new TimeoutException("Case.HostExitDeadline");
                        }
                        uint expectedHostExit = IsParentLossCase(inputs.CaseId) ? 0xE0530004u : 0u;
                        if (host.RequireExitCode() != expectedHostExit)
                        {
                            throw new InvalidDataException("Case.HostExitedWithWrongStatus");
                        }
                        evidence.Add("Case|HostExitObserved|" +
                            expectedHostExit.ToString(CultureInfo.InvariantCulture));
                    }
                    catch (Exception exception)
                    {
                        primary = exception;
                    }
                    long cleanupDeadline = Stopwatch.GetTimestamp() + Stopwatch.Frequency * 5;
                    if (primary != null && outer != null && !intentionalOuterTermination)
                    {
                        try { outer.TerminateOwned(0xE0530003); intentionalOuterTermination = true; }
                        catch (Exception exception) { cleanupFailures.Add("OuterSafety:" + exception.Message); }
                    }
                    if (sampler != null)
                    {
                        try { sampler.StopAndJoin(cleanupDeadline); }
                        catch (Exception exception)
                        {
                            cleanupFailures.Add("HelperProbeRetirement:" + exception.Message);
                            if (outer != null && !intentionalOuterTermination)
                            {
                                try { outer.TerminateOwned(0xE0530003); intentionalOuterTermination = true; }
                                catch (Exception failure)
                                {
                                    cleanupFailures.Add("OuterProbeSafety:" + failure.Message);
                                }
                            }
                        }
                    }
                    if (host != null)
                    {
                        try { host.AwaitExitAndEof(cleanupDeadline); host.RetireAfterExitAndEof(); }
                        catch (Exception exception) { cleanupFailures.Add("Host:" + exception.Message); }
                    }
                    for (int index = 0; index < heldActors.Count && (sampler == null || !sampler.IsAlive); index++)
                    {
                        ContainmentQualificationLabNative.LabActor actor = heldActors[index];
                        try
                        {
                            while (Stopwatch.GetTimestamp() < cleanupDeadline && !actor.HasExited())
                            {
                                Thread.Sleep(25);
                            }
                            actor.CloseAfterExit();
                        }
                        catch (Exception exception) { cleanupFailures.Add("Actor:" + exception.Message); }
                    }
                    if (blocker != null)
                    {
                        try { blocker.CloseWhenEmpty(cleanupDeadline); }
                        catch (Exception exception) { cleanupFailures.Add("Blocker:" + exception.Message); }
                    }
                    if (outer != null)
                    {
                        try { outer.CloseWhenEmpty(cleanupDeadline); }
                        catch (Exception exception) { cleanupFailures.Add("OuterJob:" + exception.Message); }
                    }
                    if (publishedResult != null)
                    {
                        try { publishedResult.ReleaseAfterHostRetirement(host); }
                        catch (Exception exception) { cleanupFailures.Add("ResultPin:" + exception.Message); }
                    }
                    if (permit != null)
                    {
                        try { permit.ReleaseAfterHostRetirement(host); }
                        catch (Exception exception) { cleanupFailures.Add("PermitPin:" + exception.Message); }
                    }
                    if (host != null && !host.ResourcesRetired ||
                        sampler != null && sampler.IsAlive ||
                        blocker != null && !blocker.IsRetired ||
                        outer != null && !outer.IsRetired ||
                        publishedResult != null && publishedResult.IsPinned ||
                        permit != null && permit.IsPinned ||
                        ContainmentQualificationLabNative.UnretiredCustodyCount != priorQuarantineCount ||
                        ContainmentSnapshotNative.UnretiredSnapshotCount != priorSnapshotQuarantineCount)
                    {
                        cleanupFailures.Add("OwnedCustodyUnretired");
                    }
                    if (cleanupFailures.Count == 0)
                    {
                        foreach (FileStream pin in acknowledgments)
                        {
                            try { pin.Dispose(); }
                            catch (Exception exception) { cleanupFailures.Add("Acknowledgment:" + exception.Message); }
                        }
                        foreach (FileStream pin in pins)
                        {
                            try { pin.Dispose(); }
                            catch (Exception exception) { cleanupFailures.Add("SourcePin:" + exception.Message); }
                        }
                        if (ownedPathsCreated)
                        {
                            try
                            {
                                if (Directory.Exists(tempDirectory)) { DeleteOwnedDirectory(tempDirectory, cleanupDeadline); }
                                if (Directory.Exists(appdataDirectory)) { DeleteOwnedDirectory(appdataDirectory, cleanupDeadline); }
                            }
                            catch (Exception exception) { cleanupFailures.Add("OwnedPaths:" + exception.Message); }
                        }
                    }
                    if (cleanupFailures.Count != 0)
                    {
                        ContainmentQualificationLabNative.PreserveUnretiredCustody(host);
                        ContainmentQualificationLabNative.PreserveUnretiredCustody(outer);
                        ContainmentQualificationLabNative.PreserveUnretiredCustody(blocker);
                        if (sampler != null && sampler.IsAlive)
                        {
                            ContainmentQualificationLabNative.PreserveUnretiredCustody(sampler);
                        }
                        if (publishedResult != null && publishedResult.IsPinned)
                        {
                            ContainmentQualificationLabNative.PreserveUnretiredCustody(publishedResult);
                        }
                        if (permit != null && permit.IsPinned)
                        {
                            ContainmentQualificationLabNative.PreserveUnretiredCustody(permit);
                        }
                        foreach (ContainmentQualificationLabNative.LabActor actor in heldActors)
                        {
                            if (!actor.ResourcesRetired) { ContainmentQualificationLabNative.PreserveUnretiredCustody(actor); }
                        }
                        foreach (FileStream pin in pins)
                        {
                            if (!pin.SafeFileHandle.IsClosed) { ContainmentQualificationLabNative.PreserveUnretiredCustody(pin); }
                        }
                        foreach (FileStream pin in acknowledgments)
                        {
                            if (!pin.SafeFileHandle.IsClosed) { ContainmentQualificationLabNative.PreserveUnretiredCustody(pin); }
                        }
                        ContainmentQualificationLabNative.PreserveUnretiredCustody(tempDirectory);
                        ContainmentQualificationLabNative.PreserveUnretiredCustody(appdataDirectory);
                        throw new LabQualificationFailureException("Case", false, "Case.CleanupIncomplete:" +
                            string.Join("|", cleanupFailures.ToArray()), primary);
                    }
                    try
                    {
                        if (primary != null)
                        {
                            throw new InvalidDataException("Case.Failed:" + primary.Message, primary);
                        }
                        string prerequisiteRecord = inputs.CaseId == "PowerShell.Basic" &&
                            !component && classification == "ProductionRun" &&
                            publishedResult != null && publishedResult.ReturnedRun != null ?
                            FormatPrerequisiteRecord(inputs.CaseId, classification,
                                inputs.HostExecutableSha256, true, null) :
                            inputs.CaseId == "Control.CloseCalibration" &&
                            !component && classification == "ControlSourceOnly" &&
                            learnedKoc.HasValue ?
                            FormatPrerequisiteRecord(inputs.CaseId, classification,
                                inputs.HostExecutableSha256, false, learnedKoc) : null;
                        return new LabCaseResult(inputs.CaseId, classification, learnedKoc,
                            publishedResult, evidence.ToArray(), inputs.HostExecutableSha256,
                            prerequisiteRecord);
                    }
                    catch (Exception exception)
                    {
                        Exception attributed = ToVerifiedCleanupFailure("Case", exception);
                        if (attributed == null) { throw; }
                        throw attributed;
                    }
                }

                private static ContainmentQualificationLabNative.LabJobObservation ObserveStableHostPopulation(
                    ContainmentQualificationLabNative.LabJob outer,
                    ContainmentQualificationLabNative.LabHost host, long deadlineQpc)
                {
                    ContainmentQualificationLabNative.LabJobObservation previous = null;
                    while (Stopwatch.GetTimestamp() < deadlineQpc)
                    {
                        host.DrainAvailablePipes();
                        if (host.HasExited())
                        {
                            throw new InvalidDataException("Case.HostExitedBeforePrivatePermit");
                        }
                        ContainmentQualificationLabNative.LabJobObservation current =
                            outer.CaptureJobObservation(deadlineQpc);
                        if (current.Limit != 6 || current.Flags != 0x2008 ||
                            current.Active < 1 || current.Active > 2 ||
                            current.Total < current.Active || current.Total > 6 ||
                            Array.IndexOf(current.ProcessIds, host.ProcessId) < 0)
                        {
                            throw new InvalidDataException("Case.UnsupportedHostHelperPopulation");
                        }
                        if (IsStableHostHelperPopulation(previous, current))
                        {
                            return current;
                        }
                        previous = current;
                        Thread.Sleep(25);
                    }
                    throw new TimeoutException("Case.HostPopulationStabilityDeadline");
                }

                // Host-only is never accepted; a late console helper would otherwise join the limit-1 blocker Job.
                internal static bool IsStableHostHelperPopulation(
                    ContainmentQualificationLabNative.LabJobObservation previous,
                    ContainmentQualificationLabNative.LabJobObservation current)
                {
                    return previous != null && current != null &&
                        current.Active == 2 && current.ProcessIds.Length == 2 &&
                        SameJobObservations(previous, current);
                }

                private static void RequireRemainingDeadline(long deadlineQpc)
                {
                    if (Stopwatch.GetTimestamp() >= deadlineQpc)
                    {
                        throw new TimeoutException("Case.SingleExecutionDeadlineExpired");
                    }
                }

                private static bool IsParentLossCase(string caseId)
                {
                    return caseId == "PowerShell.ParentLossEnabled" ||
                        caseId == "Control.ParentLossEnabled" ||
                        caseId == "Control.ParentLossDisabled";
                }

                private static bool HasDescendant(string caseId)
                {
                    return caseId == "PowerShell.DescendantCapacity" ||
                        caseId == "PowerShell.RetainedWriter" ||
                        caseId == "Control.CloseCalibration" || IsParentLossCase(caseId);
                }

                private static LabFixtureObservation PollCaseFixture(LabCaseInputs inputs,
                    string kind, string role, bool job, long deadlineQpc)
                {
                    LabFixtureObservation record = RequireFixtureObservation(
                        PollImmutableReceipt(Path.Combine(inputs.RunDirectory,
                            kind + "." + role + "." + inputs.Nonce + ".json"), deadlineQpc),
                        inputs.CaseId, role, inputs.Nonce, job,
                        inputs.CaseId != "Control.ParentLossDisabled");
                    string detail = kind == "fixture-job-final" || kind == "fixture-job-observation" ?
                        "immediate-job" : kind == "fixture-descendant-suspended" ? "suspended" :
                        kind == "fixture-root-ready" || kind == "fixture-descendant-ready" ? "ready" :
                        kind == "fixture-root-stimulus-ready" ||
                        kind == "fixture-descendant-stimulus-ready" ? "stimulus-ready" :
                        kind == "fixture-marker-written" ? "marker-written" :
                        kind == "fixture-complete" ? "complete" : null;
                    if (detail == null || !string.Equals(record.Detail, detail, StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Case.FixtureRecordKindMismatch");
                    }
                    return record;
                }

                private static void RequireSameActor(LabFixtureObservation observed,
                    ContainmentQualificationLabNative.LabActor actor, uint expectedParentId)
                {
                    if (observed.ProcessId != actor.ProcessId ||
                        observed.CreationTime != actor.CreationTime ||
                        observed.ParentProcessId != expectedParentId ||
                        observed.StdoutSlot == 0 || observed.StderrSlot == 0)
                    {
                        throw new InvalidDataException("Case.FixtureGenerationOrPipeSlotChanged");
                    }
                }

                private static void RequireSameFixtureSlots(LabFixtureObservation previous,
                    LabFixtureObservation later)
                {
                    if (previous.ProcessId != later.ProcessId ||
                        previous.CreationTime != later.CreationTime ||
                        previous.ParentProcessId != later.ParentProcessId ||
                        previous.StdoutSlot != later.StdoutSlot ||
                        previous.StderrSlot != later.StderrSlot)
                    {
                        throw new InvalidDataException("Case.KnownWriterSourceSlotChanged");
                    }
                }

                private static void PublishCaseAck(LabCaseInputs inputs, string kind, string role,
                    ContainmentQualificationLabNative.LabActor actor, List<FileStream> pins)
                {
                    pins.Add(PublishAcknowledgment(inputs.RunDirectory, kind, inputs.CaseId,
                        role, inputs.Nonce, actor.ProcessId, actor.CreationTime));
                }

                private static uint WaitForHeldExit(ContainmentQualificationLabNative.LabActor actor,
                    long deadlineQpc)
                {
                    int samples = 0;
                    while (Stopwatch.GetTimestamp() < deadlineQpc && samples < 4096)
                    {
                        if (actor.HasExited()) { return actor.RequireExitCode(); }
                        Thread.Sleep(25);
                        samples++;
                    }
                    throw new TimeoutException("Case.HeldGenerationExitDeadline");
                }

                private static void ObserveAdditionalHelpers(LabCaseInputs inputs,
                    ContainmentQualificationLabNative.LabJob outer,
                    ContainmentQualificationLabNative.LabHost host,
                    ContainmentQualificationLabNative.LabActor hostHelper,
                    ContainmentQualificationLabNative.LabActor root,
                    ContainmentQualificationLabNative.LabActor descendant,
                    List<ContainmentQualificationLabNative.LabActor> heldActors,
                    LabHelperSampler sampler, long deadlineQpc)
                {
                    uint[] population = outer.CaptureJobObservation(deadlineQpc).ProcessIds;
                    foreach (uint processId in population)
                    {
                        if (processId == host.ProcessId)
                        {
                            if (host.HasExited())
                            {
                                throw new InvalidDataException("Case.HostPidReusedInsideOuter");
                            }
                            continue;
                        }
                        if (hostHelper != null && processId == hostHelper.ProcessId)
                        {
                            hostHelper.RequireStillHeld(deadlineQpc);
                            continue;
                        }
                        if (root != null && processId == root.ProcessId)
                        {
                            root.RequireStillHeld(deadlineQpc);
                            continue;
                        }
                        if (descendant != null && processId == descendant.ProcessId)
                        {
                            descendant.RequireStillHeld(deadlineQpc);
                            continue;
                        }
                        bool previouslyHeld = false;
                        foreach (ContainmentQualificationLabNative.LabActor held in heldActors)
                        {
                            if (held.ProcessId == processId)
                            {
                                previouslyHeld = true;
                                break;
                            }
                        }
                        if (previouslyHeld) { continue; }
                        if (heldActors.Count >= 5)
                        {
                            throw new InvalidDataException("Case.UnexpectedHelperPopulation");
                        }
                        ContainmentQualificationLabNative.LabActor helper =
                            ContainmentQualificationLabNative.OpenCensusActor(outer, processId,
                                inputs.HelperIdentity, inputs.HelperSha256, false, deadlineQpc);
                        AdmitHeldCensusHelper(heldActors, helper);
                        sampler.Add(helper);
                    }
                }

                private static void AdmitHeldCensusHelper(
                    List<ContainmentQualificationLabNative.LabActor> heldActors,
                    ContainmentQualificationLabNative.LabActor helper)
                {
                    heldActors.Add(helper);
                    helper.RequirePackage("NoPackage");
                }

                private static void RequireFinalImmediateJob(LabCaseInputs inputs,
                    ContainmentQualificationLabNative.LabJob outer,
                    ContainmentQualificationLabNative.LabHost host,
                    ContainmentQualificationLabNative.LabActor hostHelper,
                    LabFixtureObservation rootFinal, LabFixtureObservation descendantFinal,
                    long deadlineQpc)
                {
                    uint[] outerPids = outer.CaptureJobObservation(deadlineQpc).ProcessIds;
                    List<uint> innerPids = new List<uint>();
                    foreach (uint processId in outerPids)
                    {
                        if (processId == host.ProcessId && host.HasExited() ||
                            hostHelper != null && processId == hostHelper.ProcessId &&
                                hostHelper.HasExited())
                        {
                            throw new InvalidDataException("Case.KnownGenerationExitedBeforeCensus");
                        }
                        if (processId != host.ProcessId &&
                            (hostHelper == null || processId != hostHelper.ProcessId))
                        {
                            innerPids.Add(processId);
                        }
                    }
                    uint[] expected = innerPids.ToArray();
                    if (expected.Length < 1 || expected.Length > 4 ||
                        !SameMembers(expected, rootFinal.JobMembers) ||
                        (descendantFinal != null &&
                            !SameMembers(expected, descendantFinal.JobMembers)))
                    {
                        throw new InvalidDataException("Case.ImmediateInnerAndOuterCensusDiffer");
                    }
                }

                private static void RequireComponentOutcome(LabCaseInputs inputs, int kind,
                    LabHostResultReceipt published)
                {
                    if (published == null || published.ReturnedRun != null ||
                        published.Classification != "ComponentObservation" ||
                        published.ComponentRecords.Length == 0)
                    {
                        throw new InvalidDataException("Case.ComponentDidNotExecuteFixedEntry");
                    }
                    if (kind == 4)
                    {
                        RequirePureComponentEvidence(inputs.CaseId, published.ComponentRecords);
                        return;
                    }
                    bool caseObserved = false;
                    foreach (string record in published.ComponentRecords)
                    {
                        if (record.IndexOf(inputs.CaseId, StringComparison.Ordinal) >= 0)
                        {
                            caseObserved = true;
                        }
                        if (kind == 3 &&
                            (record.IndexOf("createProcessCallCount=", StringComparison.Ordinal) >= 0 &&
                                record.IndexOf("createProcessCallCount=0;", StringComparison.Ordinal) < 0 ||
                             record.IndexOf("SequentialOnlyInconclusive", StringComparison.Ordinal) >= 0))
                        {
                            throw new InvalidDataException("Case.ShippingRunComponentNotPreventive");
                        }
                    }
                    if (!caseObserved)
                    {
                        throw new InvalidDataException("Case.ComponentEvidenceWrongId");
                    }
                    if (kind == 3)
                    {
                        RequireShippingRecordEvidence(inputs.CaseId, published.ComponentRecords);
                    }
                }

                private static void RequireShippingRecordEvidence(string caseId, string[] records)
                {
                    string expectedReason = caseId == "Admission.ReparseReject" ?
                        "ReparseRejected" : caseId == "Admission.ExecutableFileIdMismatchReject" ?
                        "ExecutableIdentityMismatch" : "ScriptPinMismatch";
                    bool guard = caseId == "Admission.SingleOwnerGuard";
                    bool firstFound = false;
                    bool secondFound = false;
                    bool thirdFound = false;
                    bool overlapFound = false;
                    foreach (string record in records)
                    {
                        if (record.StartsWith("componentId=" + caseId + ";classification=",
                            StringComparison.Ordinal))
                        {
                            if (!guard || overlapFound ||
                                record.IndexOf(";classification=InvocationIntervalsOverlap;",
                                    StringComparison.Ordinal) < 0)
                            {
                                throw new InvalidDataException("Shipping.OverlapEvidenceMissing");
                            }
                            overlapFound = true;
                            continue;
                        }
                        if (!record.StartsWith("componentId=" + caseId + ";resultIndex=",
                            StringComparison.Ordinal))
                        {
                            continue;
                        }
                        if (record.IndexOf(";outcome=RejectedBeforeCreate;", StringComparison.Ordinal) < 0 ||
                            record.IndexOf(";createProcessCallCount=0;", StringComparison.Ordinal) < 0 ||
                            record.IndexOf(";resumeCalls=0;", StringComparison.Ordinal) < 0 ||
                            record.IndexOf(";cleanupFailureCount=0;", StringComparison.Ordinal) < 0 ||
                            record.IndexOf(";resourcesRetired=True;", StringComparison.Ordinal) < 0 ||
                            record.IndexOf(";scratchRetired=True;", StringComparison.Ordinal) < 0 ||
                            record.IndexOf(";rootExited=False;", StringComparison.Ordinal) < 0)
                        {
                            throw new InvalidDataException("Shipping.ActualRunWasNotPreCreateRejection");
                        }
                        if (record.IndexOf(";resultIndex=0;", StringComparison.Ordinal) >= 0)
                        {
                            if (firstFound)
                            {
                                throw new InvalidDataException("Shipping.DuplicateFirstResult");
                            }
                            firstFound = true;
                        }
                        else if (record.IndexOf(";resultIndex=1;", StringComparison.Ordinal) >= 0 && guard)
                        {
                            if (secondFound)
                            {
                                throw new InvalidDataException("Shipping.DuplicateSecondResult");
                            }
                            secondFound = true;
                        }
                        else if (record.IndexOf(";resultIndex=2;", StringComparison.Ordinal) >= 0 && guard)
                        {
                            if (thirdFound ||
                                record.IndexOf(";primaryReason=AlreadyInvoked;", StringComparison.Ordinal) < 0)
                            {
                                throw new InvalidDataException("Shipping.ThirdGuardRejectionMissing");
                            }
                            thirdFound = true;
                        }
                        else
                        {
                            throw new InvalidDataException("Shipping.UnknownResultIndex");
                        }
                        if (!guard &&
                            record.IndexOf(";primaryReason=" + expectedReason + ";",
                                StringComparison.Ordinal) < 0)
                        {
                            throw new InvalidDataException("Shipping.WrongPreCreateReason");
                        }
                    }
                    if (!firstFound || guard && (!secondFound || !thirdFound || !overlapFound))
                    {
                        throw new InvalidDataException("Shipping.MissingFixedResultVector");
                    }
                    if (guard)
                    {
                        int pinRejects = 0;
                        int alreadyInvoked = 0;
                        foreach (string record in records)
                        {
                            if (record.StartsWith("componentId=" + caseId + ";resultIndex=",
                                StringComparison.Ordinal) &&
                                (record.IndexOf(";resultIndex=0;", StringComparison.Ordinal) >= 0 ||
                                 record.IndexOf(";resultIndex=1;", StringComparison.Ordinal) >= 0))
                            {
                                if (record.IndexOf(";primaryReason=ScriptPinMismatch;",
                                    StringComparison.Ordinal) >= 0) { pinRejects++; }
                                if (record.IndexOf(";primaryReason=AlreadyInvoked;",
                                    StringComparison.Ordinal) >= 0) { alreadyInvoked++; }
                            }
                        }
                        if (pinRejects != 1 || alreadyInvoked != 1)
                        {
                            throw new InvalidDataException("Shipping.ConcurrentGuardPairMismatch");
                        }
                    }
                }

                private static string RequireWorkerConfiguration(LabCaseInputs inputs,
                    LabInstructionFacts instruction, string role,
                    ContainmentQualificationLabNative.LabActor actor, long deadlineQpc)
                {
                    byte[] bytes = PollImmutableReceipt(Path.Combine(inputs.RunDirectory,
                        "fixture-configuration." + role + "." + inputs.Nonce + ".json"), deadlineQpc);
                    Dictionary<string, object> record = ReadJsonObject(bytes);
                    string[] names = { "version", "caseId", "role", "nonce", "pid", "creation",
                        "stdoutSlot", "stderrSlot", "parentPid", "detail",
                        "raw-argv", "environment", "policy", "package" };
                    RequireExactKeys(record, names, "Fixture.Configuration");
                    List<object> environment = record["environment"] as List<object>;
                    if (environment == null || environment.Count != inputs.ExpectedEnvironmentNames.Length)
                    {
                        throw new InvalidDataException("Case.WorkerEnvironmentNotComplete");
                    }
                    string temp = null;
                    for (int index = 0; index < environment.Count; index++)
                    {
                        Dictionary<string, object> entry = environment[index] as Dictionary<string, object>;
                        RequireExactKeys(entry, new string[] { "name", "value" },
                            "Fixture.EnvironmentEntry");
                        if (string.Equals(RequiredString(entry, "name"), "TEMP", StringComparison.Ordinal))
                        {
                            if (temp != null)
                            {
                                throw new InvalidDataException("Configuration.EnvironmentDuplicateName");
                            }
                            temp = RequiredString(entry, "value");
                        }
                    }
                    string allowedPrefix = instruction.ScratchParent + @"\pspkt-contained-";
                    if (temp == null || !temp.StartsWith(allowedPrefix, StringComparison.Ordinal) ||
                        !Regex.IsMatch(temp.Substring(allowedPrefix.Length), @"^[0-9a-f]{32}\\temp$"))
                    {
                        throw new InvalidDataException("Case.WorkerOwnedRunRootUnsupported");
                    }
                    string runRoot = temp.Substring(0, temp.Length - @"\temp".Length);
                    string[] expectedValues = inputs.ExpectedEnvironmentValues;
                    string[] expectedNames = inputs.ExpectedEnvironmentNames;
                    for (int index = 0; index < expectedNames.Length; index++)
                    {
                        string name = expectedNames[index];
                        ExpectedEnvironmentValue(expectedNames, expectedValues, name);
                        if (string.Equals(name, "APPDATA", StringComparison.Ordinal))
                        {
                            expectedValues[index] = Path.Combine(runRoot, @"appdata\roaming");
                        }
                        else if (string.Equals(name, "LOCALAPPDATA", StringComparison.Ordinal))
                        {
                            expectedValues[index] = Path.Combine(runRoot, @"appdata\local");
                        }
                        else if (string.Equals(name, "TEMP", StringComparison.Ordinal) ||
                            string.Equals(name, "TMP", StringComparison.Ordinal))
                        {
                            expectedValues[index] = Path.Combine(runRoot, "temp");
                        }
                    }
                    string[] rawArguments = new string[7 + instruction.RootTokens.Length];
                    string[] prefix = { "-NoProfile", "-NoLogo", "-NonInteractive",
                        "-ExecutionPolicy", "Bypass", "-File", instruction.ScriptPath };
                    Array.Copy(prefix, rawArguments, prefix.Length);
                    string[] tokens = (string[])instruction.RootTokens.Clone();
                    if (role == "Descendant")
                    {
                        tokens[3] = "Descendant";
                        if (tokens[21] != "None")
                        {
                            tokens[21] = @"Local\PspktContainedExpiry-" + inputs.Nonce + "-Descendant";
                        }
                    }
                    Array.Copy(tokens, 0, rawArguments, prefix.Length, tokens.Length);
                    RequireFixtureConfiguration(bytes, inputs.CaseId, role, inputs.Nonce,
                        actor.ProcessId, actor.CreationTime, rawArguments,
                        inputs.ExpectedEnvironmentNames, expectedValues,
                        inputs.ExpectedPolicy, inputs.ExpectedFixturePackage);
                    return runRoot;
                }

                private static void ExecuteLiveCustody(LabCaseInputs inputs,
                    LabInstructionFacts instruction,
                    ContainmentQualificationLabNative.LabJob outer,
                    ContainmentQualificationLabNative.LabHost host,
                    ContainmentQualificationLabNative.LabActor hostHelper,
                    List<ContainmentQualificationLabNative.LabActor> heldActors,
                    List<FileStream> acknowledgmentPins, LabHelperSampler sampler, long deadlineQpc,
                    uint? expectedKocStatus,
                    out ContainmentQualificationLabNative.LabActor root,
                    out ContainmentQualificationLabNative.LabActor descendant,
                    out long readyObservedQpc, out uint? learnedKoc,
                    out bool intentionalOuterTermination, out string scratchRoot,
                    List<string> evidence)
                {
                    root = null; descendant = null; readyObservedQpc = 0;
                    learnedKoc = null; intentionalOuterTermination = false; scratchRoot = null;
                    if (inputs.CaseId == "PowerShell.PackageRejected" ||
                        inputs.CaseId == "Control.SetupFailure")
                    {
                        if (instruction.RootTokens.Length != 0 ||
                            File.Exists(Path.Combine(inputs.RunDirectory,
                                "fixture-root-ready.Root." + inputs.Nonce + ".json")))
                        {
                            throw new InvalidDataException("Case.ZeroResumeEnteredFixture");
                        }
                        evidence.Add("Case|SuspendedRootWithoutFixtureEntry|" + inputs.CaseId);
                        return;
                    }
                    LabFixtureObservation rootReady = PollCaseFixture(inputs,
                        "fixture-root-ready", "Root", false, deadlineQpc);
                    readyObservedQpc = Stopwatch.GetTimestamp();
                    if (rootReady.ParentProcessId != host.ProcessId)
                    {
                        throw new InvalidDataException("Case.RootParentNotOriginalHost");
                    }
                    root = ContainmentQualificationLabNative.OpenKnownActor(outer,
                        rootReady.ProcessId, rootReady.CreationTime,
                        instruction.ExecutableIdentity, instruction.ExecutableSha256,
                        host.ProcessId, true, deadlineQpc);
                    heldActors.Add(root);
                    root.RequirePackage(inputs.ExpectedFixturePackage);
                    ContainmentQualificationLabNative.RequireKnownWriterSlots(root,
                        rootReady.StdoutSlot, rootReady.StderrSlot);
                    LabFixtureObservation rootInitial = PollCaseFixture(inputs,
                        "fixture-job-observation", "Root", true, deadlineQpc);
                    RequireSameFixtureSlots(rootReady, rootInitial);
                    ObserveAdditionalHelpers(inputs, outer, host, hostHelper, root, null,
                        heldActors, sampler, deadlineQpc);
                    RequireFinalImmediateJob(inputs, outer, host, hostHelper, rootInitial, null,
                        deadlineQpc);
                    scratchRoot = RequireWorkerConfiguration(inputs, instruction,
                        "Root", root, deadlineQpc);
                    PublishCaseAck(inputs, "watchdog-root-accepted", "Root", root, acknowledgmentPins);
                    PublishCaseAck(inputs, "orchestration-root-accepted", "Root", root, acknowledgmentPins);
                    evidence.Add("Case|RootCustodyAndKnownPipes|" +
                        root.ProcessId.ToString(CultureInfo.InvariantCulture));

                    LabFixtureObservation descendantReady = null;
                    if (HasDescendant(inputs.CaseId))
                    {
                        LabFixtureObservation suspended = PollCaseFixture(inputs,
                            "fixture-descendant-suspended", "Descendant", true, deadlineQpc);
                        if (suspended.ParentProcessId != root.ProcessId)
                        {
                            throw new InvalidDataException("Case.DescendantParentNotHeldRoot");
                        }
                        descendant = ContainmentQualificationLabNative.OpenKnownActor(outer,
                            suspended.ProcessId, suspended.CreationTime,
                            instruction.ExecutableIdentity, instruction.ExecutableSha256,
                            root.ProcessId, true, deadlineQpc);
                        heldActors.Add(descendant);
                        descendant.RequirePackage(inputs.ExpectedFixturePackage);
                        ContainmentQualificationLabNative.RequireKnownWriterSlots(descendant,
                            suspended.StdoutSlot, suspended.StderrSlot);
                        ContainmentQualificationLabNative.CompareKnownWriters(root,
                            rootReady.StdoutSlot, rootReady.StderrSlot,
                            descendant, suspended.StdoutSlot, suspended.StderrSlot);
                        ObserveAdditionalHelpers(inputs, outer, host, hostHelper,
                            root, descendant, heldActors, sampler, deadlineQpc);
                        RequireFinalImmediateJob(inputs, outer, host, hostHelper, suspended, null,
                            deadlineQpc);
                        PublishCaseAck(inputs, "watchdog-descendant-accepted",
                            "Descendant", descendant, acknowledgmentPins);
                        PublishCaseAck(inputs, "orchestration-descendant-accepted",
                            "Descendant", descendant, acknowledgmentPins);
                        descendantReady = PollCaseFixture(inputs,
                            "fixture-descendant-ready", "Descendant", false, deadlineQpc);
                        RequireSameFixtureSlots(suspended, descendantReady);
                        string descendantScratchRoot = RequireWorkerConfiguration(inputs,
                            instruction, "Descendant", descendant, deadlineQpc);
                        if (descendantScratchRoot != scratchRoot)
                        {
                            throw new InvalidDataException("Case.DescendantEnvironmentRunRootChanged");
                        }
                        LabFixtureObservation descendantInitial = PollCaseFixture(inputs,
                            "fixture-job-observation", "Descendant", true, deadlineQpc);
                        RequireSameFixtureSlots(descendantReady, descendantInitial);
                        evidence.Add("Case|SuspendedDescendantAdmittedAndResumed|" +
                            descendant.ProcessId.ToString(CultureInfo.InvariantCulture));
                    }
                    LabFixtureObservation rootFinal = PollCaseFixture(inputs,
                        "fixture-job-final", "Root", true, deadlineQpc);
                    RequireSameFixtureSlots(rootReady, rootFinal);
                    LabFixtureObservation descendantFinal = descendant == null ? null :
                        PollCaseFixture(inputs, "fixture-job-final", "Descendant", true, deadlineQpc);
                    if (descendantFinal != null)
                    {
                        RequireSameFixtureSlots(descendantReady, descendantFinal);
                    }
                    if (descendant == null)
                    {
                        if (!SameMembers(rootInitial.JobMembers, rootFinal.JobMembers) ||
                            rootInitial.JobTotal != rootFinal.JobTotal)
                        {
                            throw new InvalidDataException("Case.PreStimulusInnerCensusChanged");
                        }
                    }
                    else
                    {
                        ObserveAdditionalHelpers(inputs, outer, host, hostHelper,
                            root, descendant, heldActors, sampler, deadlineQpc);
                        RequireFinalImmediateJob(inputs, outer, host, hostHelper,
                            rootFinal, descendantFinal, deadlineQpc);
                    }
                    LabFixtureObservation rootStimulus = PollCaseFixture(inputs,
                        "fixture-root-stimulus-ready", "Root", false, deadlineQpc);
                    RequireSameFixtureSlots(rootReady, rootStimulus);
                    if (descendant != null)
                    {
                        LabFixtureObservation descendantStimulus = PollCaseFixture(inputs,
                            "fixture-descendant-stimulus-ready", "Descendant", false, deadlineQpc);
                        RequireSameFixtureSlots(descendantReady, descendantStimulus);
                    }
                    evidence.Add("Case|FullPreStimulusCensusAccepted|" + inputs.CaseId);
                    ContainmentQualificationLabNative.LabJobObservation preCausal =
                        outer.CaptureJobObservation(deadlineQpc);
                    if (inputs.CaseId == "PowerShell.DescendantCapacity")
                    {
                        PublishCaseAck(inputs, "fixture-release", "Root", root, acknowledgmentPins);
                        PublishCaseAck(inputs, "fixture-release", "Descendant", descendant, acknowledgmentPins);
                    }
                    else if (inputs.CaseId == "PowerShell.RetainedWriter")
                    {
                        PublishCaseAck(inputs, "fixture-release", "Root", root, acknowledgmentPins);
                        if (WaitForHeldExit(root, deadlineQpc) != 0)
                        {
                            throw new InvalidDataException("Case.RetainedWriterRootNotNaturalExit");
                        }
                        PublishCaseAck(inputs, "desc-after-root-request",
                            "Descendant", descendant, acknowledgmentPins);
                        LabFixtureObservation marker = PollCaseFixture(inputs,
                            "fixture-marker-written", "Descendant", false, deadlineQpc);
                        RequireSameFixtureSlots(descendantReady, marker);
                        PublishCaseAck(inputs, "fixture-release",
                            "Descendant", descendant, acknowledgmentPins);
                        evidence.Add("Case|PostRootInheritedWriterMarkerObserved|" + inputs.CaseId);
                    }
                    else if (inputs.CaseId == "Control.CloseCalibration")
                    {
                        sampler.StopAndJoin(deadlineQpc);
                        if (!SameJobObservations(preCausal, outer.CaptureJobObservation(deadlineQpc)))
                        {
                            throw new InvalidDataException("Case.PreCloseOuterCensusChanged");
                        }
                        RequireLiveCausalGenerations(host, heldActors, deadlineQpc);
                        PublishCaseAck(inputs, "orchestration-close-calibration-release",
                            "Root", root, acknowledgmentPins);
                        PublishCaseAck(inputs, "orchestration-close-calibration-release",
                            "Descendant", descendant, acknowledgmentPins);
                        long causalEnd = Stopwatch.GetTimestamp() + Stopwatch.Frequency / 4;
                        uint rootStatus = WaitForHeldExit(root, causalEnd);
                        uint descendantStatus = WaitForHeldExit(descendant, causalEnd);
                        if (rootStatus != descendantStatus || IsReservedCausalStatus(rootStatus))
                        {
                            throw new InvalidDataException("Case.CalibrationCausalStatusCollision");
                        }
                        learnedKoc = rootStatus;
                        evidence.Add("ControlSourceOnly|LearnedKocStatus|" +
                            rootStatus.ToString(CultureInfo.InvariantCulture));
                    }
                    else if (IsParentLossCase(inputs.CaseId))
                    {
                        sampler.StopAndJoin(deadlineQpc);
                        if (!SameJobObservations(preCausal, outer.CaptureJobObservation(deadlineQpc)))
                        {
                            throw new InvalidDataException("Case.PreOwnerLossOuterCensusChanged");
                        }
                        RequireLiveCausalGenerations(host, heldActors, deadlineQpc);
                        if (!expectedKocStatus.HasValue)
                        {
                            throw new InvalidDataException("Case.CalibrationStatusMissing");
                        }
                        uint expectedKoc = expectedKocStatus.Value;
                        host.TerminateHeldHost(0xE0530004);
                        long causalEnd = Stopwatch.GetTimestamp() + Stopwatch.Frequency / 4;
                        if (inputs.CaseId == "Control.ParentLossDisabled")
                        {
                            if (root.HasExited() || descendant.HasExited())
                            {
                                throw new InvalidDataException("Case.DisabledControlDiedAtCausalStart");
                            }
                            while (Stopwatch.GetTimestamp() < causalEnd)
                            {
                                if (root.HasExited() || descendant.HasExited())
                                {
                                    throw new InvalidDataException("Case.DisabledControlDiedBeforeEndpoint");
                                }
                                Thread.Sleep(25);
                            }
                            if (root.HasExited() || descendant.HasExited())
                            {
                                throw new InvalidDataException("Case.DisabledControlDidNotSurviveEndpoint");
                            }
                            outer.TerminateOwned(0xE0530003);
                            intentionalOuterTermination = true;
                            evidence.Add("ControlSourceOnly|SurvivedCausalWindow|250ms");
                        }
                        else
                        {
                            uint rootStatus = WaitForHeldExit(root, causalEnd);
                            uint descendantStatus = WaitForHeldExit(descendant, causalEnd);
                            if (rootStatus != expectedKoc || descendantStatus != expectedKoc ||
                                IsReservedCausalStatus(rootStatus))
                            {
                                throw new InvalidDataException("Case.EnabledCausalStatusMismatch");
                            }
                            evidence.Add("Case|EnabledOwnerLossCausalExit|" +
                                expectedKoc.ToString(CultureInfo.InvariantCulture));
                        }
                    }
                }

                private static bool IsReservedCausalStatus(uint code)
                {
                    return code >= 0xE0530001u && code <= 0xE0530005u;
                }

                private static void RequireLiveCausalGenerations(
                    ContainmentQualificationLabNative.LabHost host,
                    List<ContainmentQualificationLabNative.LabActor> heldActors, long deadlineQpc)
                {
                    host.RequireStillHeld(deadlineQpc);
                    foreach (ContainmentQualificationLabNative.LabActor actor in heldActors)
                    {
                        if (actor.HasExited())
                        {
                            throw new InvalidDataException("Case.KnownActorExitedBeforeCausalStart");
                        }
                        actor.RequireStillHeld(deadlineQpc);
                    }
                }

                private static void ClassifyHelperAtEof(
                    List<ContainmentQualificationLabNative.LabActor> heldActors,
                    ContainmentQualificationLabNative.LabActor root,
                    ContainmentQualificationLabNative.LabActor descendant,
                    LabReturnedRun result, string[] samples, List<string> evidence)
                {
                    if (samples.Length > 4096 || result.StdoutEofObservedQpc == null ||
                        result.StderrEofObservedQpc == null)
                    {
                        throw new InvalidDataException("Case.HelperSampleOrEofMissing");
                    }
                    int helpers = 0;
                    foreach (ContainmentQualificationLabNative.LabActor actor in heldActors)
                    {
                        if (actor == root || actor == descendant) { continue; }
                        helpers++;
                        string stdoutClass = ClassifyOneHelperAtEof(actor.ProcessId,
                            result.StdoutEofObservedQpc.Value, samples);
                        string stderrClass = ClassifyOneHelperAtEof(actor.ProcessId,
                            result.StderrEofObservedQpc.Value, samples);
                        evidence.Add("Helper|" + actor.ProcessId.ToString(CultureInfo.InvariantCulture) +
                            "|stdout:" + stdoutClass + "|stderr:" + stderrClass);
                    }
                    if (helpers == 0) { evidence.Add("Helper|NoneObserved"); }
                    foreach (string sample in samples)
                    {
                        evidence.Add("HelperSample|" + sample);
                    }
                }

                private static string ClassifyOneHelperAtEof(uint processId, long eofQpc,
                    string[] samples)
                {
                    long priorAlive = 0;
                    long nextAlive = 0;
                    long priorExit = 0;
                    foreach (string sample in samples)
                    {
                        string[] fields = sample.Split('|');
                        long tick;
                        if (fields.Length != 3 ||
                            !long.TryParse(fields[1], NumberStyles.None,
                                CultureInfo.InvariantCulture, out tick))
                        {
                            throw new InvalidDataException("Case.HelperSampleMalformed");
                        }
                        if (fields[0] != processId.ToString(CultureInfo.InvariantCulture))
                        {
                            continue;
                        }
                        if (fields[2] == "Exited")
                        {
                            if (tick <= eofQpc && (priorExit == 0 || tick < priorExit))
                            {
                                priorExit = tick;
                            }
                        }
                        else if (fields[2] == "Alive")
                        {
                            if (tick <= eofQpc && tick > priorAlive) { priorAlive = tick; }
                            if (tick >= eofQpc && (nextAlive == 0 || tick < nextAlive))
                            {
                                nextAlive = tick;
                            }
                        }
                        else
                        {
                            throw new InvalidDataException("Case.HelperSampleStateUnknown");
                        }
                    }
                    if (priorExit != 0) { return "ExitedBeforeEof"; }
                    if (priorAlive != 0 && nextAlive != 0 &&
                        nextAlive - priorAlive <= Stopwatch.Frequency / 10)
                    {
                        return "LiveAtEof";
                    }
                    return "TimingUnresolved";
                }

                private static void RequireLiveReturn(LabCaseInputs inputs,
                    LabInstructionFacts instruction, LabHostResultReceipt published,
                    ContainmentQualificationLabNative.LabActor root,
                    ContainmentQualificationLabNative.LabActor descendant,
                    long readyObservedQpc, uint? learnedKoc, string observedScratchRoot)
                {
                    if (published == null || published.ReturnedRun == null ||
                        published.ComponentRecords.Length != 0 ||
                        published.PermitRecords.Length == 0)
                    {
                        throw new InvalidDataException("Case.ActualRunResultNotPublished");
                    }
                    LabReturnedRun result = published.ReturnedRun;
                    bool zeroResume = inputs.CaseId == "PowerShell.PackageRejected" ||
                        inputs.CaseId == "Control.SetupFailure";
                    bool closeCalibration = inputs.CaseId == "Control.CloseCalibration";
                    if (result.CreateProcessCallCount != 1 ||
                        result.ResumeCalls != (zeroResume ? 0 : 1) ||
                        result.CleanupEpisodes != 1 || result.CleanupFailureCount != 0 ||
                        result.RootProcessId == null || result.RootCreationTime == null ||
                        !result.RootExited || !result.StdoutComplete || !result.StderrComplete ||
                        !result.ResourcesRetired || !result.ScratchRetired ||
                        result.JobQuiescent == closeCalibration ||
                        result.RootExitObservedQpc == null ||
                        result.StdoutEofObservedQpc == null ||
                        result.StderrEofObservedQpc == null ||
                        result.GatewaySamples.Length == 0 ||
                        result.JobObservations.Length == 0 ||
                        result.ExecutableIdentity != instruction.ExecutableIdentity ||
                        result.ExecutableSha256 != instruction.ExecutableSha256 ||
                        result.SourceIdentity != instruction.SourceIdentity)
                    {
                        throw new InvalidDataException("Case.ActualRunCustodyOrResultIncomplete");
                    }
                    if (root != null &&
                        (result.RootProcessId.Value != root.ProcessId ||
                        result.RootCreationTime.Value != root.CreationTime ||
                        result.RootExitCode == null || result.RootExitCode.Value != root.RequireExitCode()))
                    {
                        throw new InvalidDataException("Case.OwnerRootAndHeldGenerationDiffer");
                    }
                    if (zeroResume && root != null || !zeroResume && root == null ||
                        !zeroResume && result.ScratchDirectory != observedScratchRoot ||
                        zeroResume && File.Exists(Path.Combine(inputs.RunDirectory,
                            "fixture-root-ready.Root." + inputs.Nonce + ".json")))
                    {
                        throw new InvalidDataException("Case.FixtureEntryOrOwnedScratchMismatch");
                    }
                    if (!zeroResume)
                    {
                        long elapsedQpc = readyObservedQpc - result.RunStartQpc;
                        long cutoff = (inputs.CaseId == "PowerShell.Basic" ||
                            inputs.CaseId == "PowerShell.Timeout") ? 2500L : 8000L;
                        if (elapsedQpc < 0 ||
                            elapsedQpc * 1000 / result.QpcFrequency > cutoff)
                        {
                            throw new InvalidDataException("Case.FixtureReadinessMarginMissed");
                        }
                    }
                    int expectedOutcome = 0;
                    string expectedReason = null;
                    if (inputs.CaseId == "PowerShell.StdoutOverflow" ||
                        inputs.CaseId == "PowerShell.StderrOverflow")
                    {
                        expectedOutcome = 4; expectedReason = "OutputLimitExceeded";
                    }
                    else if (inputs.CaseId == "PowerShell.Cancellation")
                    {
                        expectedOutcome = 2; expectedReason = "CancellationRequested";
                    }
                    else if (inputs.CaseId == "PowerShell.Timeout")
                    {
                        expectedOutcome = 3; expectedReason = "ExecutionTimeout";
                    }
                    else if (inputs.CaseId == "PowerShell.NonzeroExit")
                    {
                        expectedOutcome = 5; expectedReason = "ChildExitCode";
                    }
                    else if (inputs.CaseId == "PowerShell.PackageRejected")
                    {
                        expectedOutcome = PackageIdentityRejectedOutcome;
                    }
                    else if (inputs.CaseId == "Control.SetupFailure")
                    {
                        expectedOutcome = 6; expectedReason = "LaunchFailed";
                    }
                    else if (closeCalibration)
                    {
                        expectedOutcome = 8; expectedReason = "CalibrationControlJobClosed";
                    }
                    if (inputs.CaseId == "PowerShell.PackageRejected")
                    {
                        RequirePackageIdentityRejectedReturn(result.Outcome, result.PrimaryReason);
                    }
                    else if (result.Outcome != expectedOutcome ||
                        !string.Equals(result.PrimaryReason, expectedReason, StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Case.WrongActualProductionOutcome");
                    }
                    if (expectedOutcome == 0 && result.RootExitCode != 0 ||
                        inputs.CaseId == "PowerShell.NonzeroExit" && result.RootExitCode != 7)
                    {
                        throw new InvalidDataException("Case.WrongNaturalRootExit");
                    }
                    if (inputs.CaseId == "PowerShell.Basic")
                    {
                        RequireExactBytes(result.StandardOutput,
                            "ROOT:" + inputs.Nonce + "\n");
                        RequireExactBytes(result.StandardError,
                            "E:" + inputs.Nonce + "\n");
                    }
                    else if (inputs.CaseId == "PowerShell.RetainedWriter")
                    {
                        RequireExactBytes(result.StandardOutput,
                            "ROOT:" + inputs.Nonce + "\nDESC-AFTER-ROOT:" + inputs.Nonce + "\n");
                        if (result.StandardError.Length != 0)
                        {
                            throw new InvalidDataException("Case.RetainedWriterUnexpectedStderr");
                        }
                    }
                    else if (inputs.CaseId == "PowerShell.StdoutOverflow" ||
                        inputs.CaseId == "PowerShell.StderrOverflow")
                    {
                        bool stdoutOverflow = inputs.CaseId == "PowerShell.StdoutOverflow";
                        if ((stdoutOverflow ? result.StandardOutput : result.StandardError).Length != 65536 ||
                            (stdoutOverflow ? result.StdoutObservedBytes : result.StderrObservedBytes) <= 65536 ||
                            (stdoutOverflow ? result.StandardError : result.StandardOutput).Length != 0)
                        {
                            throw new InvalidDataException("Case.FiniteOutputOverflowOracleMissing");
                        }
                    }
                    else if (result.StandardOutput.Length != 0 || result.StandardError.Length != 0)
                    {
                        throw new InvalidDataException("Case.UnexpectedFixtureOutput");
                    }
                    if (closeCalibration && (!learnedKoc.HasValue ||
                        result.JobQuiescent || result.Outcome == 0))
                    {
                        throw new InvalidDataException("Case.CalibrationClaimedQueriedEmptyOrSuccess");
                    }
                    if (inputs.CaseId == "PowerShell.Cancellation")
                    {
                        RequireCancellationReadinessWitness(inputs, published, root, result);
                    }
                    if (result.RunStartQpc > result.RunEndQpc ||
                        result.RootExitObservedQpc < result.RunStartQpc ||
                        result.RootExitObservedQpc > result.RunEndQpc ||
                        result.StdoutEofObservedQpc < result.RunStartQpc ||
                        result.StdoutEofObservedQpc > result.RunEndQpc ||
                        result.StderrEofObservedQpc < result.RunStartQpc ||
                        result.StderrEofObservedQpc > result.RunEndQpc)
                    {
                        throw new InvalidDataException("Case.RunObservationOrderingInvalid");
                    }
                }

                private static void RequireCancellationReadinessWitness(
                    LabCaseInputs inputs, LabHostResultReceipt published,
                    ContainmentQualificationLabNative.LabActor root, LabReturnedRun result)
                {
                    if (root == null)
                    {
                        throw new InvalidDataException("Cancellation.HeldRootMissing");
                    }
                    string readyPrefix = "CancellationReadyObserved|pid=" +
                        root.ProcessId.ToString(CultureInfo.InvariantCulture) + "|creation=" +
                        root.CreationTime.ToString(CultureInfo.InvariantCulture) + "|readyQpc=";
                    string signalPrefix = "CancellationSignaled|pid=" +
                        root.ProcessId.ToString(CultureInfo.InvariantCulture) + "|creation=" +
                        root.CreationTime.ToString(CultureInfo.InvariantCulture) + "|cancelQpc=";
                    long readyQpc = 0;
                    long cancelQpc = 0;
                    string readySha = null;
                    int readyCount = 0;
                    int signalCount = 0;
                    foreach (string record in published.PermitRecords)
                    {
                        if (record.StartsWith(readyPrefix, StringComparison.Ordinal))
                        {
                            readyCount++;
                            string[] pieces = record.Substring(readyPrefix.Length).Split('|');
                            if (pieces.Length != 2 || !pieces[1].StartsWith("recordSha256=",
                                StringComparison.Ordinal) ||
                                !long.TryParse(pieces[0], NumberStyles.None,
                                    CultureInfo.InvariantCulture, out readyQpc))
                            {
                                throw new InvalidDataException("Cancellation.ReadinessWitnessMalformed");
                            }
                            readySha = pieces[1].Substring("recordSha256=".Length);
                        }
                        if (record.StartsWith(signalPrefix, StringComparison.Ordinal))
                        {
                            signalCount++;
                            string cancelText = record.Substring(signalPrefix.Length);
                            if (!long.TryParse(cancelText, NumberStyles.None,
                                    CultureInfo.InvariantCulture, out cancelQpc))
                            {
                                throw new InvalidDataException("Cancellation.SignalWitnessMalformed");
                            }
                        }
                    }
                    string readyPath = Path.Combine(inputs.RunDirectory,
                        "fixture-root-stimulus-ready.Root." + inputs.Nonce + ".json");
                    if (readyCount != 1 || signalCount != 1 ||
                        !Regex.IsMatch(readySha ?? "", "^[0-9a-f]{64}$") ||
                        readySha != ComputeReceiptSha256(ReadImmutableReceipt(readyPath)) ||
                        readyQpc < result.RunStartQpc || readyQpc > cancelQpc ||
                        cancelQpc > result.RunEndQpc ||
                        cancelQpc - result.RunStartQpc >
                            result.QpcFrequency * 10)
                    {
                        throw new InvalidDataException("Cancellation.ReadinessAndCausalBindingMissing");
                    }
                }

                private static void RequireExactBytes(byte[] observed, string expectedText)
                {
                    byte[] expected = new UTF8Encoding(false, true).GetBytes(expectedText);
                    if (observed.Length != expected.Length)
                    {
                        throw new InvalidDataException("Case.MarkerByteLengthMismatch");
                    }
                    for (int index = 0; index < expected.Length; index++)
                    {
                        if (observed[index] != expected[index])
                        {
                            throw new InvalidDataException("Case.MarkerBytesMismatch");
                        }
                    }
                }

                private static int RequireCaseKind(LabCaseInputs inputs, bool component)
                {
                    if (inputs == null || !Regex.IsMatch(inputs.Nonce ?? "", "^[0-9a-f]{32}$") ||
                        !Regex.IsMatch(inputs.SourceReviewApprovalSha256 ?? "", "^[0-9a-f]{64}$") ||
                        !Regex.IsMatch(inputs.SourceManifestSha256 ?? "", "^[0-9a-f]{64}$") ||
                        !Regex.IsMatch(inputs.HostExecutableSha256 ?? "", "^[0-9a-f]{64}$") ||
                        !Regex.IsMatch(inputs.HostScriptSha256 ?? "", "^[0-9a-f]{64}$") ||
                        !Regex.IsMatch(inputs.InstructionSha256 ?? "", "^[0-9a-f]{64}$") ||
                        !Regex.IsMatch(inputs.HelperSha256 ?? "", "^[0-9a-f]{64}$") ||
                        string.IsNullOrEmpty(inputs.HostExecutableIdentity) ||
                        string.IsNullOrEmpty(inputs.HelperIdentity) ||
                        string.IsNullOrEmpty(inputs.ExpectedHostPackage) ||
                        string.IsNullOrEmpty(inputs.ExpectedFixturePackage) ||
                        inputs.ImageNames == null || inputs.ImageSha256 == null ||
                        inputs.ImageNames.Length != inputs.ImageSha256.Length ||
                        inputs.ExpectedEnvironmentNames == null || inputs.ExpectedEnvironmentValues == null ||
                        inputs.ExpectedEnvironmentNames.Length != inputs.ExpectedEnvironmentValues.Length ||
                        inputs.PriorCharges == null || !Directory.Exists(inputs.RunDirectory))
                    {
                        throw new InvalidDataException("Case.SourceOrHostAdmissionIncomplete");
                    }
                    RequirePlainOwnedPath(inputs.RunDirectory, false);
                    RequirePlainOwnedPath(inputs.HostExecutablePath, true);
                    RequirePlainOwnedPath(inputs.HostScriptPath, true);
                    RequirePlainOwnedPath(inputs.InstructionPath, true);
                    string[] closedOrder = component ? s_closedComponentCaseOrder : s_closedLiveCaseOrder;
                    RequireNextLedgerCharge(closedOrder, inputs.PriorCharges,
                        inputs.CaseId, component ? 64 : 14);
                    int kind = component ?
                        IsAdmittedCaseForKind(inputs.CaseId, 3) ? 3 :
                        IsAdmittedCaseForKind(inputs.CaseId, 4) ? 4 :
                        IsAdmittedCaseForKind(inputs.CaseId, 5) ? 5 :
                        IsAdmittedCaseForKind(inputs.CaseId, 6) ? 6 : 0 :
                        IsAdmittedCaseForKind(inputs.CaseId, 1) ? 1 :
                        IsAdmittedCaseForKind(inputs.CaseId, 2) ? 2 : 0;
                    if (kind == 0)
                    {
                        throw new InvalidDataException("Case.UnknownOrWrongRoute");
                    }
                    if ((component && (inputs.ComponentDeadlineQpc <= Stopwatch.GetTimestamp() ||
                        inputs.ComponentDeadlineQpc - Stopwatch.GetTimestamp() > Stopwatch.Frequency * 20)) ||
                        (!component && inputs.ComponentDeadlineQpc != 0))
                    {
                        throw new InvalidDataException("Case.IncorrectExecutionDeadline");
                    }
                    string[] environmentNames = inputs.ExpectedEnvironmentNames;
                    string[] environmentValues = inputs.ExpectedEnvironmentValues;
                    RequireExpectedEnvironmentInventory(environmentNames, environmentValues,
                        "Case.IncompleteEnvironmentInventory", "Case.EnvironmentOrderOrValueMismatch",
                        inputs.HostExecutablePath);
                    if (!string.Equals(ExpectedEnvironmentValue(environmentNames, environmentValues,
                            "PSExecutionPolicyPreference"), "Bypass", StringComparison.Ordinal) ||
                        string.IsNullOrEmpty(ExpectedEnvironmentValue(environmentNames, environmentValues,
                            "PSModulePath")) ||
                        inputs.EnvironmentBlock != ContainmentQualificationLabNative.BuildLabEnvironment(
                            ExpectedEnvironmentValue(environmentNames, environmentValues, "SystemDrive"),
                            ExpectedEnvironmentValue(environmentNames, environmentValues, "SystemRoot"),
                            ExpectedEnvironmentValue(environmentNames, environmentValues, "WINDIR"),
                            ExpectedEnvironmentValue(environmentNames, environmentValues, "ProgramData"),
                            ExpectedEnvironmentValue(environmentNames, environmentValues, "ProgramFiles"),
                            inputs.RunDirectory))
                    {
                        throw new InvalidDataException("Case.EnvironmentFormulaMismatch");
                    }
                    string[] scopes = (inputs.ExpectedPolicy ?? "").Split(';');
                    string[] names = { "MachinePolicy=", "UserPolicy=", "Process=",
                        "CurrentUser=", "LocalMachine=", "Effective=" };
                    if (scopes.Length != names.Length)
                    {
                        throw new InvalidDataException("Case.PolicyScopeInventoryIncomplete");
                    }
                    for (int index = 0; index < scopes.Length; index++)
                    {
                        if (!scopes[index].StartsWith(names[index], StringComparison.Ordinal))
                        {
                            throw new InvalidDataException("Case.PolicyScopeOrderMismatch");
                        }
                        scopes[index] = scopes[index].Substring(names[index].Length);
                    }
                    RequireSupportedPolicy(scopes[0], scopes[1], scopes[2], scopes[3], scopes[4],
                        scopes[5], "Bypass");
                    return kind;
                }

                public static LabPreflightResult RunPreflight(LabPreflightInputs inputs)
                {
                    if (inputs == null)
                    {
                        throw new ArgumentNullException("inputs");
                    }
                    inputs.RequireComplete();
                    long deadline = Stopwatch.GetTimestamp() + (Stopwatch.Frequency * 30000 / 1000);
                    int priorQuarantineCount = ContainmentQualificationLabNative.UnretiredCustodyCount;
                    string[] tokens = {
                        "-CaseId", "Preflight.HostConfiguration",
                        "-Role", "Preflight",
                        "-RunDirectory", inputs.RunDirectory,
                        "-Nonce", inputs.Nonce,
                        "-SupportImagePath", inputs.SupportImagePath,
                        "-SupportImageSha256", inputs.SupportImageSha256,
                        "-NamedValue", "alpha",
                        "-QuotedValue", "in \"quote\" with \u03b1",
                        "-EmptyValue", "",
                        "-TrailingValue", "value with trailing space-path\\",
                        "-ExpiryEventName", "None",
                        "tail-\u03b1"
                    };
                    string[] expectedArgv = new string[6 + 1 + tokens.Length];
                    string[] prefix = { "-NoProfile", "-NoLogo", "-NonInteractive", "-ExecutionPolicy",
                        "Bypass", "-File", inputs.ScriptPath };
                    Array.Copy(prefix, expectedArgv, prefix.Length);
                    Array.Copy(tokens, 0, expectedArgv, prefix.Length, tokens.Length);
                    ContainmentQualificationLabNative.LabJob outer = null;
                    ContainmentQualificationLabNative.LabHost host = null;
                    ContainmentQualificationLabNative.LabActor helper = null;
                    FileStream supportPin = null;
                    FileStream requestPin = null;
                    FileStream acceptPin = null;
                    Exception primary = null;
                    List<string> cleanupFailures = new List<string>();
                    bool observationsAccepted = false;
                    string observedModulePath = null;
                    string observedPolicy = null;
                    string observedPreference = null;
                    string observedPackage = null;
                    string observedRawExecutableToken = null;
                    uint[] observedOuterPids = null;
                    uint observedHostPid = 0;
                    long observedHostCreation = 0;
                    uint observedHelperPid = 0;
                    long observedHelperCreation = 0;
                    bool createdOwnedDirectories = false;
                    string tempDirectory = Path.Combine(inputs.RunDirectory, "temp");
                    string appdataDirectory = Path.Combine(inputs.RunDirectory, "appdata");
                    try
                    {
                        if (Directory.Exists(tempDirectory) || Directory.Exists(appdataDirectory))
                        {
                            throw new InvalidDataException("Preflight.OwnedPathsNotFresh");
                        }
                        Directory.CreateDirectory(tempDirectory);
                        createdOwnedDirectories = true;
                        Directory.CreateDirectory(Path.Combine(appdataDirectory, "roaming"));
                        Directory.CreateDirectory(Path.Combine(appdataDirectory, "local"));
                        RequirePlainOwnedPath(tempDirectory, false);
                        RequirePlainOwnedPath(appdataDirectory, false);
                        RequirePlainOwnedPath(inputs.SupportImagePath, true);
                        supportPin = new FileStream(inputs.SupportImagePath, FileMode.Open,
                            FileAccess.Read, FileShare.Read);
                        using (SHA256 algorithm = SHA256.Create())
                        {
                            if (!string.Equals(BitConverter.ToString(algorithm.ComputeHash(supportPin))
                                .Replace("-", "").ToLowerInvariant(), inputs.SupportImageSha256,
                                StringComparison.Ordinal))
                            {
                                throw new InvalidDataException("Preflight.SupportImagePinMismatch");
                            }
                        }
                        RequireRemainingDeadline(deadline);
                        string preflightGeneration = inputs.ExecutableSha256 + "|" + inputs.ScriptSha256;
                        lock (s_startedPreflightHosts)
                        {
                            if (!s_startedPreflightHosts.Add(preflightGeneration))
                            {
                                throw new InvalidDataException("Preflight.RepeatedHostGeneration");
                            }
                        }
                        outer = ContainmentQualificationLabNative.CreateJob(4);
                        RequireRemainingDeadline(deadline);
                        host = ContainmentQualificationLabNative.StartHost(outer,
                            inputs.ExecutablePath, inputs.ScriptPath, tokens, inputs.RunDirectory,
                            inputs.EnvironmentBlock, true, inputs.ExecutableIdentity,
                            inputs.ExecutableSha256, inputs.ScriptSha256, deadline);
                        RequireRemainingDeadline(deadline);
                        host.RequirePackage(inputs.ExpectedPackage);
                        observedHostPid = host.ProcessId;
                        observedHostCreation = host.CreationTime;
                        RequireRemainingDeadline(deadline);
                        host.ResumeOnce(deadline);
                        LabFixtureObservation bootstrap = PollPreflightObservation(inputs,
                            "preflight-bootstrap-ready", false, deadline);
                        RequireHostGeneration(host, bootstrap);
                        ContainmentQualificationLabNative.LabJobObservation stable = null;
                        ContainmentQualificationLabNative.LabJobObservation previous = null;
                        while (Stopwatch.GetTimestamp() < deadline)
                        {
                            host.DrainAvailablePipes();
                            if (host.HasExited())
                            {
                                throw new InvalidDataException("Preflight.HostExitedBeforeCensus");
                            }
                            ContainmentQualificationLabNative.LabJobObservation current =
                                outer.CaptureJobObservation(deadline);
                            RequirePreflightPopulation(host, current);
                            if (previous != null && SameJobObservations(previous, current))
                            {
                                stable = current;
                                break;
                            }
                            previous = current;
                            Thread.Sleep(25);
                        }
                        if (stable == null)
                        {
                            throw new TimeoutException("Preflight.StableCensusDeadline");
                        }
                        uint[] members = stable.ProcessIds;
                        if (members.Length == 2)
                        {
                            uint helperId = members[0] == host.ProcessId ? members[1] : members[0];
                            helper = ContainmentQualificationLabNative.OpenCensusActor(outer, helperId,
                                inputs.HelperIdentity, inputs.HelperSha256, false, deadline);
                            helper.RequirePackage("NoPackage");
                            observedHelperPid = helper.ProcessId;
                            observedHelperCreation = helper.CreationTime;
                        }
                        observedOuterPids = (uint[])stable.ProcessIds.Clone();
                        ContainmentQualificationLabNative.LabJobObservation before =
                            outer.CaptureJobObservation(deadline);
                        if (!SameJobObservations(stable, before))
                        {
                            throw new InvalidDataException("Preflight.CensusChangedBeforeObservation");
                        }
                        requestPin = PublishAcknowledgment(inputs.RunDirectory, "preflight-observe-request",
                            "Preflight.HostConfiguration", "Preflight", inputs.Nonce,
                            host.ProcessId, host.CreationTime);
                        LabFixtureObservation report = PollPreflightObservation(inputs,
                            "preflight-observations", true, deadline);
                        RequireHostGeneration(host, report);
                        if (report.JobActive != stable.Active || report.JobTotal != stable.Total ||
                            !SameMembers(report.JobMembers, stable.ProcessIds))
                        {
                            throw new InvalidDataException("Preflight.ImmediateJobReportMismatch");
                        }
                        byte[] configuration = PollImmutableReceipt(Path.Combine(inputs.RunDirectory,
                            "preflight-configuration.Preflight." + inputs.Nonce + ".json"), deadline);
                        observedRawExecutableToken = RequireFixtureConfiguration(configuration,
                            "Preflight.HostConfiguration", "Preflight",
                            inputs.Nonce, host.ProcessId, host.CreationTime, expectedArgv,
                            inputs.ExpectedEnvironmentNames, inputs.ExpectedEnvironmentValues,
                            inputs.ExpectedPolicy, inputs.ExpectedPackage);
                        Dictionary<string, object> observedConfiguration = ReadJsonObject(configuration);
                        observedPolicy = RequiredString(observedConfiguration, "policy");
                        observedPackage = RequiredString(observedConfiguration, "package");
                        observedPreference = ExpectedEnvironmentValue(inputs.ExpectedEnvironmentNames,
                            inputs.ExpectedEnvironmentValues, "PSExecutionPolicyPreference");
                        observedModulePath = ExpectedEnvironmentValue(inputs.ExpectedEnvironmentNames,
                            inputs.ExpectedEnvironmentValues, "PSModulePath");
                        ContainmentQualificationLabNative.LabJobObservation after =
                            outer.CaptureJobObservation(deadline);
                        if (!SameJobObservations(before, after) ||
                            (helper != null && (helper.ProcessId == host.ProcessId || helper.HasExited())))
                        {
                            throw new InvalidDataException("Preflight.CensusChangedDuringObservation");
                        }
                        acceptPin = PublishAcknowledgment(inputs.RunDirectory, "preflight-observe-accepted",
                            "Preflight.HostConfiguration", "Preflight", inputs.Nonce,
                            host.ProcessId, host.CreationTime);
                        observationsAccepted = true;
                        while (Stopwatch.GetTimestamp() < deadline && !host.HasExited())
                        {
                            host.DrainAvailablePipes();
                            Thread.Sleep(25);
                        }
                        if (!host.HasExited() || host.RequireExitCode() != 0)
                        {
                            throw new InvalidDataException("Preflight.HostDidNotExitSuccessfully");
                        }
                    }
                    catch (Exception exception)
                    {
                        primary = exception;
                    }
                    long cleanupDeadline = Stopwatch.GetTimestamp() + Stopwatch.Frequency * 5;
                    if (primary != null && outer != null)
                    {
                        try { outer.TerminateOwned(0xE0530003); }
                        catch (Exception exception) { cleanupFailures.Add("JobTermination:" + exception.Message); }
                    }
                    if (host != null)
                    {
                        try
                        {
                            host.AwaitExitAndEof(cleanupDeadline);
                            host.RetireAfterExitAndEof();
                        }
                        catch (Exception exception) { cleanupFailures.Add("HostRetirement:" + exception.Message); }
                    }
                    if (helper != null)
                    {
                        try
                        {
                            while (Stopwatch.GetTimestamp() < cleanupDeadline && !helper.HasExited())
                            {
                                Thread.Sleep(25);
                            }
                            helper.CloseAfterExit();
                        }
                        catch (Exception exception) { cleanupFailures.Add("HelperRetirement:" + exception.Message); }
                    }
                    if (outer != null)
                    {
                        try { outer.CloseWhenEmpty(cleanupDeadline); }
                        catch (Exception exception) { cleanupFailures.Add("OuterJobRetirement:" + exception.Message); }
                    }
                    if ((host != null && !host.ResourcesRetired) ||
                        (helper != null && !helper.ResourcesRetired) ||
                        (outer != null && outer.Handle != IntPtr.Zero) ||
                        ContainmentQualificationLabNative.UnretiredCustodyCount != priorQuarantineCount)
                    {
                        cleanupFailures.Add("OwnedCustodyUnretired");
                        ContainmentQualificationLabNative.PreserveUnretiredCustody(host);
                        ContainmentQualificationLabNative.PreserveUnretiredCustody(helper);
                        ContainmentQualificationLabNative.PreserveUnretiredCustody(outer);
                        ContainmentQualificationLabNative.PreserveUnretiredCustody(supportPin);
                        ContainmentQualificationLabNative.PreserveUnretiredCustody(requestPin);
                        ContainmentQualificationLabNative.PreserveUnretiredCustody(acceptPin);
                    }
                    else
                    {
                        try { if (requestPin != null) { requestPin.Dispose(); } }
                        catch (Exception exception) { cleanupFailures.Add("RequestPin:" + exception.Message);
                            ContainmentQualificationLabNative.PreserveUnretiredCustody(requestPin); }
                        try { if (acceptPin != null) { acceptPin.Dispose(); } }
                        catch (Exception exception) { cleanupFailures.Add("AcceptedPin:" + exception.Message);
                            ContainmentQualificationLabNative.PreserveUnretiredCustody(acceptPin); }
                        try { if (supportPin != null) { supportPin.Dispose(); } }
                        catch (Exception exception) { cleanupFailures.Add("SupportPin:" + exception.Message);
                            ContainmentQualificationLabNative.PreserveUnretiredCustody(supportPin); }
                        if (createdOwnedDirectories)
                        {
                            try
                            {
                                if (Directory.Exists(tempDirectory))
                                {
                                    DeleteOwnedDirectory(tempDirectory, cleanupDeadline);
                                }
                                if (Directory.Exists(appdataDirectory))
                                {
                                    DeleteOwnedDirectory(appdataDirectory, cleanupDeadline);
                                }
                            }
                            catch (Exception exception)
                            {
                                cleanupFailures.Add("OwnedDirectories:" + exception.Message);
                                ContainmentQualificationLabNative.PreserveUnretiredCustody(tempDirectory);
                                ContainmentQualificationLabNative.PreserveUnretiredCustody(appdataDirectory);
                            }
                        }
                    }
                    if (cleanupFailures.Count != 0)
                    {
                        throw new LabQualificationFailureException("Preflight", false, "Preflight.CleanupIncomplete:" +
                            string.Join("|", cleanupFailures.ToArray()), primary);
                    }
                    try
                    {
                        if (primary != null) { throw new InvalidDataException("Preflight.Failed:" + primary.Message, primary); }
                        if (!observationsAccepted)
                        {
                            throw new InvalidDataException("Preflight.ObservationsNotAccepted");
                        }
                        if (observedModulePath == null || observedPolicy == null ||
                            observedPreference == null || observedPackage == null ||
                            observedRawExecutableToken == null || observedOuterPids == null)
                        {
                            throw new InvalidDataException("Preflight.ObservedFactsIncomplete");
                        }
                        string[] capturedScopes = observedPolicy.Split(';');
                        string[] expectedScopeNames = { "MachinePolicy=", "UserPolicy=", "Process=",
                            "CurrentUser=", "LocalMachine=", "Effective=" };
                        if (capturedScopes.Length != expectedScopeNames.Length)
                        {
                            throw new InvalidDataException("Preflight.ObservedPolicyIncomplete");
                        }
                        string[] actualPolicyValues = new string[expectedScopeNames.Length];
                        for (int index = 0; index < capturedScopes.Length; index++)
                        {
                            if (!capturedScopes[index].StartsWith(expectedScopeNames[index],
                                StringComparison.Ordinal))
                            {
                                throw new InvalidDataException("Preflight.ObservedPolicyWrongOrder");
                            }
                            actualPolicyValues[index] =
                                capturedScopes[index].Substring(expectedScopeNames[index].Length);
                        }
                        return new LabPreflightResult(observedModulePath, observedPreference,
                            actualPolicyValues, observedPackage, observedRawExecutableToken,
                            observedHostPid, observedHostCreation, observedHelperPid,
                            observedHelperCreation, observedOuterPids, inputs.EnvironmentBlock);
                    }
                    catch (Exception exception)
                    {
                        Exception attributed = ToVerifiedCleanupFailure("Preflight", exception);
                        if (attributed == null) { throw; }
                        throw attributed;
                    }
                }

                public sealed class LabPreflightResult
                {
                    private readonly string[] _policyScopes;
                    private readonly uint[] _outerPids;
                    internal LabPreflightResult(string observedModulePath, string observedPreference,
                        string[] policyScopes, string package, string rawExecutableToken,
                        uint hostPid, long hostCreation, uint helperPid, long helperCreation,
                        uint[] outerPids, string explicitEnvironmentBlock)
                    {
                        Classification = "TrustedHostConfigurationPreflightObserved";
                        PreparationAdmissionRequired = true;
                        NativeQualificationEligible = false;
                        ObservedModulePath = observedModulePath;
                        ObservedProcessExecutionPolicyPreference = observedPreference;
                        _policyScopes = (string[])policyScopes.Clone();
                        ObservedPackageFullName = package;
                        ObservedRawExecutableToken = rawExecutableToken;
                        HostProcessId = hostPid; HostCreationTime = hostCreation;
                        HelperProcessId = helperPid; HelperCreationTime = helperCreation;
                        _outerPids = (uint[])outerPids.Clone();
                        ExplicitEnvironmentBlock = explicitEnvironmentBlock;
                        CleanupComplete = true;
                    }
                    public string Classification { get; private set; }
                    public bool PreparationAdmissionRequired { get; private set; }
                    public bool NativeQualificationEligible { get; private set; }
                    public bool CleanupComplete { get; private set; }
                    public string ObservedModulePath { get; private set; }
                    public string ObservedProcessExecutionPolicyPreference { get; private set; }
                    public string[] ObservedPolicyScopes
                    { get { return (string[])_policyScopes.Clone(); } }
                    public string ObservedEffectivePolicy { get { return _policyScopes[5]; } }
                    public string ObservedPackageFullName { get; private set; }
                    public string ObservedRawExecutableToken { get; private set; }
                    public uint HostProcessId { get; private set; }
                    public long HostCreationTime { get; private set; }
                    public uint HelperProcessId { get; private set; }
                    public long HelperCreationTime { get; private set; }
                    public uint[] OuterProcessIds { get { return (uint[])_outerPids.Clone(); } }
                    public string ExplicitEnvironmentBlock { get; private set; }
                }

                private static void DeleteOwnedDirectory(string path, long deadlineQpc)
                {
                    while (Stopwatch.GetTimestamp() < deadlineQpc)
                    {
                        try
                        {
                            RequirePlainOwnedPath(path, false);
                            Directory.Delete(path, true);
                            if (Directory.Exists(path))
                            {
                                throw new InvalidDataException("Preflight.OwnedDirectoryStillPresent");
                            }
                            return;
                        }
                        catch (IOException exception)
                        {
                            if (exception.HResult != SharingViolationHResult)
                            {
                                throw;
                            }
                            Thread.Sleep(25);
                        }
                    }
                    throw new InvalidDataException("Preflight.OwnedDirectoryCleanupDeadline");
                }

                private static LabFixtureObservation PollPreflightObservation(LabPreflightInputs inputs,
                    string kind, bool job, long deadline)
                {
                    string path = Path.Combine(inputs.RunDirectory, kind + ".Preflight." + inputs.Nonce + ".json");
                    return RequireFixtureObservation(PollImmutableReceipt(path, deadline),
                        "Preflight.HostConfiguration", "Preflight", inputs.Nonce, job);
                }

                private static void RequireHostGeneration(ContainmentQualificationLabNative.LabHost host,
                    LabFixtureObservation observed)
                {
                    if (observed.ProcessId != host.ProcessId || observed.CreationTime != host.CreationTime)
                    {
                        throw new InvalidDataException("Preflight.HostGenerationMismatch");
                    }
                }

                private static void RequirePreflightPopulation(ContainmentQualificationLabNative.LabHost host,
                    ContainmentQualificationLabNative.LabJobObservation observed)
                {
                    if (observed.Limit != 4 || observed.Flags != 0x2008 ||
                        observed.Active < 1 || observed.Active > 2 || observed.Total < observed.Active ||
                        observed.Total > 4 || Array.IndexOf(observed.ProcessIds, host.ProcessId) < 0)
                    {
                        throw new InvalidDataException("Preflight.OuterPopulationUnsupported");
                    }
                }

                private static bool SameMembers(uint[] first, uint[] second)
                {
                    if (first.Length != second.Length) { return false; }
                    for (int index = 0; index < first.Length; index++)
                    {
                        if (first[index] != second[index]) { return false; }
                    }
                    return true;
                }

                private static bool SameJobObservations(ContainmentQualificationLabNative.LabJobObservation first,
                    ContainmentQualificationLabNative.LabJobObservation second)
                {
                    return first.Active == second.Active && first.Total == second.Total &&
                        first.Limit == second.Limit && first.Flags == second.Flags &&
                        SameMembers(first.ProcessIds, second.ProcessIds);
                }

                public sealed class LabPreflightInputs
                {
                    public LabPreflightInputs(string runDirectory, string nonce, string executablePath,
                        string executableIdentity, string executableSha256, string scriptPath, string scriptSha256,
                        string supportImagePath, string supportImageSha256, string helperIdentity,
                        string helperSha256, string environmentBlock, string[] expectedEnvironmentNames,
                        string[] expectedEnvironmentValues, string expectedPolicy, string expectedPackage)
                    {
                        RunDirectory = runDirectory;
                        Nonce = nonce;
                        ExecutablePath = executablePath;
                        ExecutableIdentity = executableIdentity;
                        ExecutableSha256 = executableSha256;
                        ScriptPath = scriptPath;
                        ScriptSha256 = scriptSha256;
                        SupportImagePath = supportImagePath;
                        SupportImageSha256 = supportImageSha256;
                        HelperIdentity = helperIdentity;
                        HelperSha256 = helperSha256;
                        EnvironmentBlock = environmentBlock;
                        ExpectedEnvironmentNames = expectedEnvironmentNames == null ? null :
                            (string[])expectedEnvironmentNames.Clone();
                        ExpectedEnvironmentValues = expectedEnvironmentValues == null ? null :
                            (string[])expectedEnvironmentValues.Clone();
                        ExpectedPolicy = expectedPolicy;
                        ExpectedPackage = expectedPackage;
                    }
                    public string RunDirectory { get; private set; }
                    public string Nonce { get; private set; }
                    public string ExecutablePath { get; private set; }
                    public string ExecutableIdentity { get; private set; }
                    public string ExecutableSha256 { get; private set; }
                    public string ScriptPath { get; private set; }
                    public string ScriptSha256 { get; private set; }
                    public string SupportImagePath { get; private set; }
                    public string SupportImageSha256 { get; private set; }
                    public string HelperIdentity { get; private set; }
                    public string HelperSha256 { get; private set; }
                    public string EnvironmentBlock { get; private set; }
                    private string[] _expectedEnvironmentNames;
                    private string[] _expectedEnvironmentValues;
                    public string[] ExpectedEnvironmentNames
                    {
                        get { return _expectedEnvironmentNames == null ? null : (string[])_expectedEnvironmentNames.Clone(); }
                        private set { _expectedEnvironmentNames = value; }
                    }
                    public string[] ExpectedEnvironmentValues
                    {
                        get { return _expectedEnvironmentValues == null ? null : (string[])_expectedEnvironmentValues.Clone(); }
                        private set { _expectedEnvironmentValues = value; }
                    }
                    public string ExpectedPolicy { get; private set; }
                    public string ExpectedPackage { get; private set; }

                    internal void RequireComplete()
                    {
                        if (string.IsNullOrEmpty(RunDirectory) || !Directory.Exists(RunDirectory) ||
                            !Regex.IsMatch(Nonce ?? "", "^[0-9a-f]{32}$") ||
                            !Regex.IsMatch(ExecutableSha256 ?? "", "^[0-9a-f]{64}$") ||
                            !Regex.IsMatch(ScriptSha256 ?? "", "^[0-9a-f]{64}$") ||
                            !Regex.IsMatch(SupportImageSha256 ?? "", "^[0-9a-f]{64}$") ||
                            !Regex.IsMatch(HelperSha256 ?? "", "^[0-9a-f]{64}$") ||
                            string.IsNullOrEmpty(HelperIdentity) || string.IsNullOrEmpty(ExecutableIdentity) ||
                            string.IsNullOrEmpty(ExpectedPolicy) || string.IsNullOrEmpty(ExpectedPackage) ||
                            ExpectedEnvironmentNames == null || ExpectedEnvironmentValues == null ||
                            ExpectedEnvironmentNames.Length != ExpectedEnvironmentValues.Length)
                        {
                            throw new InvalidDataException("Preflight.InputAdmissionIncomplete");
                        }
                        string[] environmentNames = ExpectedEnvironmentNames;
                        string[] environmentValues = ExpectedEnvironmentValues;
                        RequireExpectedEnvironmentInventory(environmentNames, environmentValues,
                            "Preflight.EnvironmentKeySetMismatch", "Preflight.EnvironmentKeySetMismatch",
                            ExecutablePath);
                        if (!string.Equals(ExpectedEnvironmentValue(environmentNames, environmentValues,
                                "PSExecutionPolicyPreference"), "Bypass", StringComparison.Ordinal) ||
                            string.IsNullOrEmpty(ExpectedEnvironmentValue(environmentNames, environmentValues,
                                "PSModulePath")) ||
                            !string.Equals(EnvironmentBlock,
                                ContainmentQualificationLabNative.BuildLabEnvironment(
                                    ExpectedEnvironmentValue(environmentNames, environmentValues, "SystemDrive"),
                                    ExpectedEnvironmentValue(environmentNames, environmentValues, "SystemRoot"),
                                    ExpectedEnvironmentValue(environmentNames, environmentValues, "WINDIR"),
                                    ExpectedEnvironmentValue(environmentNames, environmentValues, "ProgramData"),
                                    ExpectedEnvironmentValue(environmentNames, environmentValues, "ProgramFiles"),
                                    RunDirectory), StringComparison.Ordinal) ||
                            !string.Equals(ExpectedEnvironmentValue(environmentNames, environmentValues, "APPDATA"),
                                Path.Combine(RunDirectory, @"appdata\roaming"), StringComparison.Ordinal) ||
                            !string.Equals(ExpectedEnvironmentValue(environmentNames, environmentValues, "LOCALAPPDATA"),
                                Path.Combine(RunDirectory, @"appdata\local"), StringComparison.Ordinal) ||
                            !string.Equals(ExpectedEnvironmentValue(environmentNames, environmentValues, "TEMP"),
                                Path.Combine(RunDirectory, "temp"), StringComparison.Ordinal) ||
                            !string.Equals(ExpectedEnvironmentValue(environmentNames, environmentValues, "TMP"),
                                Path.Combine(RunDirectory, "temp"), StringComparison.Ordinal))
                        {
                            throw new InvalidDataException("Preflight.EnvironmentFormulaMismatch");
                        }
                        string[] policyFields = ExpectedPolicy.Split(';');
                        string[] policyNames = { "MachinePolicy", "UserPolicy", "Process",
                            "CurrentUser", "LocalMachine", "Effective" };
                        if (policyFields.Length != policyNames.Length)
                        {
                            throw new InvalidDataException("Preflight.PolicyScopeInventoryIncomplete");
                        }
                        string[] policyValues = new string[policyNames.Length];
                        for (int index = 0; index < policyNames.Length; index++)
                        {
                            string name = policyNames[index] + "=";
                            if (!policyFields[index].StartsWith(name, StringComparison.Ordinal))
                            {
                                throw new InvalidDataException("Preflight.PolicyScopeInventoryIncomplete");
                            }
                            policyValues[index] = policyFields[index].Substring(name.Length);
                        }
                        RequireSupportedPolicy(policyValues[0], policyValues[1], policyValues[2],
                            policyValues[3], policyValues[4], policyValues[5], "Bypass");
                    }
                }
            private static uint ParseBoundedUint(string text, bool positive)
            {
                uint number;
                if (!uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out number) ||
                    (positive && number == 0))
                {
                    throw new InvalidDataException("Receipt.InvalidDecimal");
                }
                return number;
            }

            private static long ParseBoundedLong(string text, bool positive)
            {
                long number;
                if (!long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out number) ||
                    (positive && number == 0))
                {
                    throw new InvalidDataException("Receipt.InvalidDecimal");
                }
                return number;
            }

            private static ulong ParseBoundedUlong(string text)
            {
                ulong number;
                if (!ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out number))
                {
                    throw new InvalidDataException("Receipt.InvalidDecimal");
                }
                return number;
            }

            public sealed class LabFixtureObservation
            {
                private readonly uint[] _jobMembers;
                internal LabFixtureObservation(uint processId, long creationTime, ulong stdoutSlot,
                    ulong stderrSlot, uint parentId, string detail, uint active, uint total, uint[] jobMembers)
                {
                    ProcessId = processId;
                    CreationTime = creationTime;
                    StdoutSlot = stdoutSlot;
                    StderrSlot = stderrSlot;
                    ParentProcessId = parentId;
                    Detail = detail;
                    JobActive = active;
                    JobTotal = total;
                    _jobMembers = (uint[])jobMembers.Clone();
                }
                public uint ProcessId { get; private set; }
                public long CreationTime { get; private set; }
                public ulong StdoutSlot { get; private set; }
                public ulong StderrSlot { get; private set; }
                public uint ParentProcessId { get; private set; }
                public string Detail { get; private set; }
                public uint JobActive { get; private set; }
                public uint JobTotal { get; private set; }
                public uint[] JobMembers { get { return (uint[])_jobMembers.Clone(); } }
            }
        public static string RequireSupportedModuleInputs(
            bool isCoreEdition,
            bool userRegistryReadComplete,
            string userRegistryRawValue,
            bool machineRegistryReadComplete,
            string machineRegistryRawValue,
            bool userConfigurationReadComplete,
            string userConfigurationOverrideValue,
            bool systemConfigurationReadComplete,
            string systemConfigurationOverrideValue,
            bool incomingProcessEnvironmentReadComplete,
            string incomingProcessModulePath,
            string documentsDirectory,
            string programFilesDirectory,
            string systemDrive,
            string systemRoot,
            string windowsDirectory,
            string programDataDirectory,
            string desktopExecutablePath,
            string coreExecutablePath,
            string observedChildModulePath)
        {
            if (!userRegistryReadComplete || !machineRegistryReadComplete ||
                !userConfigurationReadComplete || !systemConfigurationReadComplete ||
                !incomingProcessEnvironmentReadComplete)
            {
                throw new InvalidDataException("Module.CaptureIncomplete");
            }
            if (userRegistryRawValue != null)
            {
                throw new InvalidDataException("Module.UserScopeOverride");
            }
            if (userConfigurationOverrideValue != null || systemConfigurationOverrideValue != null)
            {
                throw new InvalidDataException("Module.ConfigurationOverride");
            }
            if (incomingProcessModulePath != null)
            {
                throw new InvalidDataException("Module.IncomingProcessPathPresent");
            }
            RequireDrive(systemDrive);
            RequireDirectory(documentsDirectory);
            RequireDirectory(programFilesDirectory);
            RequireDirectory(systemRoot);
            RequireDirectory(windowsDirectory);
            RequireDirectory(programDataDirectory);
            if (!string.Equals(systemDrive, systemRoot.Substring(0, 2), StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Module.SystemFactsUnsupported");
            }

            string desktopDirectory = RequireExecutableDirectory(desktopExecutablePath, "powershell.exe");
            string windowsAllUsersModules = Path.Combine(programFilesDirectory, @"WindowsPowerShell\Modules");
            string desktopHomeModules = Path.Combine(desktopDirectory, "Modules");
            string[] machineModules = RequireCoreMachineModules(
                machineRegistryRawValue, systemDrive, systemRoot, windowsDirectory,
                programDataDirectory, programFilesDirectory, windowsAllUsersModules, desktopHomeModules);
            string expected;
            if (isCoreEdition)
            {
                string coreDirectory = RequireExecutableDirectory(coreExecutablePath, "pwsh.exe");
                string personalModules = Path.Combine(documentsDirectory, @"PowerShell\Modules");
                string sharedModules = Path.Combine(programFilesDirectory, @"PowerShell\Modules");
                string coreHomeModules = Path.Combine(RequireLowerPsHome(coreDirectory), "Modules");
                foreach (string machineModule in machineModules)
                {
                    if (string.Equals(personalModules.TrimEnd('\\'), machineModule.TrimEnd('\\'),
                            StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(sharedModules.TrimEnd('\\'), machineModule.TrimEnd('\\'),
                            StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(coreHomeModules.TrimEnd('\\'), machineModule.TrimEnd('\\'),
                            StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidDataException("Module.CoreDedupUnsupported");
                    }
                }
                List<string> modules = new List<string>(4 + machineModules.Length);
                modules.Add(personalModules);
                modules.Add(sharedModules);
                modules.Add(coreHomeModules);
                modules.Add("");
                modules.AddRange(machineModules);
                expected = string.Join(";", modules.ToArray());
            }
            else
            {
                if (machineModules.Length != 2)
                {
                    throw new InvalidDataException("Module.DesktopMachineRootsUnsupported");
                }
                expected = string.Join(";", new string[]
                {
                    Path.Combine(documentsDirectory, @"WindowsPowerShell\Modules"),
                    machineModules[0],
                    machineModules[1]
                });
            }
            if (observedChildModulePath == null || observedChildModulePath.Length > 8192 ||
                !string.Equals(observedChildModulePath, expected, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Module.ChildPathMismatch");
            }
            return expected;
        }

        private static string RequireLowerPsHome(string directory)
        {
            string lowerDirectory = directory.ToLowerInvariant();
            if ((lowerDirectory.TrimEnd('\\') + "\\").IndexOf(@"\syswow64\",
                StringComparison.Ordinal) >= 0)
            {
                throw new InvalidDataException("Module.CorePsHomeUnsupported");
            }
            return lowerDirectory;
        }

        public static void RequireSupportedPolicy(
            string machinePolicy,
            string userPolicy,
            string processPolicy,
            string currentUserPolicy,
            string localMachinePolicy,
            string effectiveChildPolicy,
            string childProcessExecutionPolicyPreference)
        {
            if (machinePolicy == null || userPolicy == null || processPolicy == null ||
                currentUserPolicy == null || localMachinePolicy == null ||
                effectiveChildPolicy == null || childProcessExecutionPolicyPreference == null)
            {
                throw new InvalidDataException("Policy.CaptureIncomplete");
            }
            if (!IsKnownPolicy(machinePolicy) || !IsKnownPolicy(userPolicy) ||
                !IsKnownPolicy(processPolicy) || !IsKnownPolicy(currentUserPolicy) ||
                !IsKnownPolicy(localMachinePolicy) || !IsKnownPolicy(effectiveChildPolicy))
            {
                throw new InvalidDataException("Policy.UnknownScopeValue");
            }
            if (!string.Equals(machinePolicy, "Undefined", StringComparison.Ordinal) &&
                !string.Equals(machinePolicy, "Bypass", StringComparison.Ordinal) ||
                !string.Equals(userPolicy, "Undefined", StringComparison.Ordinal) &&
                !string.Equals(userPolicy, "Bypass", StringComparison.Ordinal))
            {
                throw new InvalidDataException("Policy.GroupPolicyUnsupported");
            }
            if (!string.Equals(processPolicy, "Bypass", StringComparison.Ordinal) ||
                !string.Equals(childProcessExecutionPolicyPreference, "Bypass", StringComparison.Ordinal))
            {
                throw new InvalidDataException("Policy.ProcessBypassMissing");
            }
            if (!string.Equals(effectiveChildPolicy, "Bypass", StringComparison.Ordinal))
            {
                throw new InvalidDataException("Policy.EffectiveBypassMissing");
            }
        }

        private static bool IsKnownPolicy(string value)
        {
            return string.Equals(value, "Undefined", StringComparison.Ordinal) ||
                string.Equals(value, "Restricted", StringComparison.Ordinal) ||
                string.Equals(value, "AllSigned", StringComparison.Ordinal) ||
                string.Equals(value, "RemoteSigned", StringComparison.Ordinal) ||
                string.Equals(value, "Unrestricted", StringComparison.Ordinal) ||
                string.Equals(value, "Bypass", StringComparison.Ordinal);
        }

        private static string[] RequireCoreMachineModules(
            string rawMachinePath,
            string systemDrive,
            string systemRoot,
            string windowsDirectory,
            string programDataDirectory,
            string programFilesDirectory,
            string windowsAllUsersModules,
            string desktopHomeModules)
        {
            if (string.IsNullOrEmpty(rawMachinePath) || rawMachinePath.Length > 2048)
            {
                throw new InvalidDataException("Module.MachineRootsUnsupported");
            }
            string[] rawSegments = rawMachinePath.Split(';');
            if (rawSegments.Length != 1 && rawSegments.Length != 2)
            {
                throw new InvalidDataException("Module.MachineRootsUnsupported");
            }
            string[] expandedSegments = new string[rawSegments.Length];
            for (int index = 0; index < rawSegments.Length; index++)
            {
                if (rawSegments[index].Length == 0)
                {
                    throw new InvalidDataException("Module.MachineRootsUnsupported");
                }
                string expanded = ExpandDeclaredSystemVariables(
                    rawSegments[index], systemDrive, systemRoot, windowsDirectory,
                    programDataDirectory, programFilesDirectory);
                RequireDirectory(expanded);
                expandedSegments[index] = expanded;
            }
            if (rawSegments.Length == 1)
            {
                if (!string.Equals(expandedSegments[0], desktopHomeModules, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException("Module.MachineRootsUnsupported");
                }
            }
            else if (!string.Equals(expandedSegments[0], windowsAllUsersModules, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(expandedSegments[1], desktopHomeModules, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Module.MachineRootsUnsupported");
            }
            return expandedSegments;
        }

        private static string ExpandDeclaredSystemVariables(
            string rawSegment,
            string systemDrive,
            string systemRoot,
            string windowsDirectory,
            string programDataDirectory,
            string programFilesDirectory)
        {
            StringBuilder result = new StringBuilder(rawSegment.Length);
            for (int index = 0; index < rawSegment.Length; index++)
            {
                if (rawSegment[index] != '%')
                {
                    result.Append(rawSegment[index]);
                    continue;
                }
                int closingIndex = rawSegment.IndexOf('%', index + 1);
                if (closingIndex <= index + 1)
                {
                    throw new InvalidDataException("Module.MachineExpansionUnsupported");
                }
                string variable = rawSegment.Substring(index + 1, closingIndex - index - 1);
                if (string.Equals(variable, "SystemDrive", StringComparison.OrdinalIgnoreCase))
                {
                    result.Append(systemDrive);
                }
                else if (string.Equals(variable, "SystemRoot", StringComparison.OrdinalIgnoreCase))
                {
                    result.Append(systemRoot);
                }
                else if (string.Equals(variable, "WINDIR", StringComparison.OrdinalIgnoreCase))
                {
                    result.Append(windowsDirectory);
                }
                else if (string.Equals(variable, "ProgramData", StringComparison.OrdinalIgnoreCase))
                {
                    result.Append(programDataDirectory);
                }
                else if (string.Equals(variable, "ProgramFiles", StringComparison.OrdinalIgnoreCase))
                {
                    result.Append(programFilesDirectory);
                }
                else
                {
                    throw new InvalidDataException("Module.MachineExpansionUnsupported");
                }
                index = closingIndex;
            }
            return result.ToString();
        }

        private static void RequireDrive(string drive)
        {
            if (drive == null || drive.Length != 2 ||
                !IsAsciiLetter(drive[0]) || drive[1] != ':')
            {
                throw new InvalidDataException("Module.SystemFactsUnsupported");
            }
        }

        private static void RequireDirectory(string directory)
        {
            if (string.IsNullOrEmpty(directory) || directory.Length > 1024 ||
                directory.Length < 3 || !IsAsciiLetter(directory[0]) ||
                directory[1] != ':' || directory[2] != '\\' ||
                directory.IndexOf('/') >= 0 || directory.IndexOf('%') >= 0 ||
                directory.IndexOfAny(new char[] { '"', '<', '>', '|', '?', '*' }) >= 0)
            {
                throw new InvalidDataException("Module.PathUnsupported");
            }
            string[] segments = directory.Substring(3).Split('\\');
            for (int index = 0; index < segments.Length; index++)
            {
                string segment = segments[index];
                if ((segment.Length == 0 && (index != 0 || directory.Length != 3)) ||
                    segment == "." || segment == ".." ||
                    segment.IndexOf(':') >= 0 || segment.IndexOf('\0') >= 0)
                {
                    throw new InvalidDataException("Module.PathUnsupported");
                }
            }
        }

        private static bool IsAsciiLetter(char character)
        {
            return character >= 'A' && character <= 'Z' ||
                character >= 'a' && character <= 'z';
        }

        private static string RequireExecutableDirectory(string executablePath, string expectedLeaf)
        {
            if (string.IsNullOrEmpty(executablePath))
            {
                throw new InvalidDataException("Module.ExecutableFactMissing");
            }
            RequireDirectory(executablePath);
            if (!string.Equals(Path.GetFileName(executablePath), expectedLeaf, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Module.ExecutableFactUnsupported");
            }
            string directory = Path.GetDirectoryName(executablePath);
            RequireDirectory(directory);
            return directory;
        }
    }
}

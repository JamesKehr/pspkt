using System;
using System.Globalization;
using System.IO;

namespace Pspkt.Certification.ProcessContainment
{
    public sealed class ContainedPowerShellRequest
    {
        private const int Sha256HexCharacters = 64;
        internal const int MaximumArgumentCharacters = 2048;
        internal const int MaximumArgumentCount = 64;
        internal const int MaximumExecutionMilliseconds = 120000;

        private readonly string[] _scriptArgumentTokens;

        public ContainedPowerShellRequest(
            string executablePath,
            string expectedExecutableSha256,
            string expectedExecutableIdentity,
            string expectedPackageFullName,
            string scriptPath,
            string expectedScriptSha256,
            string[] scriptArgumentTokens,
            string workingDirectory,
            string scratchParent,
            int executionTimeoutMilliseconds)
        {
            RequirePath(executablePath, "executablePath");
            string executableLeaf = Path.GetFileName(executablePath);
            if (!string.Equals(executableLeaf, "powershell.exe", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(executableLeaf, "pwsh.exe", StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException("Only an explicit PowerShell executable path is supported.", "executablePath");
            }
            RequireSha256(expectedExecutableSha256, "expectedExecutableSha256");
            RequireFileIdentity(expectedExecutableIdentity);
            if (string.IsNullOrEmpty(expectedPackageFullName) || expectedPackageFullName.Length > 4096)
            {
                throw new ArgumentException("An explicit package name or NoPackage expectation is required.", "expectedPackageFullName");
            }
            RequireText(expectedPackageFullName, "expectedPackageFullName");
            RequirePath(scriptPath, "scriptPath");
            if (!string.Equals(Path.GetExtension(scriptPath), ".ps1", StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException("The admitted script path must end in .ps1.", "scriptPath");
            }
            RequireSha256(expectedScriptSha256, "expectedScriptSha256");
            RequirePath(workingDirectory, "workingDirectory");
            RequirePath(scratchParent, "scratchParent");
            if (executionTimeoutMilliseconds < 1 || executionTimeoutMilliseconds > MaximumExecutionMilliseconds)
            {
                throw new ArgumentOutOfRangeException("executionTimeoutMilliseconds", "The execution budget must be between1 and120000 milliseconds.");
            }
            if (scriptArgumentTokens == null || scriptArgumentTokens.Length > MaximumArgumentCount)
            {
                throw new ArgumentException("An argument vector with at most64 entries is required.", "scriptArgumentTokens");
            }
            foreach (string argument in scriptArgumentTokens)
            {
                if (argument == null || argument.Length > MaximumArgumentCharacters)
                {
                    throw new ArgumentException("Each argument must be nonnull and no longer than2048 UTF16 characters.", "scriptArgumentTokens");
                }
                RequireText(argument, "scriptArgumentTokens");
            }
            ExecutablePath = executablePath;
            ExpectedExecutableSha256 = expectedExecutableSha256;
            ExpectedExecutableIdentity = expectedExecutableIdentity;
            ExpectedPackageFullName = expectedPackageFullName;
            ScriptPath = scriptPath;
            ExpectedScriptSha256 = expectedScriptSha256;
            _scriptArgumentTokens = (string[])scriptArgumentTokens.Clone();
            WorkingDirectory = workingDirectory;
            ScratchParent = scratchParent;
            ExecutionTimeoutMilliseconds = executionTimeoutMilliseconds;
        }

        public string ExecutablePath { get; private set; }
        public int ExecutionTimeoutMilliseconds { get; private set; }
        public string ExpectedExecutableIdentity { get; private set; }
        public string ExpectedExecutableSha256 { get; private set; }
        public string ExpectedPackageFullName { get; private set; }
        public string ExpectedScriptSha256 { get; private set; }
        public string ScratchParent { get; private set; }
        public string[] ScriptArgumentTokens { get { return (string[])_scriptArgumentTokens.Clone(); } }
        public string ScriptPath { get; private set; }
        public string WorkingDirectory { get; private set; }

        private static void RequireFileIdentity(string identity)
        {
            string[] parts = identity == null ? new string[0] : identity.Split(':');
            ulong volume;
            if (parts.Length != 2 || !ulong.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out volume) ||
                parts[0] != volume.ToString(CultureInfo.InvariantCulture) || parts[1].Length != 32)
            {
                throw new ArgumentException("A canonical volume serial and128-bit file identity are required.", "expectedExecutableIdentity");
            }
            foreach (char character in parts[1])
            {
                if (!((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')))
                {
                    throw new ArgumentException("The file identity must have32 lowercase hexadecimal characters.", "expectedExecutableIdentity");
                }
            }
        }

        private static void RequirePath(string value, string parameterName)
        {
            if (string.IsNullOrEmpty(value) || value.Length < 3 || value.Length > 32766 ||
                !((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z')) ||
                value[1] != ':' || value[2] != '\\' || value.IndexOf('/', 2) >= 0 || value.IndexOf(':', 2) >= 0 ||
                value.IndexOfAny(new char[] { '*', '?', '"', '<', '>', '|' }) >= 0)
            {
                throw new ArgumentException("A normalized absolute Windows drive path without aliases is required.", parameterName);
            }
            RequireText(value, parameterName);
            if (!string.Equals(Path.GetFullPath(value), value, StringComparison.Ordinal))
            {
                throw new ArgumentException("The Windows path is not in normalized form.", parameterName);
            }
            string[] segments = value.Substring(3).Split('\\');
            for (int index = 0; index < segments.Length; index++)
            {
                string segment = segments[index];
                if (segment.Length == 0 && value.Length == 3) { continue; }
                if (segment.Length == 0 || segment.EndsWith(".", StringComparison.Ordinal) ||
                    segment.EndsWith(" ", StringComparison.Ordinal))
                {
                    throw new ArgumentException("Empty, trailing-dot or trailing-space path segments are not supported.", parameterName);
                }
                string stem = segment.Split('.')[0].ToUpperInvariant();
                if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" ||
                    (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) ||
                    stem.StartsWith("LPT", StringComparison.Ordinal)) && stem[3] >= '1' && stem[3] <= '9'))
                {
                    throw new ArgumentException("A DOS device path segment is not supported.", parameterName);
                }
            }
        }

        private static void RequireSha256(string value, string parameterName)
        {
            if (value == null || value.Length != Sha256HexCharacters)
            {
                throw new ArgumentException("A lowercase SHA-256 digest must have64 hexadecimal characters.", parameterName);
            }
            foreach (char character in value)
            {
                if (!((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')))
                {
                    throw new ArgumentException("A lowercase SHA-256 digest must have64 hexadecimal characters.", parameterName);
                }
            }

        }

        private static void RequireText(string value, string parameterName)
        {
            for (int index = 0; index < value.Length; index++)
            {
                char character = value[index];
                if (char.IsControl(character))
                {
                    throw new ArgumentException("Control characters are not supported in admitted text.", parameterName);
                }
                if (char.IsHighSurrogate(character))
                {
                    if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                    {
                        throw new ArgumentException("An unpaired UTF16 surrogate is not supported.", parameterName);
                    }
                    index++;
                }
                else if (char.IsLowSurrogate(character))
                {
                    throw new ArgumentException("An unpaired UTF16 surrogate is not supported.", parameterName);
                }
            }
        }
    }
}

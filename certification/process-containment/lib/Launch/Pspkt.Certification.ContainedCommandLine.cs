using System;
using System.Text;

namespace Pspkt.Certification.ProcessContainment.Launch
{
    internal static class ContainedCommandLine
    {
        internal const int MaximumCommandCharacters = 32766;

        private static readonly string[] s_hostPrefix = new string[]
        {
            "-NoProfile", "-NoLogo", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"
        };

        internal static string Build(ContainedPowerShellRequest request)
        {
            if (request == null) { throw new ArgumentNullException("request"); }
            StringBuilder buffer = new StringBuilder();
            AppendQuoted(buffer, request.ExecutablePath);
            foreach (string argument in GetHostArguments(request))
            {
                buffer.Append(' ');
                AppendQuoted(buffer, argument);
                if (buffer.Length > MaximumCommandCharacters)
                {
                    throw new ArgumentException("The complete command exceeds32766 UTF16 characters.", "request");
                }
            }
            return buffer.ToString();
        }

        internal static string[] GetHostArguments(ContainedPowerShellRequest request)
        {
            string[] tokens = request.ScriptArgumentTokens;
            string[] arguments = new string[s_hostPrefix.Length + 1 + tokens.Length];
            Array.Copy(s_hostPrefix, arguments, s_hostPrefix.Length);
            arguments[s_hostPrefix.Length] = request.ScriptPath;
            Array.Copy(tokens, 0, arguments, s_hostPrefix.Length + 1, tokens.Length);
            return arguments;
        }

        internal static void RequireExact(ContainedPowerShellRequest request, string command)
        {
            if (!string.Equals(Build(request), command, StringComparison.Ordinal))
            {
                throw new ArgumentException("The native command differs from its admitted immutable buffer.", "command");
            }
        }

        private static void AppendQuoted(StringBuilder buffer, string value)
        {
            buffer.Append('"');
            int backslashes = 0;
            foreach (char character in value)
            {
                if (character == '\\') { backslashes++; continue; }
                if (character == '"')
                {
                    buffer.Append('\\', backslashes * 2 + 1);
                    buffer.Append('"');
                }
                else
                {
                    buffer.Append('\\', backslashes);
                    buffer.Append(character);
                }
                backslashes = 0;
            }
            buffer.Append('\\', backslashes * 2);
            buffer.Append('"');
        }
    }
}

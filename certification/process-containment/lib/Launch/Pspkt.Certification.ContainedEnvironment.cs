using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Pspkt.Certification.ProcessContainment.Launch
{
    internal sealed class ContainedEnvironment
    {
        private const int MaximumEnvironmentCharacters = 32767;
        private readonly string _windowsDirectory;
        private readonly string _programDataDirectory;
        private readonly string _programFilesDirectory;

        private ContainedEnvironment(string scratchDirectory, string windowsDirectory,
            string programDataDirectory, string programFilesDirectory)
        {
            ScratchDirectory = scratchDirectory;
            _windowsDirectory = windowsDirectory;
            _programDataDirectory = programDataDirectory;
            _programFilesDirectory = programFilesDirectory;
        }

        internal string ScratchDirectory { get; private set; }
        internal string Block { get; private set; }

        internal static ContainedEnvironment Reserve(ContainedPowerShellRequest request)
        {
            ContainedImageAdmission.RequirePlainPath(request.WorkingDirectory, true);
            ContainedImageAdmission.RequirePlainPath(request.ScratchParent, true);
            string root = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            ContainedImageAdmission.RequirePlainPath(root, true);
            ContainedImageAdmission.RequirePlainPath(programData, true);
            ContainedImageAdmission.RequirePlainPath(programFiles, true);
            string scratch = Path.Combine(request.ScratchParent, "pspkt-contained-" + Guid.NewGuid().ToString("N"));
            if (Directory.Exists(scratch) || File.Exists(scratch))
            {
                throw new IOException("The owned scratch nonce already exists.");
            }
            return new ContainedEnvironment(scratch, root, programData, programFiles);
        }

        internal void Create()
        {
            string scratch = ScratchDirectory;
            Directory.CreateDirectory(scratch);
            string temp = Directory.CreateDirectory(Path.Combine(scratch, "temp")).FullName;
            string appdata = Directory.CreateDirectory(Path.Combine(scratch, "appdata")).FullName;
            string roaming = Directory.CreateDirectory(Path.Combine(appdata, "roaming")).FullName;
            string local = Directory.CreateDirectory(Path.Combine(appdata, "local")).FullName;
            SortedDictionary<string, string> entries = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            entries.Add("APPDATA", roaming);
            entries.Add("LOCALAPPDATA", local);
            entries.Add("ProgramData", _programDataDirectory);
            entries.Add("ProgramFiles", _programFilesDirectory);
            entries.Add("SystemDrive", Path.GetPathRoot(_windowsDirectory).Substring(0, 2));
            entries.Add("SystemRoot", _windowsDirectory);
            entries.Add("TEMP", temp);
            entries.Add("TMP", temp);
            entries.Add("WINDIR", _windowsDirectory);
            StringBuilder block = new StringBuilder();
            foreach (KeyValuePair<string, string> entry in entries)
            {
                if (entry.Value.IndexOf('\0') >= 0 || entry.Value.IndexOf('=') >= 0)
                {
                    throw new InvalidDataException("An admitted environment path contains an unsupported character.");
                }
                block.Append(entry.Key).Append('=').Append(entry.Value).Append('\0');
            }
            block.Append('\0');
            if (block.Length > MaximumEnvironmentCharacters)
            {
                throw new InvalidDataException("The explicit environment exceeds its bounded size.");
            }
            Block = block.ToString();
        }
    }
}
